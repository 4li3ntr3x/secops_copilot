"""Lambda `collector`: recolector de CloudTrail (hito 5).

Flujo (docs/architecture.md, "Recolector"):
1. Lee la marca de tiempo de `STATE#collector`. Si no existe (primer arranque
   tras el despliegue) guarda la hora actual y no recoge nada: asi no entran
   eventos antiguos.
2. Una llamada a `LookupEvents` por nombre de evento del catalogo, en la region
   del stack (y en us-east-1 para IAM), desde `marca - 5 min` (solape: la
   deduplicacion evita duplicados) hasta ahora. Las peticiones se espacian 0,5 s
   (limite de LookupEvents: 2 por segundo).
3. Ignora los eventos hechos por los roles de este stack.
4. De cada evento solo se extraen hechos acotados (id del security group,
   protocolo, puerto, CIDR, nombre del bucket, si es publico, estado de la
   clave IAM con el usuario siempre "usuario-oculto"...):
   nunca el documento de politica ni la ACL completos. Del actor: IP siempre
   "oculta", cliente reducido a su familia (aws-cli, console, sdk...) y solo el
   nombre del rol del sessionIssuer. Despues se aplica `sanitize.py`.
5. Crea el incidente NEW con escritura condicional (id derivado del EventId:
   deduplicacion) y lanza el analizador de forma asincrona. Maximo 10
   incidentes nuevos por ejecucion.
6. Avanza la marca: a la hora de inicio si se proceso todo, o a la hora del
   primer evento pendiente si se alcanzo el tope. Si alguna consulta fallo, la
   marca no avanza (la siguiente ejecucion repite la ventana).

Los datos de CloudTrail no son de confianza (posible inyeccion de prompt): se
validan con las mismas expresiones regulares que la remediacion real y el
analizador los delimita en el prompt como dato.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator

import boto3
from botocore.exceptions import BotoCoreError, ClientError

if __package__ and "." in __package__:
    # Import como paquete (tests: secops_copilot.collector.handler)
    from .. import sanitize
    from ..api import catalog
    from ..api import handler as api_handler
else:
    # Import en Lambda: la raiz del asset contiene api/, collector/ y sanitize.py
    import sanitize
    from api import catalog
    from api import handler as api_handler

logger = logging.getLogger(__name__)

SOURCE = "cloudtrail"
STATE_KEY = {"pk": "STATE#collector", "sk": "META"}

# Solape de la ventana: CloudTrail puede tardar en publicar un evento.
OVERLAP = timedelta(minutes=5)
# Tope de incidentes nuevos por ejecucion (coste del analisis acotado).
MAX_NEW_INCIDENTS = 10
# Paginacion acotada por consulta (50 eventos por pagina como maximo).
MAX_RESULTS = 50
MAX_PAGES = 4
# LookupEvents admite 2 peticiones por segundo por cuenta y region.
MIN_INTERVAL_S = 0.5

# Los eventos de IAM se registran en us-east-1.
IAM_REGION = "us-east-1"
IAM_EVENTS = frozenset({"CreateAccessKey"})

# Evento de CloudTrail -> scenario_id, desde el catalogo propio.
EVENT_SCENARIOS: dict[str, str] = {
    name: scenario_id
    for scenario_id, entry in catalog.CATALOG.items()
    for name in entry["event_names"]
}

# Limites de lo que se lee de un evento (no son de confianza).
MAX_EVENT_BYTES = 256 * 1024
MAX_POLICY_CHARS = 20_000
MAX_ITEMS = 20
MAX_WALK_DEPTH = 6

# Datos del actor en incidentes de CloudTrail (se ven en la API publica): la IP
# nunca se guarda, el cliente se reduce a su familia y el actor es solo el
# nombre del rol (sessionIssuer), nunca la sesion ni un usuario.
SOURCE_IP_HIDDEN = "oculta"
# Usuario IAM de CreateAccessKey: nunca el nombre real.
HIDDEN_USER = "usuario-oculto"
CLIENT_FAMILIES = ("aws-cli", "console", "sdk", "cloudformation", "terraform",
                   "servicio-aws", "otro")

_NAME_RE = re.compile(r"[\w+=,.@-]{1,64}")
_EVENT_ID_RE = re.compile(r"[0-9A-Za-z-]{1,64}")
_ACTION_RE = re.compile(r"s3:[A-Za-z*]{1,40}")
_SERVICE_RE = re.compile(r"[a-z0-9.-]{1,64}\.amazonaws\.com")
_ASSUMED_ROLE_RE = re.compile(r":assumed-role/([^/]+)/")

ACTOR_TYPES = {
    "AssumedRole": "assumed-role",
    "IAMUser": "iam-user",
    "Root": "root",
    "FederatedUser": "federated-user",
    "AWSService": "aws-service",
    "AWSAccount": "aws-account",
}

# Destinatarios publicos de una ACL de S3 y ACL predefinidas publicas.
PUBLIC_ACL_GROUPS = (
    "acs.amazonaws.com/groups/global/AllUsers",
    "acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
PUBLIC_CANNED_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})

_TABLE = None
_LAMBDA = None
_CLOUDTRAIL: dict[str, Any] = {}

# Se sustituye en los tests para no esperar de verdad.
_sleep: Callable[[float], None] = time.sleep


# --- Clientes ----------------------------------------------------------------

def _table():
    """Tabla DynamoDB (se inyecta en los tests para poder usar Stubber)."""
    global _TABLE
    if _TABLE is None:
        _TABLE = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    return _TABLE


def _lambda():
    """Cliente Lambda para invocar al analizador (se inyecta en los tests)."""
    global _LAMBDA
    if _LAMBDA is None:
        _LAMBDA = boto3.client("lambda")
    return _LAMBDA


def _cloudtrail(region: str):
    """Cliente CloudTrail por region (se inyecta en los tests)."""
    if region not in _CLOUDTRAIL:
        _CLOUDTRAIL[region] = boto3.client("cloudtrail", region_name=region)
    return _CLOUDTRAIL[region]


def _home_region() -> str:
    return os.environ.get("AWS_REGION") or "eu-north-1"


# --- Tiempo y marca ----------------------------------------------------------

def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _load_marker() -> datetime | None:
    item = _table().get_item(Key=STATE_KEY).get("Item")
    if item is None:
        return None
    return _parse_iso(item.get("last_time"))


def _save_marker(value: datetime, *, initial: bool = False) -> None:
    item = dict(STATE_KEY, last_time=_iso(value), updated_at=_iso(_now()))
    if initial:
        # Primer arranque: solo si nadie la creo antes (ejecuciones solapadas).
        try:
            _table().put_item(
                Item=item, ConditionExpression="attribute_not_exists(pk)"
            )
        except ClientError as error:
            if error.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
        return
    _table().put_item(Item=item)


# --- LookupEvents ------------------------------------------------------------

class _Pacer:
    """Espacia las peticiones a LookupEvents (2 por segundo como maximo)."""

    def __init__(self, interval: float = MIN_INTERVAL_S) -> None:
        self.interval = interval
        self.last: float | None = None

    def wait(self) -> None:
        if self.last is not None:
            elapsed = time.monotonic() - self.last
            if elapsed < self.interval:
                _sleep(self.interval - elapsed)
        self.last = time.monotonic()


def queries() -> list[tuple[str, str]]:
    """(region, nombre de evento) en el orden del catalogo."""
    home = _home_region()
    return [
        (IAM_REGION if name in IAM_EVENTS else home, name)
        for name in EVENT_SCENARIOS
    ]


def _lookup(
    region: str, event_name: str, start: datetime, end: datetime, pacer: _Pacer
) -> list[dict]:
    """Eventos de un nombre en la ventana, con paginacion acotada."""
    client = _cloudtrail(region)
    params: dict[str, Any] = {
        "LookupAttributes": [
            {"AttributeKey": "EventName", "AttributeValue": event_name}
        ],
        "StartTime": start,
        "EndTime": end,
        "MaxResults": MAX_RESULTS,
    }
    events: list[dict] = []
    for _ in range(MAX_PAGES):
        pacer.wait()
        response = client.lookup_events(**params)
        events.extend(response.get("Events") or [])
        token = response.get("NextToken")
        if not token:
            return events
        params["NextToken"] = token
    logger.warning("paginacion truncada: %s en %s", event_name, region)
    return events


# --- Hechos acotados del evento ----------------------------------------------

def _as_list(value: Any) -> list:
    """Un elemento o una lista -> lista acotada a MAX_ITEMS."""
    if isinstance(value, list):
        return value[:MAX_ITEMS]
    if value is None:
        return []
    return [value]


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _strings(value: Any, depth: int = 0) -> Iterator[str]:
    """Recorre un valor anidado con profundidad y anchura acotadas."""
    if depth > MAX_WALK_DEPTH:
        return
    if isinstance(value, str):
        yield value[:512]
    elif isinstance(value, dict):
        for key, item in list(value.items())[:MAX_ITEMS]:
            yield from _strings(key, depth + 1)
            yield from _strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value[:MAX_ITEMS]:
            yield from _strings(item, depth + 1)


def _validated(scenario_id: str, params: dict) -> dict | None:
    """Mismas expresiones regulares que la remediacion real (api/handler.py)."""
    try:
        return api_handler._validate_params(scenario_id, params)
    except ValueError:
        return None


def _facts_security_group(request: dict, detail: dict) -> dict | None:
    """Solo una regla tcp 22 abierta a 0.0.0.0/0: la que revoca la remediacion."""
    permissions = (request.get("ipPermissions") or {})
    if not isinstance(permissions, dict):
        return None
    for permission in _as_list(permissions.get("items")):
        if not isinstance(permission, dict):
            continue
        if permission.get("ipProtocol") != "tcp":
            continue
        if _int(permission.get("fromPort")) != 22 or _int(permission.get("toPort")) != 22:
            continue
        ranges = permission.get("ipRanges") or {}
        if not isinstance(ranges, dict):
            continue
        for ip_range in _as_list(ranges.get("items")):
            if isinstance(ip_range, dict) and ip_range.get("cidrIp") == "0.0.0.0/0":
                return _validated(
                    "sg-ssh-abierto",
                    {
                        "group_id": request.get("groupId"),
                        "protocol": "tcp",
                        "port": 22,
                        "cidr": "0.0.0.0/0",
                    },
                )
    return None


def _is_public_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in _as_list(principal.get("AWS"))
    return False


def _facts_bucket_policy(request: dict, detail: dict) -> dict | None:
    """Bucket con una sentencia Allow a Principal "*". Del documento solo se
    conservan el efecto, el principal y una accion con forma `s3:Accion`."""
    policy = request.get("bucketPolicy")
    if isinstance(policy, str):
        if len(policy) > MAX_POLICY_CHARS:
            return None
        try:
            policy = json.loads(policy)
        except ValueError:
            return None
    if not isinstance(policy, dict):
        return None
    for statement in _as_list(policy.get("Statement")):
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        if not _is_public_principal(statement.get("Principal")):
            continue
        facts = {"bucket": request.get("bucketName"), "effect": "Allow", "principal": "*"}
        action = next(iter(_as_list(statement.get("Action"))), None)
        if isinstance(action, str) and _ACTION_RE.fullmatch(action):
            facts["action"] = action
        return _validated("bucket-publico", facts)
    return None


def _facts_bucket_acl(request: dict, detail: dict) -> dict | None:
    """ACL publica (predefinida o con concesion a AllUsers/AuthenticatedUsers).
    Solo se conserva el bucket y que el destinatario es publico."""
    public = False
    for text in _strings(request):
        if text in PUBLIC_CANNED_ACLS or any(group in text for group in PUBLIC_ACL_GROUPS):
            public = True
            break
    if not public:
        return None
    return _validated(
        "bucket-publico", {"bucket": request.get("bucketName"), "principal": "AllUsers"}
    )


def _facts_delete_bucket_public_access_block(request: dict, detail: dict) -> dict | None:
    return _validated("bucket-publico", {"bucket": request.get("bucketName")})


def _facts_access_key(request: dict, detail: dict) -> dict | None:
    """Estado de la clave y el usuario siempre como "usuario-oculto".

    Ni el usuario IAM de la peticion ni (si falta) el de quien llama se
    guardan: se verian en la API publica. La remediacion de clave-iam-nueva es
    solo simulada y su comando usa el marcador `<usuario>` del catalogo, asi
    que no necesita el nombre real. Nunca se guarda el id de la clave.
    """
    status = (
        ((detail.get("responseElements") or {}).get("accessKey") or {}).get("status")
    )
    return {
        "user_name": HIDDEN_USER,
        "status": status if status in ("Active", "Inactive") else "Active",
    }


EXTRACTORS: dict[str, Callable[[dict, dict], dict | None]] = {
    "AuthorizeSecurityGroupIngress": _facts_security_group,
    "PutBucketPolicy": _facts_bucket_policy,
    "PutBucketAcl": _facts_bucket_acl,
    "DeleteBucketPublicAccessBlock": _facts_delete_bucket_public_access_block,
    "CreateAccessKey": _facts_access_key,
}


def _issuer_role(detail: dict) -> str | None:
    """Nombre del rol del sessionIssuer de un rol asumido; nada mas."""
    identity = detail.get("userIdentity") or {}
    if not isinstance(identity, dict) or identity.get("type") != "AssumedRole":
        return None
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    name = issuer.get("userName") if isinstance(issuer, dict) else None
    if isinstance(name, str) and _NAME_RE.fullmatch(name):
        return name
    return None


def _role_name(detail: dict) -> str | None:
    """Rol que hizo la llamada, para ignorar los del stack (no se guarda)."""
    identity = detail.get("userIdentity") or {}
    if not isinstance(identity, dict) or identity.get("type") != "AssumedRole":
        return None
    issuer = (identity.get("sessionContext") or {}).get("sessionIssuer") or {}
    name = issuer.get("userName") if isinstance(issuer, dict) else None
    if isinstance(name, str):
        return name
    match = _ASSUMED_ROLE_RE.search(str(identity.get("arn") or ""))
    return match.group(1) if match else None


def _ignored_roles() -> frozenset[str]:
    raw = os.environ.get("IGNORED_ROLE_NAMES", "")
    return frozenset(name.strip() for name in raw.split(",") if name.strip())


def _actor(detail: dict) -> tuple[str, str | None]:
    """Tipo de identidad y, solo para un rol asumido, el nombre del rol del
    sessionIssuer. Nunca el nombre de sesion (suele ser el de la persona) ni
    el de un usuario IAM."""
    identity = detail.get("userIdentity") or {}
    identity_type = identity.get("type") if isinstance(identity, dict) else None
    return ACTOR_TYPES.get(identity_type, "otro"), _issuer_role(detail)


def _source_ip(detail: dict) -> str:
    """La IP de origen no se guarda: ni siquiera enmascarada (los primeros
    octetos ya identifican a la persona o a su red)."""
    return SOURCE_IP_HIDDEN


def client_family(user_agent: Any) -> str:
    """Familia del cliente, sin version, sistema operativo ni lenguaje."""
    if not isinstance(user_agent, str):
        return "otro"
    agent = user_agent.strip().lower()[:2048]
    if agent.startswith("aws-cli/"):
        return "aws-cli"
    if agent.startswith("cloudformation.amazonaws.com") or "aws-cdk" in agent:
        return "cloudformation"
    if agent.startswith("terraform/") or "hashicorp/terraform" in agent:
        return "terraform"
    if (
        agent.startswith(("console.", "signin.", "mozilla/"))
        or agent == "aws internal"
        or "console.amazonaws.com" in agent
    ):
        return "console"
    if any(marker in agent for marker in ("boto3/", "botocore/", "aws-sdk-", "aws-sdk/")):
        return "sdk"
    if _SERVICE_RE.fullmatch(agent):
        return "servicio-aws"
    return "otro"


def _client(detail: dict) -> str:
    return client_family(detail.get("userAgent"))


def incident_event(raw: dict, ignored_roles: frozenset[str]) -> tuple[str, dict] | None:
    """Evento de LookupEvents -> (scenario_id, evento del incidente) o None.

    Devuelve None si el evento no es relevante, lo hizo un rol de este stack o
    no tiene la forma esperada.
    """
    text = raw.get("CloudTrailEvent")
    if not isinstance(text, str) or len(text) > MAX_EVENT_BYTES:
        return None
    try:
        detail = json.loads(text)
    except ValueError:
        return None
    if not isinstance(detail, dict):
        return None

    event_name = detail.get("eventName")
    scenario_id = EVENT_SCENARIOS.get(event_name)
    extractor = EXTRACTORS.get(event_name)
    if scenario_id is None or extractor is None:
        return None
    if _role_name(detail) in ignored_roles:
        logger.info("evento de un rol del stack ignorado: %s", event_name)
        return None
    if detail.get("errorCode"):
        # La llamada fallo: no hubo cambio de riesgo.
        return None

    request = detail.get("requestParameters")
    if not isinstance(request, dict):
        return None
    params = extractor(request, detail)
    if params is None:
        return None

    event_time = _parse_iso(detail.get("eventTime"))
    region = detail.get("awsRegion")
    actor_type, actor_name = _actor(detail)
    event = {
        "name": event_name,
        "time": _iso(event_time) if event_time else None,
        "region": region if isinstance(region, str) and _NAME_RE.fullmatch(region) else None,
        "actor_type": actor_type,
        "actor_name": actor_name,
        "source_ip_masked": _source_ip(detail),
        "client": _client(detail),
        "params": params,
    }
    event = {key: value for key, value in event.items() if value is not None}
    return scenario_id, sanitize.sanitize_event(event)


# --- Incidentes --------------------------------------------------------------

def incident_id(event_id: str) -> str:
    """Id estable del incidente a partir del EventId (deduplicacion)."""
    return hashlib.sha256(f"{SOURCE}:{event_id}".encode("utf-8")).hexdigest()[:32]


def _create_incident(event_id: str, scenario_id: str, event: dict, now: datetime) -> bool:
    """True si el incidente es nuevo; False si ya existia (duplicado)."""
    new_id = incident_id(event_id)
    created_at = _iso(now)
    item = {
        "pk": f"INC#{new_id}",
        "sk": "META",
        "gsi1pk": "INCIDENT",
        "gsi1sk": created_at,
        "id": new_id,
        "status": "NEW",
        "scenario": scenario_id,
        "source": SOURCE,
        "created_at": created_at,
        "event": event,
    }
    try:
        _table().put_item(Item=item, ConditionExpression="attribute_not_exists(pk)")
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return False
        raise
    logger.info("incidente de cloudtrail creado: scenario=%s", scenario_id)
    try:
        _lambda().invoke(
            FunctionName=os.environ["ANALYZER_FUNCTION_NAME"],
            InvocationType="Event",
            Payload=json.dumps({"incident_id": new_id}).encode("utf-8"),
        )
    except (ClientError, BotoCoreError):
        # El incidente queda NEW; el fallo solo va al log (como en la API).
        logger.exception("no se pudo lanzar el analisis: %s", new_id)
    return True


def _event_time(raw: dict, event: dict) -> datetime:
    parsed = _parse_iso(event.get("time"))
    if parsed is not None:
        return parsed
    value = raw.get("EventTime")
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc)
    return datetime.min.replace(tzinfo=timezone.utc)


# --- Punto de entrada --------------------------------------------------------

def handler(event: dict, context) -> dict:
    """Ejecucion programada (EventBridge, cada minuto). El evento no se usa."""
    now = _now()
    marker = _load_marker()
    if marker is None:
        _save_marker(now, initial=True)
        logger.info("marca inicial guardada")
        return {"status": "INITIALIZED"}

    start = min(marker, now) - OVERLAP
    ignored_roles = _ignored_roles()
    pacer = _Pacer()
    complete = True

    candidates: list[tuple[datetime, str, str, dict]] = []
    seen: set[str] = set()
    for region, event_name in queries():
        try:
            raws = _lookup(region, event_name, start, now, pacer)
        except (ClientError, BotoCoreError):
            logger.exception("LookupEvents fallo: %s en %s", event_name, region)
            complete = False
            continue
        for raw in raws:
            event_id = raw.get("EventId")
            if not isinstance(event_id, str) or not _EVENT_ID_RE.fullmatch(event_id):
                continue
            if event_id in seen:
                continue
            seen.add(event_id)
            result = incident_event(raw, ignored_roles)
            if result is None:
                continue
            scenario_id, incident = result
            candidates.append((_event_time(raw, incident), event_id, scenario_id, incident))

    # Del mas antiguo al mas nuevo: si se alcanza el tope, la marca queda en el
    # primer evento pendiente y nada se pierde.
    candidates.sort(key=lambda candidate: (candidate[0], candidate[1]))
    created = duplicates = 0
    next_marker = now
    capped = False
    for event_time, event_id, scenario_id, incident in candidates:
        if created >= MAX_NEW_INCIDENTS:
            capped = True
            next_marker = event_time
            break
        try:
            if _create_incident(event_id, scenario_id, incident, now):
                created += 1
            else:
                duplicates += 1
        except (ClientError, BotoCoreError):
            logger.exception("no se pudo crear el incidente")
            complete = False

    if complete and next_marker > marker:
        _save_marker(next_marker)
    elif not complete:
        logger.warning("ejecucion incompleta: la marca no avanza")

    return {
        "status": "OK" if complete else "PARTIAL",
        "candidates": len(candidates),
        "created": created,
        "duplicates": duplicates,
        "capped": capped,
    }
