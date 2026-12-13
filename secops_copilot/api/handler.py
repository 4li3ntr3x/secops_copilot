"""Lambda `api`: endpoints publicos del copiloto (ver docs/api-contract.md).

Notas de diseno:
- El CORS se configura en la Function URL, no aqui: si se envia tambien desde la
  funcion el navegador recibe cabeceras duplicadas y rechaza la respuesta.
- Los datos del evento entrante no son de confianza (posible inyeccion): solo se
  usan como metodo/ruta, nunca como instruccion ni como parte del prompt.
- Los mensajes de error son fijos (400, 403, 404, 405, 502).
- El modo real de decision (hito 3) solo actua sobre recursos con la etiqueta
  secops-lab=true y siempre deja una entrada en la auditoria del incidente.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from boto3.dynamodb.conditions import Key

if __package__:
    # Import como paquete (tests: secops_copilot.api.handler)
    from . import catalog
else:
    # Import en Lambda: la raiz del asset es el directorio de este archivo
    import catalog

logger = logging.getLogger(__name__)

# Mensajes de error fijos, segun docs/api-contract.md
ERRORS: dict[int, str] = {
    400: "Solicitud invalida",
    403: "Prohibido",
    404: "Recurso no encontrado",
    405: "Metodo no permitido",
    502: "Error interno",
}

# Listado de incidentes: maximo 50, mas nuevos primero (GSI1)
MAX_INCIDENTS = 50

# Decisiones (hito 3): POST /api/incidents/{id}/approve | /reject
DECISION_ACTIONS = ("approve", "reject")

# Cabecera de administrador para el modo real; el valor se compara con el
# parametro SSM SecureString (lo crea el administrador, no este stack).
ADMIN_TOKEN_HEADER = "x-admin-token"

# La nota de la decision se guarda acotada y sin datos sensibles del incidente.
NOTE_MAX = 200

# Formas validas de los datos con los que se actua en modo real: los parametros
# del incidente no son de confianza, se validan antes de llamar a AWS.
_SG_ID_RE = re.compile(r"sg-[0-9a-f]{8,17}")
_BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_CIDR_RE = re.compile(r"\d{1,3}(\.\d{1,3}){3}/\d{1,2}")
_PROTOCOLS = ("tcp", "udp", "icmp")

# Remediacion real denegada por AWS (IAM o, en S3, bucket sin ABAC: la
# condicion aws:ResourceTag no se evalua y se aplica la denegacion por defecto).
# Mensaje fijo: el de AWS no se devuelve nunca (lleva ARNs e IDs de cuenta).
REMEDIATION_DENIED_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
)
REMEDIATION_DENIED_MESSAGE = (
    "AWS denegó la remediación real. Revisa la etiqueta secops-lab y, en "
    "buckets, ABAC activado."
)
# Forma de un codigo de error de AWS: solo eso pasa a la auditoria.
_AWS_ERROR_CODE_RE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,63}")

# Escenarios con remediacion real (unicas acciones ejecutables en modo real).
_REAL_SCENARIOS = ("sg-ssh-abierto", "bucket-publico")

# Parametros que un administrador puede sustituir en POST /api/demo/{scenario_id}
# (solo con x-admin-token valido). Los demas escenarios no admiten sustitucion.
_OVERRIDE_KEYS = {
    "sg-ssh-abierto": {"group_id", "protocol", "port", "cidr"},
    "bucket-publico": {"bucket"},
}

_TABLE = None
_LAMBDA = None
_SSM = None
_EC2 = None
_S3 = None
_SCENARIOS = None


class HttpError(Exception):
    """Error controlado que se traduce a una respuesta con mensaje fijo.

    `message` solo admite constantes de este modulo (p. ej.
    REMEDIATION_DENIED_MESSAGE), nunca texto que venga de AWS ni del cliente.
    """

    def __init__(self, status: int, message: str | None = None) -> None:
        super().__init__(message or ERRORS[status])
        self.status = status
        self.message = message or ERRORS[status]


def _table():
    """Tabla DynamoDB (se inyecta en los tests para poder usar Stubber)."""
    global _TABLE
    if _TABLE is None:
        _TABLE = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])
    return _TABLE


def _lambda():
    """Cliente Lambda para lanzar el analizador (se inyecta en los tests)."""
    global _LAMBDA
    if _LAMBDA is None:
        _LAMBDA = boto3.client("lambda")
    return _LAMBDA


def _ssm():
    """Cliente SSM: token de administrador del modo real (se inyecta en tests)."""
    global _SSM
    if _SSM is None:
        _SSM = boto3.client("ssm")
    return _SSM


def _ec2():
    """Cliente EC2: etiquetas del security group y revocacion (se inyecta en tests)."""
    global _EC2
    if _EC2 is None:
        _EC2 = boto3.client("ec2")
    return _EC2


def _s3():
    """Cliente S3: etiquetas del bucket y bloqueo de acceso publico (tests)."""
    global _S3
    if _S3 is None:
        _S3 = boto3.client("s3")
    return _S3


def _scenarios() -> dict:
    """Escenarios sinteticos de scenarios.json, cacheados en memoria."""
    global _SCENARIOS
    if _SCENARIOS is None:
        path = Path(__file__).with_name("scenarios.json")
        _SCENARIOS = json.loads(path.read_text(encoding="utf-8"))
    return _SCENARIOS


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_id() -> str:
    return uuid.uuid4().hex


def _json_default(value):
    """DynamoDB devuelve Decimal; en JSON deben salir como numeros."""
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    raise TypeError(f"valor no serializable: {type(value)!r}")


def _response(status: int, body) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json; charset=utf-8"},
        "body": json.dumps(body, ensure_ascii=False, default=_json_default),
        "isBase64Encoded": False,
    }


def _error(status: int, message: str | None = None) -> dict:
    return _response(status, {"error": message or ERRORS[status]})


def _incident_view(item: dict, audit: list) -> dict:
    """Objeto incidente del contrato (docs/api-contract.md).

    Las entradas de auditoria salen sin las claves internas pk/sk: la hora
    viaja en `at` (el contenido de sk sin el prefijo AUDIT#).
    """
    entries = []
    for entry in audit:
        clean = {
            key: value for key, value in entry.items() if key not in ("pk", "sk")
        }
        sk = str(entry.get("sk") or "")
        if sk.startswith("AUDIT#"):
            clean["at"] = sk[len("AUDIT#"):]
        entries.append(clean)
    return {
        "id": item.get("id"),
        "status": item.get("status"),
        "scenario": item.get("scenario"),
        "source": item.get("source"),
        "created_at": item.get("created_at"),
        "event": item.get("event"),
        "report": item.get("report"),
        "decision": item.get("decision"),
        "audit": entries,
    }


def _list_incidents() -> dict:
    """GET /api/incidents: maximo 50, mas nuevos primero (GSI1)."""
    response = _table().query(
        IndexName="GSI1",
        KeyConditionExpression=Key("gsi1pk").eq("INCIDENT"),
        ScanIndexForward=False,
        Limit=MAX_INCIDENTS,
    )
    incidents = [_incident_view(item, []) for item in response.get("Items", [])]
    return _response(200, {"incidents": incidents})


def _audit_entries(pk: str) -> list:
    """Entradas de auditoria del incidente (sk AUDIT#<iso>), en orden."""
    return _table().query(
        KeyConditionExpression=Key("pk").eq(pk) & Key("sk").begins_with("AUDIT#"),
        ScanIndexForward=True,
    ).get("Items", [])


def _get_incident(incident_id: str) -> dict:
    """GET /api/incidents/{id}: detalle con informe, decision y auditoria."""
    pk = f"INC#{incident_id}"
    item = _table().get_item(Key={"pk": pk, "sk": "META"}).get("Item")
    if item is None:
        raise HttpError(404)
    return _response(200, _incident_view(item, _audit_entries(pk)))


def _invoke_analyzer(incident_id: str) -> None:
    """Lanza el analisis de forma asincrona (InvocationType=Event, hito 2).

    El payload solo lleva el id: el escenario se lee del propio incidente.
    """
    _lambda().invoke(
        FunctionName=os.environ["ANALYZER_FUNCTION_NAME"],
        InvocationType="Event",
        Payload=json.dumps({"incident_id": incident_id}).encode("utf-8"),
    )


def _create_demo_incident(scenario_id: str, event: dict) -> dict:
    """POST /api/demo/{scenario_id}: crea un incidente NEW desde scenarios.json.

    El `event.time` es la hora actual (UTC), no la fecha fija del fichero, y el
    analisis (Hito 2) se lanza de forma asincrona; su resultado queda cacheado
    por escenario.

    Cuerpo opcional (hito 3): `{"params": {...}}` sustituye los parametros del
    escenario, pero solo con un `x-admin-token` valido (misma comprobacion en
    tiempo constante que approve). Sin token valido la peticion se rechaza con
    403 y no se crea nada. Los parametros sustituidos se validan con las
    mismas expresiones regulares que la remediacion real.
    """
    scenario = _scenarios().get(scenario_id)
    if scenario is None:
        raise HttpError(404)
    if catalog.get(scenario_id) is None:
        # Escenario sin ficha en el catalogo: no hay tecnica ni remediacion.
        raise HttpError(400)

    incident_event = dict(scenario["event"])
    payload = _json_body(event)
    if "params" in payload:
        if not _admin_token_ok(_headers(event).get(ADMIN_TOKEN_HEADER)):
            # Sin token valido no se admiten sustituciones: 403 generico.
            raise HttpError(403)
        overrides = payload["params"]
        if not isinstance(overrides, dict):
            raise HttpError(400)
        if not set(overrides) <= _OVERRIDE_KEYS.get(scenario_id, set()):
            # Parametro que este escenario no admite sustituir.
            raise HttpError(400)
        params = dict(incident_event.get("params") or {})
        params.update(overrides)
        try:
            params = _validate_params(scenario_id, params)
        except ValueError:
            raise HttpError(400)
        incident_event["params"] = params

    incident_id = _new_id()
    created_at = _now_iso()
    incident_event["time"] = created_at
    item = {
        "pk": f"INC#{incident_id}",
        "sk": "META",
        "gsi1pk": "INCIDENT",
        "gsi1sk": created_at,
        "id": incident_id,
        "status": "NEW",
        "scenario": scenario_id,
        "source": "demo",
        "created_at": created_at,
        "event": incident_event,
    }
    _table().put_item(Item=item)
    logger.info("incidente creado: scenario=%s", scenario_id)
    try:
        _invoke_analyzer(incident_id)
    except Exception:
        # El incidente ya existe (queda NEW) y se responde igualmente con 201:
        # el fallo de la invocacion asincrona solo va al log (hito 3).
        logger.exception("no se pudo lanzar el analisis: %s", incident_id)
    return _response(201, _incident_view(item, []))


# --- Decision y auditoria (hito 3) -------------------------------------------

def _headers(event: dict) -> dict:
    """Cabeceras en minusculas (Function URL ya las normaliza, pero por si acaso)."""
    raw = event.get("headers") or {}
    return {str(key).lower(): value for key, value in raw.items() if value is not None}


def _json_body(event: dict) -> dict:
    """Cuerpo JSON de la peticion; vacio o invalido no inventa nada."""
    raw = event.get("body")
    if event.get("isBase64Encoded") and isinstance(raw, str):
        try:
            raw = base64.b64decode(raw).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            raise HttpError(400)
    if raw in (None, ""):
        return {}
    try:
        payload = json.loads(raw)
    except ValueError:
        raise HttpError(400)
    if not isinstance(payload, dict):
        raise HttpError(400)
    return payload


def _decision_input(action: str, payload: dict) -> tuple[str, str]:
    """Valida el cuerpo de la decision: modo simulado por defecto.

    El rechazo no ejecuta nada: su modo es siempre simulado.
    """
    if action == "reject":
        mode = "simulated"
    else:
        mode = payload.get("mode") or "simulated"
        if mode not in ("simulated", "real"):
            raise HttpError(400)
    note = payload.get("note") or ""
    if not isinstance(note, str):
        raise HttpError(400)
    return mode, note.strip()[:NOTE_MAX]


def _admin_token_ok(presented: str | None) -> bool:
    """True si la cabecera coincide con el parametro SSM SecureString.

    La comparacion es en tiempo constante (hmac.compare_digest) y cualquier
    fallo (sin parametro, sin permisos) se traduce en 403 con mensaje generico.
    """
    if not presented:
        return False
    try:
        expected = _ssm().get_parameter(
            Name=os.environ["ADMIN_TOKEN_PARAM"], WithDecryption=True
        )["Parameter"]["Value"]
    except (ClientError, BotoCoreError, KeyError, TypeError):
        logger.exception("no se pudo leer el token de administrador")
        return False
    return hmac.compare_digest(
        str(presented).encode("utf-8"), str(expected).encode("utf-8")
    )


def _resource_is_lab(item: dict) -> bool:
    """True solo si el recurso del incidente tiene la etiqueta secops-lab=true.

    Se comprueba en el propio recurso (DescribeSecurityGroups / GetBucketTagging)
    antes de actuar: la etiqueta es la unica garantia de que es del laboratorio.
    """
    scenario = item.get("scenario")
    params = (item.get("event") or {}).get("params") or {}
    if scenario == "sg-ssh-abierto":
        group_id = str(params.get("group_id") or "")
        if not _SG_ID_RE.fullmatch(group_id):
            return False
        try:
            groups = _ec2().describe_security_groups(GroupIds=[group_id]).get(
                "SecurityGroups"
            ) or []
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            # Grupo inexistente o mal formado: no hay nada etiquetado que actuar.
            if code in {"InvalidGroup.NotFound", "InvalidGroupId.Malformed"}:
                return False
            raise
        if not groups:
            return False
        tags = {tag.get("Key"): tag.get("Value") for tag in groups[0].get("Tags") or []}
        return tags.get("secops-lab") == "true"
    if scenario == "bucket-publico":
        bucket = str(params.get("bucket") or "")
        if not _BUCKET_RE.fullmatch(bucket):
            return False
        try:
            tag_set = _s3().get_bucket_tagging(Bucket=bucket).get("TagSet") or []
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            # Sin etiquetas o bucket inexistente: no esta etiquetado.
            if code in {"NoSuchTagSet", "NoSuchTagSetError", "NoSuchBucket", "NotFound"}:
                return False
            raise
        tags = {tag.get("Key"): tag.get("Value") for tag in tag_set}
        return tags.get("secops-lab") == "true"
    # Escenario sin remediacion real en el catalogo.
    return False


def _validate_params(scenario_id: str, params: dict) -> dict:
    """Forma valida de los parametros, con las mismas expresiones regulares
    que la remediacion real (_SG_ID_RE, _BUCKET_RE, _CIDR_RE).

    Se usa al crear el incidente (hito 3: sustitucion con token) y antes de
    ejecutar una accion real: los datos nunca son de confianza.
    """
    if scenario_id == "sg-ssh-abierto":
        group_id = str(params.get("group_id") or "")
        protocol = params.get("protocol")
        port = params.get("port")
        cidr = str(params.get("cidr") or "")
        if not _SG_ID_RE.fullmatch(group_id) or protocol not in _PROTOCOLS:
            raise ValueError("parametros de security group invalidos")
        # DynamoDB devuelve los enteros como Decimal.
        if isinstance(port, bool) or not isinstance(port, (int, Decimal)):
            raise ValueError("puerto invalido")
        port = int(port)
        if not 0 <= port <= 65535:
            raise ValueError("puerto invalido")
        if not _CIDR_RE.fullmatch(cidr):
            raise ValueError("cidr invalido")
        return dict(params, group_id=group_id, protocol=protocol, port=port, cidr=cidr)
    if scenario_id == "bucket-publico":
        bucket = str(params.get("bucket") or "")
        if not _BUCKET_RE.fullmatch(bucket):
            raise ValueError("bucket invalido")
        return dict(params, bucket=bucket)
    raise ValueError("escenario sin parametros validables")


def _execute_remediation(item: dict) -> None:
    """Unicas acciones reales permitidas (hito 3), con los datos ya saneados.

    - ec2:RevokeSecurityGroupIngress: quita la regla que abrio el puerto.
    - s3:PutPublicAccessBlock: reactiva el bloqueo de acceso publico.
    """
    scenario = item.get("scenario")
    if scenario not in _REAL_SCENARIOS:
        raise ValueError("escenario sin remediacion real")
    params = _validate_params(
        scenario, (item.get("event") or {}).get("params") or {}
    )
    if scenario == "sg-ssh-abierto":
        _ec2().revoke_security_group_ingress(
            GroupId=params["group_id"],
            IpPermissions=[
                {
                    "IpProtocol": params["protocol"],
                    "FromPort": params["port"],
                    "ToPort": params["port"],
                    "IpRanges": [{"CidrIp": params["cidr"]}],
                }
            ],
        )
        return
    _s3().put_public_access_block(
        Bucket=params["bucket"],
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )


def _put_audit(
    pk: str,
    incident_id: str,
    action: str,
    by: str,
    mode: str,
    result: str,
    reason: str,
    note: str,
    at: str | None = None,
    aws_error_code: str | None = None,
) -> None:
    """Entrada de auditoria (sk AUDIT#<iso>): quien, modo y resultado.

    Sin datos sensibles: ni el token presentado, ni identificadores del recurso.
    `aws_error_code` es solo el codigo de error de AWS (p. ej. AccessDenied),
    nunca su mensaje.
    """
    entry = {
        "pk": pk,
        "sk": f"AUDIT#{at or _now_iso()}",
        "action": action.upper(),
        "by": by,
        "mode": mode,
        "result": result,
        "note": note,
    }
    if reason:
        entry["reason"] = reason
    if aws_error_code:
        entry["aws_error_code"] = aws_error_code
    _table().put_item(Item=entry)
    logger.info(
        "auditoria: incident=%s accion=%s resultado=%s motivo=%s",
        incident_id,
        action,
        result,
        reason or "-",
    )


def _deny(
    pk: str,
    incident_id: str,
    action: str,
    mode: str,
    reason: str,
    note: str,
    by: str,
) -> None:
    """Rechazo en modo real: se audita y se responde 403 con mensaje generico."""
    _put_audit(pk, incident_id, action, by, mode, "DENIED", reason, note)
    raise HttpError(403)


def _decide(action: str, incident_id: str, event: dict) -> dict:
    """POST /api/incidents/{id}/approve | /reject (hito 3).

    Solo desde ANALYZED y con la escritura condicionada al estado: una decision
    tardia no pisa otra posterior. El modo real exige token de administrador y
    recurso con secops-lab=true; todo resultado (ejecutado o denegado) queda en
    la auditoria del incidente.
    """
    payload = _json_body(event)
    mode, note = _decision_input(action, payload)
    headers = _headers(event)

    pk = f"INC#{incident_id}"
    item = _table().get_item(Key={"pk": pk, "sk": "META"}).get("Item")
    if item is None:
        raise HttpError(404)
    if item.get("status") != "ANALYZED":
        # Estado no permitido: 403 generico y sin auditoria (no hay decision
        # que registrar; la condicion de la escritura cubre las carreras).
        raise HttpError(403)

    by = "demo"
    if mode == "real":
        if not _admin_token_ok(headers.get(ADMIN_TOKEN_HEADER)):
            _deny(pk, incident_id, action, mode, "token_invalido", note, by)
        by = "admin"
        entry = catalog.get(item.get("scenario"))
        if entry is None or "real" not in entry["remediation"]["modes"]:
            # Catalogo acotado a modo simulado (clave-iam-nueva).
            _deny(pk, incident_id, action, mode, "modo_no_permitido", note, by)
        if not _resource_is_lab(item):
            _deny(pk, incident_id, action, mode, "recurso_sin_etiqueta", note, by)
        try:
            _execute_remediation(item)
        except ValueError:
            logger.warning("datos de remediacion invalidos: %s", incident_id)
            _deny(pk, incident_id, action, mode, "datos_invalidos", note, by)
        except ClientError as exc:
            # Sin cambio de estado: el incidente sigue ANALYZED para reintentar.
            # A la auditoria y a la respuesta solo llega el codigo de error,
            # nunca el mensaje de AWS (lleva ARNs e IDs de cuenta).
            code = str(exc.response.get("Error", {}).get("Code") or "")
            if not _AWS_ERROR_CODE_RE.fullmatch(code):
                code = "Desconocido"
            _put_audit(
                pk,
                incident_id,
                action,
                by,
                mode,
                "ERROR",
                "ejecucion_fallida",
                note,
                aws_error_code=code,
            )
            logger.exception("remediacion fallida: %s", incident_id)
            if code in REMEDIATION_DENIED_CODES:
                raise HttpError(502, REMEDIATION_DENIED_MESSAGE)
            raise HttpError(502)

    if action == "reject":
        status = "REJECTED"
    elif mode == "real":
        status = "APPROVED_EXECUTED"
    else:
        status = "APPROVED_SIMULATED"

    decided_at = _now_iso()
    decision = {"by": by, "at": decided_at, "mode": mode, "note": note}
    try:
        _table().update_item(
            Key={"pk": pk, "sk": "META"},
            UpdateExpression="SET #status = :status, #decision = :decision",
            ExpressionAttributeNames={"#status": "status", "#decision": "decision"},
            ExpressionAttributeValues={
                ":status": status,
                ":decision": decision,
                ":expected": "ANALYZED",
            },
            ConditionExpression="attribute_exists(pk) AND #status = :expected",
        )
    except ClientError as exc:
        if (
            exc.response.get("Error", {}).get("Code")
            != "ConditionalCheckFailedException"
        ):
            raise
        # Otra decision gano la carrera: ni se audita ni se pisa su resultado.
        raise HttpError(403)
    _put_audit(pk, incident_id, action, by, mode, status, "", note, at=decided_at)
    logger.info(
        "decision: incident=%s accion=%s estado=%s por=%s",
        incident_id,
        action,
        status,
        by,
    )
    view = _incident_view(
        dict(item, status=status, decision=decision), _audit_entries(pk)
    )
    return _response(200, view)


def _dispatch(method: str, path: str, event: dict) -> dict:
    parts = [part for part in path.split("/") if part]
    if parts[:1] != ["api"]:
        raise HttpError(404)

    if parts == ["api", "health"]:
        if method != "GET":
            raise HttpError(405)
        return _response(200, {"ok": True})

    if parts == ["api", "incidents"]:
        if method != "GET":
            raise HttpError(405)
        return _list_incidents()

    if len(parts) == 3 and parts[1] == "incidents":
        if method != "GET":
            raise HttpError(405)
        return _get_incident(parts[2])

    if len(parts) == 4 and parts[1] == "incidents" and parts[3] in DECISION_ACTIONS:
        if method != "POST":
            raise HttpError(405)
        return _decide(parts[3], parts[2], event)

    if len(parts) == 3 and parts[1] == "demo":
        if method != "POST":
            raise HttpError(405)
        return _create_demo_incident(parts[2], event)

    raise HttpError(404)


def handler(event: dict, context) -> dict:
    """Punto de entrada (Function URL, payload format 2.0)."""
    request_context = event.get("requestContext") or {}
    http = request_context.get("http") or {}
    method = (http.get("method") or event.get("httpMethod") or "").upper()
    path = event.get("rawPath") or event.get("path") or "/"

    try:
        return _dispatch(method, path, event)
    except HttpError as exc:
        return _error(exc.status, exc.message)
    except ClientError:
        logger.exception("fallo de AWS en %s %s", method, path)
        return _error(502)
