"""Lambda `api`: endpoints publicos del copiloto (ver docs/api-contract.md).

Notas de diseno:
- El CORS se configura en la Function URL, no aqui: si se envia tambien desde la
  funcion el navegador recibe cabeceras duplicadas y rechaza la respuesta.
- Los datos del evento entrante no son de confianza (posible inyeccion): solo se
  usan como metodo/ruta, nunca como instruccion ni como parte del prompt.
- Los mensajes de error son fijos (400, 404, 405, 502).
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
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

_TABLE = None
_LAMBDA = None
_SCENARIOS = None


class HttpError(Exception):
    """Error controlado que se traduce a una respuesta con mensaje fijo."""

    def __init__(self, status: int) -> None:
        super().__init__(ERRORS[status])
        self.status = status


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


def _error(status: int) -> dict:
    return _response(status, {"error": ERRORS[status]})


def _incident_view(item: dict, audit: list) -> dict:
    """Objeto incidente del contrato (docs/api-contract.md)."""
    return {
        "id": item.get("id"),
        "status": item.get("status"),
        "scenario": item.get("scenario"),
        "source": item.get("source"),
        "created_at": item.get("created_at"),
        "event": item.get("event"),
        "report": item.get("report"),
        "decision": item.get("decision"),
        "audit": audit,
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


def _get_incident(incident_id: str) -> dict:
    """GET /api/incidents/{id}: detalle con informe, decision y auditoria."""
    pk = f"INC#{incident_id}"
    item = _table().get_item(Key={"pk": pk, "sk": "META"}).get("Item")
    if item is None:
        raise HttpError(404)
    audit = _table().query(
        KeyConditionExpression=Key("pk").eq(pk) & Key("sk").begins_with("AUDIT#"),
        ScanIndexForward=True,
    ).get("Items", [])
    return _response(200, _incident_view(item, audit))


def _invoke_analyzer(incident_id: str) -> None:
    """Lanza el analisis de forma asincrona (InvocationType=Event, hito 2).

    El payload solo lleva el id: el escenario se lee del propio incidente.
    """
    _lambda().invoke(
        FunctionName=os.environ["ANALYZER_FUNCTION_NAME"],
        InvocationType="Event",
        Payload=json.dumps({"incident_id": incident_id}).encode("utf-8"),
    )


def _create_demo_incident(scenario_id: str) -> dict:
    """POST /api/demo/{scenario_id}: crea un incidente NEW desde scenarios.json.

    El `event.time` es la hora actual (UTC), no la fecha fija del fichero, y el
    analisis (Hito 2) se lanza de forma asincrona; su resultado queda cacheado
    por escenario.
    """
    scenario = _scenarios().get(scenario_id)
    if scenario is None:
        raise HttpError(404)
    if catalog.get(scenario_id) is None:
        # Escenario sin ficha en el catalogo: no hay tecnica ni remediacion.
        raise HttpError(400)

    incident_id = _new_id()
    created_at = _now_iso()
    incident_event = dict(scenario["event"], time=created_at)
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
        # El incidente ya existe (queda NEW): se responde con el error fijo.
        logger.exception("no se pudo lanzar el analisis: %s", incident_id)
        raise HttpError(502)
    return _response(201, _incident_view(item, []))


def _dispatch(method: str, path: str) -> dict:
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

    if len(parts) == 3 and parts[1] == "demo":
        if method != "POST":
            raise HttpError(405)
        return _create_demo_incident(parts[2])

    raise HttpError(404)


def handler(event: dict, context) -> dict:
    """Punto de entrada (Function URL, payload format 2.0)."""
    request_context = event.get("requestContext") or {}
    http = request_context.get("http") or {}
    method = (http.get("method") or event.get("httpMethod") or "").upper()
    path = event.get("rawPath") or event.get("path") or "/"

    try:
        return _dispatch(method, path)
    except HttpError as exc:
        return _error(exc.status)
    except ClientError:
        logger.exception("fallo de DynamoDB en %s %s", method, path)
        return _error(502)
