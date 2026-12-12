"""Tests de la Lambda `api` con clientes boto3 reales y botocore.stub.Stubber.

Stubber valida la forma real de los parametros que se envian a DynamoDB;
un mock no la valida (AGENTS.md).
"""

import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from boto3.dynamodb.conditions import Key
from boto3.dynamodb.types import TypeSerializer
from botocore.stub import Stubber

from secops_copilot.api import handler

REGION = "eu-north-1"
TABLE_NAME = "secops-incidents"
ANALYZER_NAME = "secops-analyzer-test"
INCIDENT_ID = "0" * 32
CREATED_AT = "2026-12-12T10:00:00Z"

_SERIALIZER = TypeSerializer()


def wire_item(item: dict) -> dict:
    """Item en formato AttributeValue: asi devuelve la respuesta el cliente de bajo nivel."""
    return {key: _SERIALIZER.serialize(value) for key, value in item.items()}


def analyzer_payload(incident_id: str) -> bytes:
    """Payload JSON de la invocacion asincrona del analizador."""
    return json.dumps({"incident_id": incident_id}).encode("utf-8")


def make_event(method: str, path: str) -> dict:
    """Evento de Function URL (payload format 2.0), sin datos sensibles."""
    return {
        "version": "2.0",
        "routeKey": f"{method} {path}",
        "rawPath": path,
        "headers": {},
        "requestContext": {"http": {"method": method, "path": path}},
        "isBase64Encoded": False,
    }


def body(response: dict):
    return json.loads(response["body"])


@pytest.fixture
def stub(monkeypatch):
    """Tabla real de boto3 con su cliente stubbed e inyectada en el handler."""
    table = boto3.resource("dynamodb", region_name=REGION).Table(TABLE_NAME)
    stubber = Stubber(table.meta.client)
    stubber.activate()
    monkeypatch.setattr(handler, "_table", lambda: table)
    yield stubber
    stubber.deactivate()
    # Toda respuesta preparada debe haberse consumido: si no, hubo llamadas de mas.
    stubber.assert_no_pending_responses()


@pytest.fixture
def lambda_stub(monkeypatch):
    """Cliente Lambda real con Stubber para la invocacion asincrona del analizador."""
    client = boto3.client("lambda", region_name=REGION)
    stubber = Stubber(client)
    stubber.activate()
    monkeypatch.setattr(handler, "_lambda", lambda: client)
    monkeypatch.setenv("ANALYZER_FUNCTION_NAME", ANALYZER_NAME)
    yield stubber
    stubber.deactivate()
    stubber.assert_no_pending_responses()


# --- GET /api/health --------------------------------------------------------

def test_health_ok_sin_llamadas_a_dynamodb(stub):
    response = handler.handler(make_event("GET", "/api/health"), None)

    assert response["statusCode"] == 200
    assert body(response) == {"ok": True}
    assert response["headers"]["content-type"].startswith("application/json")
    # El CORS lo anade la Function URL: no debe duplicarse en la respuesta.
    assert not any(h.lower().startswith("access-control") for h in response["headers"])


# --- GET /api/incidents -----------------------------------------------------

def test_lista_incidents_mas_nuevos_primero(stub):
    newer = {
        "pk": "INC#b",
        "sk": "META",
        "id": "b",
        "status": "NEW",
        "scenario": "bucket-publico",
        "source": "demo",
        "created_at": "2026-12-12T10:00:00Z",
        "event": {"name": "PutBucketPolicy"},
    }
    older = dict(newer, pk="INC#a", id="a", created_at="2026-12-12T09:00:00Z")
    stub.add_response(
        "query",
        {
            "Items": [wire_item(newer), wire_item(older)],
            "Count": 2,
            "ScannedCount": 2,
        },
        {
            "TableName": TABLE_NAME,
            "IndexName": "GSI1",
            "KeyConditionExpression": Key("gsi1pk").eq("INCIDENT"),
            "ScanIndexForward": False,
            "Limit": 50,
        },
    )

    response = handler.handler(make_event("GET", "/api/incidents"), None)

    assert response["statusCode"] == 200
    incidents = body(response)["incidents"]
    assert [incident["id"] for incident in incidents] == ["b", "a"]
    assert incidents[0]["report"] is None
    assert incidents[0]["decision"] is None
    assert incidents[0]["audit"] == []


def test_lista_vacia(stub):
    stub.add_response(
        "query",
        {"Items": [], "Count": 0, "ScannedCount": 0},
        {
            "TableName": TABLE_NAME,
            "IndexName": "GSI1",
            "KeyConditionExpression": Key("gsi1pk").eq("INCIDENT"),
            "ScanIndexForward": False,
            "Limit": 50,
        },
    )

    response = handler.handler(make_event("GET", "/api/incidents"), None)

    assert response["statusCode"] == 200
    assert body(response) == {"incidents": []}


# --- GET /api/incidents/{id} ------------------------------------------------

def test_detalle_con_informe_decision_y_auditoria(stub):
    item = {
        "pk": "INC#abc",
        "sk": "META",
        "id": "abc",
        "status": "ANALYZED",
        "scenario": "sg-ssh-abierto",
        "source": "demo",
        "created_at": CREATED_AT,
        "event": {"name": "AuthorizeSecurityGroupIngress"},
        "report": {
            "severity": "HIGH",
            "summary": "Puerto 22 abierto a 0.0.0.0/0",
            "mitre": {"id": "T1133", "name": "External Remote Services"},
            "usage": {"input_tokens": 120, "output_tokens": 80},
        },
        "decision": {"by": "demo", "at": CREATED_AT, "mode": "simulated", "note": ""},
    }
    audit = {
        "pk": "INC#abc",
        "sk": f"AUDIT#{CREATED_AT}",
        "action": "CREATED",
    }
    stub.add_response(
        "get_item",
        {"Item": wire_item(item)},
        {"TableName": TABLE_NAME, "Key": {"pk": "INC#abc", "sk": "META"}},
    )
    stub.add_response(
        "query",
        {"Items": [wire_item(audit)], "Count": 1, "ScannedCount": 1},
        {
            "TableName": TABLE_NAME,
            "KeyConditionExpression": Key("pk").eq("INC#abc")
            & Key("sk").begins_with("AUDIT#"),
            "ScanIndexForward": True,
        },
    )

    response = handler.handler(make_event("GET", "/api/incidents/abc"), None)

    assert response["statusCode"] == 200
    incident = body(response)
    assert incident["status"] == "ANALYZED"
    assert incident["report"]["mitre"]["id"] == "T1133"
    assert incident["decision"]["mode"] == "simulated"
    assert [entry["action"] for entry in incident["audit"]] == ["CREATED"]


def test_detalle_no_encontrado(stub):
    stub.add_response(
        "get_item",
        {},
        {"TableName": TABLE_NAME, "Key": {"pk": "INC#nope", "sk": "META"}},
    )

    response = handler.handler(make_event("GET", "/api/incidents/nope"), None)

    assert response["statusCode"] == 404
    assert body(response) == {"error": "Recurso no encontrado"}


# --- POST /api/demo/{scenario_id} -------------------------------------------

def test_demo_crea_incidente_new(stub, lambda_stub, monkeypatch):
    monkeypatch.setattr(handler, "_new_id", lambda: INCIDENT_ID)
    monkeypatch.setattr(handler, "_now_iso", lambda: CREATED_AT)

    scenario_event = handler._scenarios()["sg-ssh-abierto"]["event"]
    expected_item = {
        "pk": f"INC#{INCIDENT_ID}",
        "sk": "META",
        "gsi1pk": "INCIDENT",
        "gsi1sk": CREATED_AT,
        "id": INCIDENT_ID,
        "status": "NEW",
        "scenario": "sg-ssh-abierto",
        "source": "demo",
        "created_at": CREATED_AT,
        # La hora del evento es la de creacion, no la fija de scenarios.json.
        "event": dict(scenario_event, time=CREATED_AT),
    }
    stub.add_response(
        "put_item", {}, {"TableName": TABLE_NAME, "Item": expected_item}
    )
    lambda_stub.add_response(
        "invoke",
        {},
        {
            "FunctionName": ANALYZER_NAME,
            "InvocationType": "Event",
            "Payload": analyzer_payload(INCIDENT_ID),
        },
    )

    response = handler.handler(
        make_event("POST", "/api/demo/sg-ssh-abierto"), None
    )

    assert response["statusCode"] == 201
    created = body(response)
    assert created["id"] == INCIDENT_ID
    assert created["status"] == "NEW"
    assert created["source"] == "demo"
    assert created["scenario"] == "sg-ssh-abierto"
    assert created["created_at"] == CREATED_AT
    assert created["event"]["time"] == CREATED_AT
    assert created["event"]["params"] == {
        "group_id": "sg-00000000000000000",
        "protocol": "tcp",
        "port": 22,
        "cidr": "0.0.0.0/0",
    }
    # Todavia no hay analisis ni decision (el analisis llega del Hito 2).
    assert created["report"] is None
    assert created["decision"] is None
    assert created["audit"] == []


def test_demo_event_time_es_la_hora_actual_utc(stub, lambda_stub, monkeypatch):
    """Sin parchear _now_iso: la hora del evento debe ser la real (UTC)."""
    monkeypatch.setattr(handler, "_new_id", lambda: INCIDENT_ID)
    stub.add_response("put_item", {})
    lambda_stub.add_response(
        "invoke",
        {},
        {
            "FunctionName": ANALYZER_NAME,
            "InvocationType": "Event",
            "Payload": analyzer_payload(INCIDENT_ID),
        },
    )
    antes = datetime.now(timezone.utc) - timedelta(seconds=10)

    response = handler.handler(make_event("POST", "/api/demo/sg-ssh-abierto"), None)

    despues = datetime.now(timezone.utc) + timedelta(seconds=10)
    event_time = datetime.strptime(
        body(response)["event"]["time"], "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=timezone.utc)
    assert antes <= event_time <= despues
    # No es la fecha fija del fichero de escenarios.
    fija = datetime.strptime(
        handler._scenarios()["sg-ssh-abierto"]["event"]["time"], "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=timezone.utc)
    assert event_time != fija


def test_demo_crea_incidente_para_cada_escenario(stub, lambda_stub, monkeypatch):
    """Los 3 escenarios sinteticos crean un incidente NEW y lanzan el analisis."""
    for scenario_id in ("sg-ssh-abierto", "bucket-publico", "clave-iam-nueva"):
        monkeypatch.setattr(handler, "_new_id", lambda: INCIDENT_ID)
        monkeypatch.setattr(handler, "_now_iso", lambda: CREATED_AT)
        expected_item = {
            "pk": f"INC#{INCIDENT_ID}",
            "sk": "META",
            "gsi1pk": "INCIDENT",
            "gsi1sk": CREATED_AT,
            "id": INCIDENT_ID,
            "status": "NEW",
            "scenario": scenario_id,
            "source": "demo",
            "created_at": CREATED_AT,
            "event": dict(handler._scenarios()[scenario_id]["event"], time=CREATED_AT),
        }
        stub.add_response(
            "put_item", {}, {"TableName": TABLE_NAME, "Item": expected_item}
        )
        lambda_stub.add_response(
            "invoke",
            {},
            {
                "FunctionName": ANALYZER_NAME,
                "InvocationType": "Event",
                "Payload": analyzer_payload(INCIDENT_ID),
            },
        )

        response = handler.handler(make_event("POST", f"/api/demo/{scenario_id}"), None)

        assert response["statusCode"] == 201
        assert body(response)["scenario"] == scenario_id
        assert body(response)["status"] == "NEW"


def test_demo_fallo_al_lanzar_el_analisis_devuelve_502(stub, lambda_stub, monkeypatch):
    """El incidente queda creado (NEW) pero la invocacion fallida se traduce
    en el error fijo 502."""
    monkeypatch.setattr(handler, "_new_id", lambda: INCIDENT_ID)
    monkeypatch.setattr(handler, "_now_iso", lambda: CREATED_AT)
    stub.add_response("put_item", {})
    lambda_stub.add_client_error(
        "invoke",
        service_error_code="TooManyRequestsException",
        service_message="limite de invocaciones",
        http_status_code=400,
    )

    response = handler.handler(make_event("POST", "/api/demo/sg-ssh-abierto"), None)

    assert response["statusCode"] == 502
    assert body(response) == {"error": "Error interno"}


def test_demo_escenario_desconocido(stub):
    response = handler.handler(make_event("POST", "/api/demo/no-existe"), None)

    assert response["statusCode"] == 404
    assert body(response) == {"error": "Recurso no encontrado"}


# --- Errores ----------------------------------------------------------------

@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/api/health"),
        ("DELETE", "/api/incidents"),
        ("GET", "/api/demo/sg-ssh-abierto"),
        ("PUT", "/api/incidents/abc"),
    ],
)
def test_metodo_no_permitido(stub, method, path):
    response = handler.handler(make_event(method, path), None)

    assert response["statusCode"] == 405
    assert body(response) == {"error": "Metodo no permitido"}


@pytest.mark.parametrize("path", ["/", "/otra", "/api", "/api/demo", "/api/incidents/abc/x"])
def test_ruta_desconocida(stub, path):
    response = handler.handler(make_event("GET", path), None)

    assert response["statusCode"] == 404
    assert body(response) == {"error": "Recurso no encontrado"}


def test_fallo_de_dynamodb_devuelve_502(stub):
    stub.add_client_error(
        "get_item",
        service_error_code="ProvisionedThroughputExceededException",
        service_message="tabla saturada",
        http_status_code=400,
    )

    response = handler.handler(make_event("GET", "/api/incidents/abc"), None)

    assert response["statusCode"] == 502
    assert body(response) == {"error": "Error interno"}
