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

from secops_copilot.api import catalog, handler

REGION = "eu-north-1"
TABLE_NAME = "secops-incidents"
ANALYZER_NAME = "secops-analyzer-test"
INCIDENT_ID = "0" * 32
CREATED_AT = "2026-12-12T10:00:00Z"
PK = f"INC#{INCIDENT_ID}"
# Decision (hito 3): hora fija para validar la escritura de la auditoria.
DECIDED_AT = "2026-12-12T12:00:00Z"
TOKEN_PARAM = "/secops-copilot/admin-token"
ADMIN_TOKEN = "token-de-prueba-0001"
GROUP_ID = "sg-00000000000000000"
BUCKET = "demo-bucket-secops-lab"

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


def make_decision_event(method: str, path: str, payload=None, headers=None) -> dict:
    """Evento con cuerpo JSON y cabeceras (para approve/reject)."""
    event = make_event(method, path)
    if payload is not None:
        event["body"] = json.dumps(payload)
    if headers:
        event["headers"] = headers
    return event


def analyzed_incident(scenario_id: str = "sg-ssh-abierto", status: str = "ANALYZED") -> dict:
    """Incidente listo para decidir, tal como lo dejo el analizador."""
    scenario = handler._scenarios()[scenario_id]
    return {
        "pk": PK,
        "sk": "META",
        "gsi1pk": "INCIDENT",
        "gsi1sk": CREATED_AT,
        "id": INCIDENT_ID,
        "status": status,
        "scenario": scenario_id,
        "source": "demo",
        "created_at": CREATED_AT,
        "event": dict(scenario["event"], time=CREATED_AT),
        "report": {"severity": "HIGH", "summary": "Puerto 22 abierto", "score": 70},
        "decision": None,
    }


def audit_item(
    action: str,
    by: str,
    mode: str,
    result: str,
    note: str,
    reason: str = "",
    aws_error_code: str = "",
) -> dict:
    """Entrada de auditoria esperada (sk AUDIT#<hora de la decision>)."""
    entry = {
        "pk": PK,
        "sk": f"AUDIT#{DECIDED_AT}",
        "action": action,
        "by": by,
        "mode": mode,
        "result": result,
        "note": note,
    }
    if reason:
        entry["reason"] = reason
    if aws_error_code:
        entry["aws_error_code"] = aws_error_code
    return entry


def expected_decision_update(status: str, decision: dict) -> dict:
    """Escritura condicionada: solo se decide si el incidente sigue en ANALYZED."""
    return {
        "TableName": TABLE_NAME,
        "Key": {"pk": PK, "sk": "META"},
        "UpdateExpression": "SET #status = :status, #decision = :decision",
        "ExpressionAttributeNames": {"#status": "status", "#decision": "decision"},
        "ExpressionAttributeValues": {
            ":status": status,
            ":decision": decision,
            ":expected": "ANALYZED",
        },
        "ConditionExpression": "attribute_exists(pk) AND #status = :expected",
    }


def stub_get_incident(stubs, item: dict) -> None:
    response = {"Item": wire_item(item)} if item else {}
    stubs.add_response(
        "get_item",
        response,
        {"TableName": TABLE_NAME, "Key": {"pk": PK, "sk": "META"}},
    )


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


@pytest.fixture
def ssm_stub(monkeypatch):
    """Cliente SSM real con Stubber para el token de administrador (hito 3)."""
    client = boto3.client("ssm", region_name=REGION)
    stubber = Stubber(client)
    stubber.activate()
    monkeypatch.setattr(handler, "_ssm", lambda: client)
    monkeypatch.setenv("ADMIN_TOKEN_PARAM", TOKEN_PARAM)
    yield stubber
    stubber.deactivate()
    stubber.assert_no_pending_responses()


@pytest.fixture
def ec2_stub(monkeypatch):
    """Cliente EC2 real con Stubber: etiquetas del sg y revocacion de la regla."""
    client = boto3.client("ec2", region_name=REGION)
    stubber = Stubber(client)
    stubber.activate()
    monkeypatch.setattr(handler, "_ec2", lambda: client)
    yield stubber
    stubber.deactivate()
    stubber.assert_no_pending_responses()


@pytest.fixture
def s3_stub(monkeypatch):
    """Cliente S3 real con Stubber: etiquetas del bucket y bloqueo publico."""
    client = boto3.client("s3", region_name=REGION)
    stubber = Stubber(client)
    stubber.activate()
    monkeypatch.setattr(handler, "_s3", lambda: client)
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
    # Las claves internas pk/sk no salen en la respuesta: la hora va en `at`.
    entry = incident["audit"][0]
    assert "pk" not in entry and "sk" not in entry
    assert entry["at"] == CREATED_AT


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


def test_demo_fallo_al_lanzar_el_analisis_devuelve_201(stub, lambda_stub, monkeypatch):
    """El incidente se crea aunque falle la invocacion asincrona: se responde
    201 con el incidente en NEW y el fallo solo va al log (hito 3)."""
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

    assert response["statusCode"] == 201
    created = body(response)
    assert created["id"] == INCIDENT_ID
    assert created["status"] == "NEW"
    assert created["report"] is None


def test_demo_escenario_desconocido(stub):
    response = handler.handler(make_event("POST", "/api/demo/no-existe"), None)

    assert response["statusCode"] == 404
    assert body(response) == {"error": "Recurso no encontrado"}


# --- POST /api/demo con params sustituidos (hito 3) --------------------------

def _stub_demo_create(stubs, scenario_id: str, event: dict) -> None:
    """Escritura esperada del incidente NEW con el evento ya construido."""
    stubs.add_response(
        "put_item",
        {},
        {
            "TableName": TABLE_NAME,
            "Item": {
                "pk": f"INC#{INCIDENT_ID}",
                "sk": "META",
                "gsi1pk": "INCIDENT",
                "gsi1sk": CREATED_AT,
                "id": INCIDENT_ID,
                "status": "NEW",
                "scenario": scenario_id,
                "source": "demo",
                "created_at": CREATED_AT,
                "event": event,
            },
        },
    )


def _stub_demo_invoke(lambda_stub) -> None:
    lambda_stub.add_response(
        "invoke",
        {},
        {
            "FunctionName": ANALYZER_NAME,
            "InvocationType": "Event",
            "Payload": analyzer_payload(INCIDENT_ID),
        },
    )


def test_demo_params_sin_token_devuelve_403(stub):
    """Sin cabecera x-admin-token no se admiten params: 403 y sin escrituras."""
    response = handler.handler(
        make_decision_event(
            "POST", "/api/demo/sg-ssh-abierto", {"params": {"group_id": GROUP_ID}}
        ),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}
    # El stub de DynamoDB no tiene respuestas preparadas: no se ha escrito nada.


def test_demo_params_token_invalido_devuelve_403(stub, ssm_stub):
    """Token distinto del parametro SSM: 403 generico, sin crear el incidente."""
    _stub_token(ssm_stub, ADMIN_TOKEN)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/sg-ssh-abierto",
            {"params": {"group_id": GROUP_ID}},
            {"x-admin-token": "otro-token-distinto"},
        ),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}


def test_demo_con_token_sustituye_el_group_id(stub, ssm_stub, lambda_stub, monkeypatch):
    """Con token valido, el group_id indicado sustituye al del escenario."""
    monkeypatch.setattr(handler, "_new_id", lambda: INCIDENT_ID)
    monkeypatch.setattr(handler, "_now_iso", lambda: CREATED_AT)
    _stub_token(ssm_stub)
    scenario_event = handler._scenarios()["sg-ssh-abierto"]["event"]
    nuevo_group = "sg-1234567890abcdef0"
    expected_event = dict(scenario_event, time=CREATED_AT)
    expected_event["params"] = dict(scenario_event["params"], group_id=nuevo_group)
    _stub_demo_create(stub, "sg-ssh-abierto", expected_event)
    _stub_demo_invoke(lambda_stub)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/sg-ssh-abierto",
            {"params": {"group_id": nuevo_group}},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 201
    params = body(response)["event"]["params"]
    assert params["group_id"] == nuevo_group
    # Los demas parametros del escenario se conservan.
    assert params["protocol"] == "tcp"
    assert params["port"] == 22
    assert params["cidr"] == "0.0.0.0/0"


def test_demo_con_token_sustituye_el_bucket(stub, ssm_stub, lambda_stub, monkeypatch):
    monkeypatch.setattr(handler, "_new_id", lambda: INCIDENT_ID)
    monkeypatch.setattr(handler, "_now_iso", lambda: CREATED_AT)
    _stub_token(ssm_stub)
    scenario_event = handler._scenarios()["bucket-publico"]["event"]
    expected_event = dict(scenario_event, time=CREATED_AT)
    expected_event["params"] = dict(scenario_event["params"], bucket="otro-bucket-lab")
    _stub_demo_create(stub, "bucket-publico", expected_event)
    _stub_demo_invoke(lambda_stub)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/bucket-publico",
            {"params": {"bucket": "otro-bucket-lab"}},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 201
    params = body(response)["event"]["params"]
    assert params["bucket"] == "otro-bucket-lab"
    assert params["principal"] == "*"


def test_demo_parametro_invalido_devuelve_400(stub, ssm_stub):
    """El group_id debe cumplir _SG_ID_RE: si no, 400 y sin escrituras."""
    _stub_token(ssm_stub)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/sg-ssh-abierto",
            {"params": {"group_id": "sg-NO-VALIDO"}},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 400
    assert body(response) == {"error": "Solicitud invalida"}


def test_demo_bucket_invalido_devuelve_400(stub, ssm_stub):
    """El bucket debe cumplir _BUCKET_RE: si no, 400."""
    _stub_token(ssm_stub)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/bucket-publico",
            {"params": {"bucket": "Bucket_Con_Guiones_Saltos"}},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 400


def test_demo_parametro_no_admitido_devuelve_400(stub, ssm_stub):
    """bucket-publico no admite group_id: cada escenario tiene su allowlist."""
    _stub_token(ssm_stub)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/bucket-publico",
            {"params": {"group_id": GROUP_ID}},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 400


def test_demo_clave_iam_no_admite_sustitucion(stub, ssm_stub):
    """clave-iam-nueva no tiene remediacion real: no admite params."""
    _stub_token(ssm_stub)

    response = handler.handler(
        make_decision_event(
            "POST",
            "/api/demo/clave-iam-nueva",
            {"params": {"user_name": "otro-usuario"}},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 400


# --- POST /api/incidents/{id}/approve | /reject (hito 3) ---------------------

def _stub_audit_query(stubs, entries: list) -> None:
    stubs.add_response(
        "query",
        {"Items": [wire_item(entry) for entry in entries], "Count": len(entries), "ScannedCount": len(entries)},
        {
            "TableName": TABLE_NAME,
            "KeyConditionExpression": Key("pk").eq(PK) & Key("sk").begins_with("AUDIT#"),
            "ScanIndexForward": True,
        },
    )


def _stub_token(stubber, value: str = ADMIN_TOKEN) -> None:
    stubber.add_response(
        "get_parameter",
        {"Parameter": {"Name": TOKEN_PARAM, "Value": value, "Type": "SecureString"}},
        {"Name": TOKEN_PARAM, "WithDecryption": True},
    )


def test_approve_simulado_cambia_estado_y_audita(stub, monkeypatch):
    """Modo simulado por defecto, sin token: ANALYZED -> APPROVED_SIMULATED."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    note = "correcto para la demo"
    decision = {"by": "demo", "at": DECIDED_AT, "mode": "simulated", "note": note}
    audit = audit_item("APPROVE", "demo", "simulated", "APPROVED_SIMULATED", note)
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("update_item", {}, expected_decision_update("APPROVED_SIMULATED", decision))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})
    _stub_audit_query(stub, [audit])

    response = handler.handler(
        make_decision_event(
            "POST", f"/api/incidents/{INCIDENT_ID}/approve", {"note": note}
        ),
        None,
    )

    assert response["statusCode"] == 200
    incident = body(response)
    assert incident["status"] == "APPROVED_SIMULATED"
    assert incident["decision"] == decision
    assert [entry["result"] for entry in incident["audit"]] == ["APPROVED_SIMULATED"]
    # Auditoria sin pk/sk en la respuesta: la hora viaja en `at`.
    entry = incident["audit"][0]
    assert "pk" not in entry and "sk" not in entry
    assert entry["at"] == DECIDED_AT


def test_reject_desde_analizado(stub, monkeypatch):
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    decision = {"by": "demo", "at": DECIDED_AT, "mode": "simulated", "note": ""}
    audit = audit_item("REJECT", "demo", "simulated", "REJECTED", "")
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("update_item", {}, expected_decision_update("REJECTED", decision))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})
    _stub_audit_query(stub, [audit])

    response = handler.handler(
        make_decision_event("POST", f"/api/incidents/{INCIDENT_ID}/reject"), None
    )

    assert response["statusCode"] == 200
    incident = body(response)
    assert incident["status"] == "REJECTED"
    # El rechazo no ejecuta nada: su modo es siempre simulado.
    assert incident["decision"]["mode"] == "simulated"


def test_decide_solo_desde_analizado(stub):
    """Estado no permitido: 403 generico y sin escrituras (ni auditoria)."""
    stub_get_incident(stub, analyzed_incident(status="NEW"))

    response = handler.handler(
        make_decision_event(
            "POST", f"/api/incidents/{INCIDENT_ID}/approve", {"mode": "real"}
        ),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}


def test_decide_incidente_inexistente(stub):
    stub_get_incident(stub, None)

    response = handler.handler(
        make_decision_event("POST", f"/api/incidents/{INCIDENT_ID}/approve"), None
    )

    assert response["statusCode"] == 404
    assert body(response) == {"error": "Recurso no encontrado"}


def test_cuerpo_invalido_devuelve_400(stub):
    event = make_event("POST", f"/api/incidents/{INCIDENT_ID}/approve")
    event["body"] = "esto no es json"

    response = handler.handler(event, None)

    assert response["statusCode"] == 400
    assert body(response) == {"error": "Solicitud invalida"}


def test_modo_desconocido_devuelve_400(stub):
    response = handler.handler(
        make_decision_event(
            "POST", f"/api/incidents/{INCIDENT_ID}/approve", {"mode": "totally"}
        ),
        None,
    )

    assert response["statusCode"] == 400
    assert body(response) == {"error": "Solicitud invalida"}


def test_approve_real_sin_token_deniega_y_audita(stub, monkeypatch):
    """Sin cabecera x-admin-token: 403 generico y entrada DENIED en la auditoria."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    audit = audit_item("APPROVE", "demo", "real", "DENIED", "", reason="token_invalido")
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event("POST", f"/api/incidents/{INCIDENT_ID}/approve", {"mode": "real"}),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}
    # El token presentado nunca se guarda.


def test_approve_real_token_invalido(stub, ssm_stub, monkeypatch):
    """Comparacion en tiempo constante contra el parametro SSM: distinto -> 403."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub, ADMIN_TOKEN)
    audit = audit_item("APPROVE", "demo", "real", "DENIED", "", reason="token_invalido")
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": "otro-token-distinto"},
        ),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}


def test_approve_real_fallo_de_ssm_deniega(stub, ssm_stub, monkeypatch):
    """Sin parametro SSM accesible no hay modo real: 403 generico."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    ssm_stub.add_client_error(
        "get_parameter",
        service_error_code="ParameterNotFound",
        service_message="el parametro no existe",
        http_status_code=400,
    )
    audit = audit_item("APPROVE", "demo", "real", "DENIED", "", reason="token_invalido")
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 403


def test_approve_real_recurso_sin_etiqueta(stub, ssm_stub, ec2_stub, monkeypatch):
    """Token valido pero el security group no tiene secops-lab=true: se rechaza
    y se audita, sin llegar a revocar nada."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    ec2_stub.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": GROUP_ID,
                    "GroupName": "produccion",
                    "Tags": [{"Key": "ambiente", "Value": "produccion"}],
                }
            ]
        },
        {"GroupIds": [GROUP_ID]},
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "DENIED", "", reason="recurso_sin_etiqueta"
    )
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}
    # ec2_stub solo tenia la consulta de etiquetas: revoke no se ha llamado.


def test_bucket_sin_etiquetas_deniega(stub, ssm_stub, s3_stub, monkeypatch):
    """Bucket sin etiquetas (NoSuchTagSet): no es de laboratorio -> 403."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    s3_stub.add_client_error(
        "get_bucket_tagging",
        service_error_code="NoSuchTagSet",
        service_message="el bucket no tiene etiquetas",
        http_status_code=404,
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "DENIED", "", reason="recurso_sin_etiqueta"
    )
    stub_get_incident(stub, analyzed_incident("bucket-publico"))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 403


def test_approve_real_revoca_la_regla_del_sg(stub, ssm_stub, ec2_stub, monkeypatch):
    """Escenario completo: etiqueta correcta -> unica accion permitida en EC2."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    ec2_stub.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": GROUP_ID,
                    "GroupName": "lab",
                    "Tags": [{"Key": "secops-lab", "Value": "true"}],
                }
            ]
        },
        {"GroupIds": [GROUP_ID]},
    )
    ec2_stub.add_response(
        "revoke_security_group_ingress",
        {},
        {
            "GroupId": GROUP_ID,
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        },
    )
    decision = {"by": "admin", "at": DECIDED_AT, "mode": "real", "note": ""}
    audit = audit_item("APPROVE", "admin", "real", "APPROVED_EXECUTED", "")
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("update_item", {}, expected_decision_update("APPROVED_EXECUTED", decision))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})
    _stub_audit_query(stub, [audit])

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 200
    assert body(response)["status"] == "APPROVED_EXECUTED"
    assert body(response)["decision"]["by"] == "admin"


def test_approve_real_reactiva_el_bloqueo_publico(stub, ssm_stub, s3_stub, monkeypatch):
    """Unica accion permitida en S3: PutPublicAccessBlock con los4 bloqueos."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    s3_stub.add_response(
        "get_bucket_tagging",
        {"TagSet": [{"Key": "secops-lab", "Value": "true"}]},
        {"Bucket": BUCKET},
    )
    s3_stub.add_response(
        "put_public_access_block",
        {},
        {
            "Bucket": BUCKET,
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        },
    )
    decision = {"by": "admin", "at": DECIDED_AT, "mode": "real", "note": ""}
    audit = audit_item("APPROVE", "admin", "real", "APPROVED_EXECUTED", "")
    stub_get_incident(stub, analyzed_incident("bucket-publico"))
    stub.add_response("update_item", {}, expected_decision_update("APPROVED_EXECUTED", decision))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})
    _stub_audit_query(stub, [audit])

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 200
    assert body(response)["status"] == "APPROVED_EXECUTED"


def test_clave_iam_solo_admite_modo_simulado(stub, ssm_stub, monkeypatch):
    """El catalogo acota clave-iam-nueva a modo simulado: 403 y auditoria."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    audit = audit_item(
        "APPROVE", "admin", "real", "DENIED", "", reason="modo_no_permitido"
    )
    stub_get_incident(stub, analyzed_incident("clave-iam-nueva"))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 403


def cloudtrail_access_key_incident() -> dict:
    """Incidente de clave-iam-nueva como lo crea el recolector (hito 5): el
    usuario IAM siempre oculto y el informe con el comando del catalogo."""
    item = analyzed_incident("clave-iam-nueva")
    item["source"] = "cloudtrail"
    item["event"] = {
        "name": "CreateAccessKey",
        "time": CREATED_AT,
        "region": "us-east-1",
        "actor_type": "assumed-role",
        "actor_name": "RoleSecopsLabDemo",
        "source_ip_masked": "oculta",
        "client": "aws-cli",
        "params": {"user_name": "usuario-oculto", "status": "Active"},
    }
    item["report"] = {
        "severity": "MEDIUM",
        "summary": "Clave de acceso creada para un usuario",
        "score": 50,
        "remediation": catalog.get("clave-iam-nueva")["remediation"],
    }
    return item


def test_clave_iam_de_cloudtrail_con_usuario_oculto_deniega_el_modo_real(
    stub, ssm_stub, monkeypatch
):
    """Con el usuario oculto, el modo real sigue sin estar permitido: 403 y
    auditoria `modo_no_permitido`, sin ninguna llamada a IAM ni a otro
    servicio (no hay stub de IAM: cualquier llamada fallaria)."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    audit = audit_item("APPROVE", "admin", "real", "DENIED", "", reason="modo_no_permitido")
    stub_get_incident(stub, cloudtrail_access_key_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 403
    assert body(response) == {"error": "Prohibido"}


def test_clave_iam_de_cloudtrail_con_usuario_oculto_se_aprueba_simulado(stub, monkeypatch):
    """La decision simulada funciona igual con el usuario oculto, y el comando
    propuesto es el del catalogo, con el marcador <usuario>."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    decision = {"by": "demo", "at": DECIDED_AT, "mode": "simulated", "note": ""}
    audit = audit_item("APPROVE", "demo", "simulated", "APPROVED_SIMULATED", "")
    stub_get_incident(stub, cloudtrail_access_key_incident())
    stub.add_response("update_item", {}, expected_decision_update("APPROVED_SIMULATED", decision))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})
    _stub_audit_query(stub, [audit])

    response = handler.handler(
        make_decision_event("POST", f"/api/incidents/{INCIDENT_ID}/approve", {}),
        None,
    )

    assert response["statusCode"] == 200
    incident = body(response)
    assert incident["status"] == "APPROVED_SIMULATED"
    assert incident["event"]["params"]["user_name"] == "usuario-oculto"
    remediation = incident["report"]["remediation"]
    assert remediation["modes"] == ["simulated"]
    assert "--user-name <usuario>" in remediation["command"]
    assert "usuario-oculto" not in remediation["command"]


def test_fallo_al_ejecutar_la_remediacion_audita_y_devuelve_502(
    stub, ssm_stub, ec2_stub, monkeypatch
):
    """Si la accion real falla, el incidente sigue ANALYZED para reintentar,
    el fallo se audita como ERROR y la respuesta es el error fijo 502."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    ec2_stub.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": GROUP_ID,
                    "GroupName": "lab",
                    "Tags": [{"Key": "secops-lab", "Value": "true"}],
                }
            ]
        },
        {"GroupIds": [GROUP_ID]},
    )
    ec2_stub.add_client_error(
        "revoke_security_group_ingress",
        service_error_code="InvalidGroup.NotFound",
        service_message="el grupo no existe",
        http_status_code=400,
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "ERROR", "", reason="ejecucion_fallida",
        aws_error_code="InvalidGroup.NotFound",
    )
    stub_get_incident(stub, analyzed_incident())
    # Sin update_item: el estado no cambia.
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )

    assert response["statusCode"] == 502
    assert body(response) == {"error": "Error interno"}


# --- Remediacion real denegada por AWS -----------------------------------------

# Mensaje de AWS sintetico con lo que nunca debe salir: ARN e ID de cuenta.
FAKE_ACCOUNT = "111122223333"
FAKE_ROLE_ARN = (
    f"arn:aws:sts::{FAKE_ACCOUNT}:assumed-role/SecopsCopilotStack-ApiRole/sesion-api"
)
DENIED_AWS_MESSAGE = (
    f"User: {FAKE_ROLE_ARN} is not authorized to perform: "
    f"s3:PutBucketPublicAccessBlock on resource: arn:aws:s3:::{BUCKET} "
    "because no identity-based policy allows the action"
)
DENIED_RESPONSE = {
    "error": (
        "AWS denegó la remediación real. Revisa la etiqueta secops-lab y, "
        "en buckets, ABAC activado."
    )
}


def _approve_real():
    return handler.handler(
        make_decision_event(
            "POST",
            f"/api/incidents/{INCIDENT_ID}/approve",
            {"mode": "real"},
            {"x-admin-token": ADMIN_TOKEN},
        ),
        None,
    )


def _record_dynamodb_calls() -> list:
    """Operaciones enviadas a DynamoDB (para comprobar que no hay UpdateItem)."""
    calls = []
    # before-parameter-build se emite antes de que el Stubber responda (este lo
    # hace en before-call y corta la cadena de eventos).
    handler._table().meta.client.meta.events.register(
        "before-parameter-build.dynamodb.*",
        lambda model, **kwargs: calls.append(model.name),
    )
    return calls


def _stub_sg_lab(ec2_stub) -> None:
    ec2_stub.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": GROUP_ID,
                    "GroupName": "lab",
                    "Tags": [{"Key": "secops-lab", "Value": "true"}],
                }
            ]
        },
        {"GroupIds": [GROUP_ID]},
    )


def _assert_denied(response, calls) -> None:
    assert response["statusCode"] == 502
    assert body(response) == DENIED_RESPONSE
    # Ni ARN, ni cuenta, ni el mensaje original de AWS en la respuesta.
    assert "arn:" not in response["body"]
    assert FAKE_ACCOUNT not in response["body"]
    assert "not authorized" not in response["body"]
    # El incidente sigue ANALYZED: no hubo ninguna escritura de estado.
    assert "UpdateItem" not in calls
    assert calls.count("PutItem") == 1  # solo la auditoria


@pytest.mark.parametrize("code", ["AccessDenied", "AccessDeniedException"])
def test_s3_access_denied_devuelve_502_con_aviso_y_audita(
    stub, ssm_stub, s3_stub, monkeypatch, code
):
    """Bucket etiquetado pero sin ABAC (o sin permiso IAM): AWS deniega
    PutPublicAccessBlock. 502 con aviso fijo, incidente ANALYZED y auditoria
    ERROR/ejecucion_fallida con solo el codigo de error."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    calls = _record_dynamodb_calls()
    _stub_token(ssm_stub)
    s3_stub.add_response(
        "get_bucket_tagging",
        {"TagSet": [{"Key": "secops-lab", "Value": "true"}]},
        {"Bucket": BUCKET},
    )
    s3_stub.add_client_error(
        "put_public_access_block",
        service_error_code=code,
        service_message=DENIED_AWS_MESSAGE,
        http_status_code=403,
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "ERROR", "", reason="ejecucion_fallida",
        aws_error_code=code,
    )
    stub_get_incident(stub, analyzed_incident("bucket-publico"))
    # El Stubber valida el Item exacto: la auditoria no lleva el mensaje de AWS.
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = _approve_real()

    _assert_denied(response, calls)


@pytest.mark.parametrize("code", ["AccessDenied", "UnauthorizedOperation"])
def test_sg_access_denied_devuelve_502_con_aviso_y_audita(
    stub, ssm_stub, ec2_stub, monkeypatch, code
):
    """EC2 deniega RevokeSecurityGroupIngress (EC2 suele responder
    UnauthorizedOperation): mismo tratamiento que en S3."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    calls = _record_dynamodb_calls()
    _stub_token(ssm_stub)
    _stub_sg_lab(ec2_stub)
    ec2_stub.add_client_error(
        "revoke_security_group_ingress",
        service_error_code=code,
        service_message=DENIED_AWS_MESSAGE.replace(
            "s3:PutBucketPublicAccessBlock", "ec2:RevokeSecurityGroupIngress"
        ),
        http_status_code=403,
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "ERROR", "", reason="ejecucion_fallida",
        aws_error_code=code,
    )
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = _approve_real()

    _assert_denied(response, calls)


def test_otro_client_error_502_generico_sin_detalles(stub, ssm_stub, s3_stub, monkeypatch):
    """Un ClientError que no es de denegacion: 502 con el mensaje generico,
    sin el mensaje de AWS, y auditoria con el codigo."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    calls = _record_dynamodb_calls()
    _stub_token(ssm_stub)
    s3_stub.add_response(
        "get_bucket_tagging",
        {"TagSet": [{"Key": "secops-lab", "Value": "true"}]},
        {"Bucket": BUCKET},
    )
    s3_stub.add_client_error(
        "put_public_access_block",
        service_error_code="ServiceUnavailable",
        service_message=f"Fallo interno en arn:aws:s3:::{BUCKET} de {FAKE_ACCOUNT}",
        http_status_code=503,
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "ERROR", "", reason="ejecucion_fallida",
        aws_error_code="ServiceUnavailable",
    )
    stub_get_incident(stub, analyzed_incident("bucket-publico"))
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = _approve_real()

    assert response["statusCode"] == 502
    assert body(response) == {"error": "Error interno"}
    assert "arn:" not in response["body"]
    assert FAKE_ACCOUNT not in response["body"]
    assert "UpdateItem" not in calls


def test_codigo_de_error_con_forma_rara_no_pasa_a_la_auditoria(
    stub, ssm_stub, ec2_stub, monkeypatch
):
    """Si el codigo de AWS no tiene forma de codigo, se audita "Desconocido"."""
    monkeypatch.setattr(handler, "_now_iso", lambda: DECIDED_AT)
    _stub_token(ssm_stub)
    _stub_sg_lab(ec2_stub)
    ec2_stub.add_client_error(
        "revoke_security_group_ingress",
        service_error_code=f"arn:aws:iam::{FAKE_ACCOUNT}:role/x",
        http_status_code=400,
    )
    audit = audit_item(
        "APPROVE", "admin", "real", "ERROR", "", reason="ejecucion_fallida",
        aws_error_code="Desconocido",
    )
    stub_get_incident(stub, analyzed_incident())
    stub.add_response("put_item", {}, {"TableName": TABLE_NAME, "Item": audit})

    response = _approve_real()

    assert response["statusCode"] == 502
    assert body(response) == {"error": "Error interno"}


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
