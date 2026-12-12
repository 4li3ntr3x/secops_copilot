"""Tests de la Lambda `analyzer` con clientes boto3 reales y botocore.stub.Stubber.

Stubber valida la forma real de los parametros que se envian a DynamoDB y a
Bedrock Converse (AGENTS.md: un mock no la valida).
"""

import json
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from boto3.dynamodb.types import TypeSerializer
from botocore.stub import Stubber

from secops_copilot import sanitize
from secops_copilot.analyzer import handler as analyzer

REGION = "eu-north-1"
TABLE_NAME = "secops-incidents"
MODEL_ID = "eu.amazon.nova-2-lite-v1:0"
PRICE_IN = "0.30"
PRICE_OUT = "2.50"
INCIDENT_ID = "0" * 32
PK = f"INC#{INCIDENT_ID}"
SCENARIO = "sg-ssh-abierto"
CREATED_AT = "2026-12-12T10:00:00Z"
CACHED_AT = "2026-12-12T11:00:00Z"

SCENARIOS_PATH = (
    Path(__file__).resolve().parents[2] / "secops_copilot" / "api" / "scenarios.json"
)

_SERIALIZER = TypeSerializer()


def wire_item(item: dict) -> dict:
    """Item en formato AttributeValue: asi lo devuelve el cliente de bajo nivel."""
    return {key: _SERIALIZER.serialize(value) for key, value in item.items()}


def incident(status: str = "NEW") -> dict:
    """Incidente como lo crea la API (event.time = hora de creacion)."""
    scenario = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))[SCENARIO]
    return {
        "pk": PK,
        "sk": "META",
        "gsi1pk": "INCIDENT",
        "gsi1sk": CREATED_AT,
        "id": INCIDENT_ID,
        "status": status,
        "scenario": SCENARIO,
        "source": "demo",
        "created_at": CREATED_AT,
        "event": dict(scenario["event"], time=CREATED_AT),
    }


def converse_response(
    severity="LOW",
    summary="Security group con el puerto 22 abierto a 0.0.0.0/0",
    score=40,
    input_tokens=1200,
    output_tokens=180,
    stop_reason="tool_use",
):
    """Respuesta de Converse con la llamada a la herramienta del informe."""
    return {
        "output": {
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "toolUse": {
                            "toolUseId": "tool-0001",
                            "name": analyzer.TOOL_NAME,
                            "input": {
                                "severity": severity,
                                "summary": summary,
                                "score": score,
                            },
                        }
                    }
                ],
            }
        },
        "stopReason": stop_reason,
        "usage": {
            "inputTokens": input_tokens,
            "outputTokens": output_tokens,
            "totalTokens": input_tokens + output_tokens,
        },
        "metrics": {"latencyMs": 812},
    }


def expected_converse(item: dict) -> dict:
    """Parametros exactos de Converse: tool use forzado y maxTokens limitado."""
    safe_event = sanitize.sanitize_event(item["event"])
    return {
        "modelId": MODEL_ID,
        "system": [{"text": analyzer.SYSTEM_PROMPT}],
        "messages": [
            {"role": "user", "content": [{"text": analyzer.build_prompt(safe_event)}]}
        ],
        "toolConfig": {
            "tools": [analyzer.TOOL_SPEC],
            "toolChoice": {"tool": {"name": analyzer.TOOL_NAME}},
        },
        "inferenceConfig": {"maxTokens": analyzer.MAX_TOKENS},
    }


def expected_update(status: str, report: dict) -> dict:
    """Parametros exactos de la transicion de estado (solo desde NEW)."""
    return {
        "TableName": TABLE_NAME,
        "Key": {"pk": PK, "sk": "META"},
        "UpdateExpression": "SET #status = :status, #report = :report",
        "ExpressionAttributeNames": {"#status": "status", "#report": "report"},
        "ExpressionAttributeValues": {
            ":status": status,
            ":report": report,
            ":expected": "NEW",
        },
        "ConditionExpression": "attribute_exists(pk) AND #status = :expected",
    }


def stub_incident(stubs, item: dict | None = None) -> None:
    item = incident() if item is None else item
    response = {"Item": wire_item(item)} if item else {}
    stubs.ddb.add_response(
        "get_item",
        response,
        {"TableName": TABLE_NAME, "Key": {"pk": PK, "sk": "META"}},
    )


def stub_cache(stubs, item: dict | None = None) -> None:
    response = {"Item": wire_item(item)} if item else {}
    stubs.ddb.add_response(
        "get_item",
        response,
        {"TableName": TABLE_NAME, "Key": {"pk": f"CACHE#{SCENARIO}", "sk": "META"}},
    )


@pytest.fixture
def stubs(monkeypatch):
    """Clientes reales (DynamoDB y bedrock-runtime) con Stubber inyectados."""
    table = boto3.resource("dynamodb", region_name=REGION).Table(TABLE_NAME)
    ddb_stub = Stubber(table.meta.client)
    ddb_stub.activate()
    bedrock = boto3.client("bedrock-runtime", region_name=REGION)
    bedrock_stub = Stubber(bedrock)
    bedrock_stub.activate()

    monkeypatch.setattr(analyzer, "_table", lambda: table)
    monkeypatch.setattr(analyzer, "_bedrock", lambda: bedrock)
    monkeypatch.setenv("TABLE_NAME", TABLE_NAME)
    monkeypatch.setenv("MODEL_ID", MODEL_ID)
    monkeypatch.setenv("PRICE_IN_PER_M", PRICE_IN)
    monkeypatch.setenv("PRICE_OUT_PER_M", PRICE_OUT)
    # Hora fija para poder validar la escritura de la cache.
    monkeypatch.setattr(analyzer, "_now_iso", lambda: CACHED_AT)

    yield SimpleNamespace(ddb=ddb_stub, bedrock=bedrock_stub)

    ddb_stub.deactivate()
    bedrock_stub.deactivate()
    # Toda respuesta preparada debe haberse consumido: si no, hubo llamadas de mas.
    ddb_stub.assert_no_pending_responses()
    bedrock_stub.assert_no_pending_responses()


def payload() -> dict:
    return {"incident_id": INCIDENT_ID}


# --- Converse con tool use forzado -------------------------------------------

def test_converse_forzado_informe_del_catalogo_y_coste(stubs):
    item = incident()
    report = {
        # El modelo dice LOW; la severidad minima del catalogo es HIGH.
        "severity": "HIGH",
        "summary": "Security group con el puerto 22 abierto a 0.0.0.0/0",
        "score": 40,
        "mitre": {
            "id": "T1133",
            "name": "External Remote Services",
            "url": "https://attack.mitre.org/techniques/T1133/",
        },
        "remediation": {
            "command": (
                "aws ec2 revoke-security-group-ingress --group-id <sg> "
                "--protocol tcp --port 22 --cidr 0.0.0.0/0"
            ),
            "modes": ["simulated", "real"],
        },
        "model_id": MODEL_ID,
        # coste desde usage: 1200 * 0,30 + 180 * 2,50 = 810 USD por millon.
        "usage": {
            "input_tokens": 1200,
            "output_tokens": 180,
            "cost_usd": Decimal("0.00081000"),
        },
    }
    stub_incident(stubs)
    stub_cache(stubs)  # cache miss
    stubs.bedrock.add_response("converse", converse_response(), expected_converse(item))
    stubs.ddb.add_response(
        "put_item",
        {},
        {
            "TableName": TABLE_NAME,
            "Item": {
                "pk": f"CACHE#{SCENARIO}",
                "sk": "META",
                "scenario": SCENARIO,
                "cached_at": CACHED_AT,
                "severity": "LOW",
                "summary": "Security group con el puerto 22 abierto a 0.0.0.0/0",
                "score": 40,
                "model_id": MODEL_ID,
            },
        },
    )
    stubs.ddb.add_response("update_item", {}, expected_update("ANALYZED", report))

    result = analyzer.handler(payload(), None)

    assert result == {
        "incident_id": INCIDENT_ID,
        "status": "ANALYZED",
        "severity": "HIGH",
        "score": 40,
    }


def test_parametros_de_converse_limitan_coste_y_herramienta(stubs):
    """El esquema, la herramienta forzada y maxTokens viajan en cada llamada."""
    item = incident()
    stub_incident(stubs)
    stub_cache(stubs)
    expected = expected_converse(item)
    # Se comprueba la forma literal, sin derivarla de la implementacion.
    assert expected["toolConfig"]["toolChoice"] == {
        "tool": {"name": "registrar_informe"}
    }
    assert expected["inferenceConfig"] == {"maxTokens": 512}
    schema = expected["toolConfig"]["tools"][0]["toolSpec"]["inputSchema"]["json"]
    assert schema["required"] == ["severity", "summary", "score"]
    assert schema["properties"]["severity"]["enum"] == [
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]
    assert schema["properties"]["score"] == {
        "type": "integer",
        "minimum": 0,
        "maximum": 100,
        "description": "Puntuacion de riesgo de 0 a 100",
    }
    stubs.bedrock.add_response("converse", converse_response(), expected)
    stubs.ddb.add_response("put_item", {}, None)
    stubs.ddb.add_response("update_item", {}, None)

    analyzer.handler(payload(), None)


# --- Cache por escenario -----------------------------------------------------

def test_cache_por_escenario_no_vuelve_a_llamar_a_bedrock(stubs):
    cached = {
        "pk": f"CACHE#{SCENARIO}",
        "sk": "META",
        "scenario": SCENARIO,
        "cached_at": CACHED_AT,
        "severity": "LOW",  # tambien se aplica el suelo del catalogo
        "summary": "Analisis cacheado del escenario",
        "score": 40,
        "model_id": MODEL_ID,
    }
    report = {
        "severity": "HIGH",
        "summary": "Analisis cacheado del escenario",
        "score": 40,
        "mitre": {
            "id": "T1133",
            "name": "External Remote Services",
            "url": "https://attack.mitre.org/techniques/T1133/",
        },
        "remediation": {
            "command": (
                "aws ec2 revoke-security-group-ingress --group-id <sg> "
                "--protocol tcp --port 22 --cidr 0.0.0.0/0"
            ),
            "modes": ["simulated", "real"],
        },
        "model_id": MODEL_ID,
        # Sin llamada al modelo: coste cero.
        "usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": Decimal("0")},
    }
    stub_incident(stubs)
    stub_cache(stubs, cached)
    # No hay respuesta preparada para `converse`: si se llamara, el test fallaria.
    stubs.ddb.add_response("update_item", {}, expected_update("ANALYZED", report))

    result = analyzer.handler(payload(), None)

    assert result["status"] == "ANALYZED"
    assert result["severity"] == "HIGH"


def test_incidente_de_cloudtrail_no_usa_la_cache(stubs):
    """Un evento real (source=cloudtrail) siempre pasa por el modelo.

    No hay `get_item` de CACHE# ni `put_item` de la cache: el Stubber falla si
    el analizador hace llamadas que no se han preparado, y el fixture comprueba
    que no queda ninguna pendiente.
    """
    item = dict(incident(), source="cloudtrail")
    stub_incident(stubs, item)
    stubs.bedrock.add_response("converse", converse_response(), expected_converse(item))
    stubs.ddb.add_response("update_item", {}, None)

    result = analyzer.handler(payload(), None)

    assert result["status"] == "ANALYZED"
    assert result["severity"] == "HIGH"  # suelo del catalogo


def test_cache_es_best_effort(stubs):
    """Si la cache no se puede guardar, el analisis sigue siendo ANALYZED."""
    stub_incident(stubs)
    stub_cache(stubs)
    stubs.bedrock.add_response(
        "converse", converse_response(), expected_converse(incident())
    )
    stubs.ddb.add_client_error(
        "put_item",
        service_error_code="ProvisionedThroughputExceededException",
        service_message="tabla saturada",
        http_status_code=400,
    )
    stubs.ddb.add_response("update_item", {}, None)

    result = analyzer.handler(payload(), None)

    assert result["status"] == "ANALYZED"


# --- Fallos de Bedrock -------------------------------------------------------

def test_fallo_de_bedrock_marca_failed_con_mensaje_generico(stubs):
    stub_incident(stubs)
    stub_cache(stubs)
    stubs.bedrock.add_client_error(
        "converse",
        service_error_code="ThrottlingException",
        service_message="limite de tasa alcanzado",
        http_status_code=400,
    )
    stubs.ddb.add_response(
        "update_item",
        {},
        expected_update("FAILED", {"error": analyzer.FAILED_MESSAGE}),
    )

    result = analyzer.handler(payload(), None)

    assert result == {"incident_id": INCIDENT_ID, "status": "FAILED"}
    # El mensaje es generico: no se cuela el detalle del servicio.
    assert analyzer.FAILED_MESSAGE == "No se pudo completar el analisis"


def test_respuesta_sin_llamada_a_herramienta_marca_failed(stubs):
    """Texto libre del modelo (sin tool use) no se acepta como informe."""
    stub_incident(stubs)
    stub_cache(stubs)
    stubs.bedrock.add_response(
        "converse",
        converse_response(stop_reason="end_turn"),
        expected_converse(incident()),
    )
    stubs.ddb.add_response(
        "update_item",
        {},
        expected_update("FAILED", {"error": analyzer.FAILED_MESSAGE}),
    )

    result = analyzer.handler(payload(), None)

    assert result["status"] == "FAILED"


# --- Escrituras condicionadas ------------------------------------------------

def test_no_sobreescribe_si_el_estado_cambio(stubs):
    """Si el incidente ya no esta en NEW, no se pisa (ni se marca FAILED)."""
    stub_incident(stubs)
    stub_cache(stubs, {
        "pk": f"CACHE#{SCENARIO}",
        "sk": "META",
        "scenario": SCENARIO,
        "severity": "HIGH",
        "summary": "Analisis cacheado",
        "score": 40,
        "model_id": MODEL_ID,
    })
    stubs.ddb.add_client_error(
        "update_item",
        service_error_code="ConditionalCheckFailedException",
        service_message="estado distinto de NEW",
        http_status_code=400,
    )

    result = analyzer.handler(payload(), None)

    assert result == {"incident_id": INCIDENT_ID, "status": "SKIPPED"}


# --- Payload e incidente -----------------------------------------------------

def test_payload_invalido_no_toca_dynamodb(stubs):
    for bad in (None, "INC#x", {"incident_id": "no-hex"}, {"otro": "campo"}):
        result = analyzer.handler(bad, None)

        assert result["status"] == "REJECTED"
    # Sin respuestas preparadas: no ha habido ninguna llamada a AWS.


def test_incidente_inexistente_no_se_modifica(stubs):
    stubs.ddb.add_response(
        "get_item", {}, {"TableName": TABLE_NAME, "Key": {"pk": PK, "sk": "META"}}
    )

    result = analyzer.handler(payload(), None)

    assert result == {
        "status": "REJECTED",
        "reason": "incidente no encontrado",
    }


# --- Prompt y saneado --------------------------------------------------------

def test_prompt_delimita_el_evento_y_no_trae_datos_sensibles():
    scenario = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))[
        "clave-iam-nueva"
    ]
    prompt = analyzer.build_prompt(sanitize.sanitize_event(scenario["event"]))

    assert prompt.count("<evento>") == 1
    assert prompt.count("</evento>") == 1
    assert "203.0.113.x" in prompt
    # Nada descartado por docs/architecture.md.
    assert "access_key_id" not in prompt
    assert "EXAMPLEKEYID" not in prompt
    assert "123456789012" not in prompt
    # Solo campos y parametros permitidos.
    safe = sanitize.sanitize_event(scenario["event"])
    assert set(safe["params"]) <= sanitize.RELEVANT_PARAMS


def test_esquema_de_la_herramienta():
    spec = analyzer.TOOL_SPEC["toolSpec"]

    assert spec["name"] == "registrar_informe"
    schema = spec["inputSchema"]["json"]
    assert schema["type"] == "object"
    assert set(schema["properties"]) == {"severity", "summary", "score"}
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["severity", "summary", "score"]
    assert set(analyzer.SEVERITIES) == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_resumen_sin_palabras_de_severidad():
    """La severidad va en su campo: el resumen no debe repetirla en palabras."""
    assert "palabras de severidad" in analyzer.SYSTEM_PROMPT
    assert "critico, alto, medio, bajo" in analyzer.SYSTEM_PROMPT
    summary = analyzer.TOOL_SPEC["toolSpec"]["inputSchema"]["json"]["properties"][
        "summary"
    ]
    assert "sin palabras de severidad" in summary["description"]
