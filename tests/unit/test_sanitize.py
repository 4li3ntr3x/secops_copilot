"""Tests del modulo de saneado (docs/architecture.md).

Se ejecuta con datos reales (no mocks): comprueba allowlist de campos,
descartes, enmascaranado de IPs y ARNs, y los 3 escenarios sinteticos.
"""

import json
from pathlib import Path

from secops_copilot import sanitize

SCENARIOS_PATH = Path(__file__).resolve().parents[2] / "secops_copilot" / "api" / "scenarios.json"


def _scenarios() -> dict:
    return json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))


# --- Allowlist de campos -----------------------------------------------------

def test_solo_los_campos_permitidos_llegan_al_modelo():
    event = {
        "name": "PutBucketPolicy",
        "time": "2026-12-12T10:00:00Z",
        "region": "eu-north-1",
        "actor_type": "assumed-role",
        "actor_name": "RoleSecopsLabDemo",
        "source_ip_masked": "203.0.113.x",
        "client": "aws-cli/2.15.0",
        "params": {"bucket": "demo-bucket-secops-lab"},
        # Campos fuera del contrato: no deben pasar.
        "event_id": "ficticio",
        "userIdentity": {"accountId": "123456789012"},
    }

    safe = sanitize.sanitize_event(event)

    assert set(safe) == set(sanitize.EVENT_FIELDS)
    assert "event_id" not in safe
    assert "userIdentity" not in safe


def test_evento_no_dict_no_inventa_nada():
    assert sanitize.sanitize_event(None) == {}
    assert sanitize.sanitize_event("payload") == {}
    assert sanitize.sanitize_event({"params": "no-dict"})["params"] == {}


# --- Descartes (accessKeyId, principalId, accountId, sesion) -----------------

def test_descarta_clave_de_acceso_y_cuentas():
    event = {
        "name": "CreateAccessKey",
        "params": {
            "user_name": "lab-user-demo",
            "access_key_id": "EXAMPLEKEYID000000000",
            "accountId": "123456789012",
            "principalId": "AROAEXAMPLE",
            "session": {"sessionName": "admin", "issuer": "x"},
        },
    }

    params = sanitize.sanitize_event(event)["params"]

    assert params == {"user_name": "lab-user-demo"}
    serialized = json.dumps(params)
    assert "EXAMPLEKEYID" not in serialized
    assert "123456789012" not in serialized
    assert "AROAEXAMPLE" not in serialized


def test_descarta_arn_de_identity_center():
    event = {
        "name": "SignIn",
        "actor_name": "arn:aws:sso:::instance/ssoins-00000000",
        "params": {"identity_store_id": "d-0000000000"},
    }

    safe = sanitize.sanitize_event(event)

    # Ni el ARN de Identity Center (valor descartado) ni el identificador de
    # almacenamiento de identidades (fuera de la allowlist de parametros).
    assert "actor_name" not in safe
    assert safe["params"] == {}
    assert "ssoins" not in json.dumps(safe)


# --- Enmascaranado -----------------------------------------------------------

def test_enmascara_ip():
    assert sanitize.mask_ip("203.0.113.42") == "203.0.113.x"
    # Idempotente con las IPs ya enmascaradas.
    assert sanitize.mask_ip("203.0.113.x") == "203.0.113.x"
    # 0.0.0.0/0 es el CIDR comodin del escenario, no una direccion.
    assert sanitize.mask_ip("0.0.0.0/0") == "0.0.0.0/0"


def test_enmascara_arn_sin_cuenta():
    masked = sanitize.mask_arn("arn:aws:iam::123456789012:role/NombreRol")

    assert masked == "...:role/NombreRol"
    assert "123456789012" not in masked
    assert sanitize.mask_arn("RoleSecopsLabDemo") == "RoleSecopsLabDemo"


def test_ip_y_arn_dentro_de_valores_del_evento():
    event = {
        "name": "AuthorizeSecurityGroupIngress",
        "actor_name": "arn:aws:iam::123456789012:role/RoleSecopsLabDemo",
        "params": {"cidr": "203.0.113.7/32", "port": 22},
    }

    safe = sanitize.sanitize_event(event)

    assert safe["actor_name"] == "...:role/RoleSecopsLabDemo"
    assert safe["params"]["cidr"] == "203.0.113.x/32"
    assert safe["params"]["port"] == 22  # los enteros no se tocan


# --- Escenarios sinteticos ---------------------------------------------------

def test_los_tres_escenarios_saneados_son_suficientes_para_el_modelo():
    for scenario_id, scenario in _scenarios().items():
        safe = sanitize.sanitize_event(scenario["event"])

        assert set(safe) == set(sanitize.EVENT_FIELDS), scenario_id
        assert safe["source_ip_masked"] == "203.0.113.x", scenario_id
        # Ningun parametro descartado ni ajeno a la allowlist.
        assert set(safe["params"]) <= sanitize.RELEVANT_PARAMS, scenario_id
        assert "access_key_id" not in safe["params"], scenario_id
        serialized = json.dumps(safe)
        assert "123456789012" not in serialized, scenario_id
        assert "EXAMPLEKEYID" not in serialized, scenario_id
        # El CIDR comodin del escenario se conserva: es la senal de riesgo.
        if scenario_id == "sg-ssh-abierto":
            assert safe["params"]["cidr"] == "0.0.0.0/0"
            assert safe["params"]["port"] == 22
