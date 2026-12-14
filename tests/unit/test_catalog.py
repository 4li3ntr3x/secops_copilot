"""Tests del catalogo y de los escenarios sinteticos."""

import json
import re
from pathlib import Path

from secops_copilot.api import catalog

SCENARIOS_PATH = Path(catalog.__file__).with_name("scenarios.json")
EXPECTED_IDS = {"sg-ssh-abierto", "bucket-publico", "clave-iam-nueva"}


def _scenarios() -> dict:
    return json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))


def test_tres_escenarios_y_tres_fichas():
    assert set(_scenarios()) == EXPECTED_IDS
    assert set(catalog.CATALOG) == EXPECTED_IDS
    assert catalog.scenario_ids() == [
        "sg-ssh-abierto",
        "bucket-publico",
        "clave-iam-nueva",
    ]


def test_tecnicas_mitre_verificadas():
    assert {sid: entry["mitre"]["id"] for sid, entry in catalog.CATALOG.items()} == {
        "sg-ssh-abierto": "T1133",
        "bucket-publico": "T1530",
        "clave-iam-nueva": "T1098.001",
    }
    for entry in catalog.CATALOG.values():
        assert entry["mitre"]["url"].startswith("https://attack.mitre.org/techniques/")
        assert entry["min_severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_remediacion_y_modos():
    assert (
        catalog.get("sg-ssh-abierto")["remediation"]["modes"]
        == ["simulated", "real"]
    )
    # La arquitectura acota la clave IAM a modo simulado.
    assert catalog.get("clave-iam-nueva")["remediation"]["modes"] == ["simulated"]
    for entry in catalog.CATALOG.values():
        command = entry["remediation"]["command"]
        assert command.startswith("aws ")
        assert "<" in command  # parametros, no valores reales


def test_busqueda_por_nombre_de_evento():
    assert catalog.by_event_name("AuthorizeSecurityGroupIngress")["mitre"]["id"] == "T1133"
    assert catalog.by_event_name("PutBucketPolicy")["mitre"]["id"] == "T1530"
    assert catalog.by_event_name("DeleteBucketPublicAccessBlock")["mitre"]["id"] == "T1530"
    # Nombre antiguo (no es el que registra CloudTrail): ya no esta en el catalogo.
    assert catalog.by_event_name("DeletePublicAccessBlock") is None
    assert catalog.by_event_name("CreateAccessKey")["mitre"]["id"] == "T1098.001"
    assert catalog.by_event_name("ConsoleLogin") is None
    assert catalog.get("no-existe") is None


def test_escenarios_sinteticos_sin_datos_reales():
    """Sin IPs reales, ARNs completos, IDs de cuenta ni claves que parezcan reales."""
    for scenario_id, scenario in _scenarios().items():
        event = scenario["event"]
        serialized = json.dumps(event)

        # IP enmascarada al estilo de docs/architecture.md (203.0.113.x,
        # rango de documentacion TEST-NET-1): tres octetos y la ultima parte
        # sustituida por `x`.
        assert re.fullmatch(r"\d{1,3}(\.\d{1,3}){2}\.x", event["source_ip_masked"])
        assert "arn:" not in serialized
        assert not re.search(r"\b\d{12}\b", serialized)  # IDs de cuenta
        access_key = str(event["params"].get("access_key_id", "sin-clave"))
        assert not access_key.startswith(("AKIA", "ASIA"))

        # El evento del escenario debe estar en el catalogo con su tecnica.
        entry = catalog.get(scenario_id)
        assert entry is not None
        assert event["name"] in entry["event_names"]
