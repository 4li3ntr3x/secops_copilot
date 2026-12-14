"""Catalogo propio de escenarios: tecnica MITRE, severidad minima y remediacion.

Regla del proyecto: la tecnica MITRE y la remediacion salen de este catalogo,
nunca del modelo. El modelo (Hito 2) solo clasifica severidad, explica y prioriza.

Tecnicas verificadas en https://attack.mitre.org:
- T1133 External Remote Services
- T1530 Data from Cloud Storage
- T1098.001 Additional Cloud Credentials (sub-tecnica de T1098)

Solo escenarios sinteticos de laboratorio (secops-lab=true).
"""

from __future__ import annotations

CATALOG: dict[str, dict[str, object]] = {
    "sg-ssh-abierto": {
        # Eventos de CloudTrail que disparan este escenario.
        "event_names": ("AuthorizeSecurityGroupIngress",),
        "min_severity": "HIGH",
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
    },
    "bucket-publico": {
        "event_names": (
            "PutBucketPolicy",
            # Nombre con el que CloudTrail registra s3:DeletePublicAccessBlock
            # sobre un bucket (comprobado con un evento real).
            "DeleteBucketPublicAccessBlock",
            "PutBucketAcl",
        ),
        "min_severity": "HIGH",
        "mitre": {
            "id": "T1530",
            "name": "Data from Cloud Storage",
            "url": "https://attack.mitre.org/techniques/T1530/",
        },
        "remediation": {
            "command": (
                "aws s3api put-public-access-block --bucket <bucket> "
                "--public-access-block-configuration BlockPublicAcls=true,"
                "IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
            ),
            "modes": ["simulated", "real"],
        },
    },
    "clave-iam-nueva": {
        "event_names": ("CreateAccessKey",),
        "min_severity": "MEDIUM",
        "mitre": {
            "id": "T1098.001",
            "name": "Additional Cloud Credentials",
            "url": "https://attack.mitre.org/techniques/T1098/001/",
        },
        "remediation": {
            "command": (
                "aws iam update-access-key --user-name <usuario> "
                "--access-key-id <id> --status Inactive"
            ),
            # La arquitectura acota este escenario a modo simulado.
            "modes": ["simulated"],
        },
    },
}


def get(scenario_id: str) -> dict[str, object] | None:
    """Devuelve la ficha del catalogo para un scenario_id, o None si no existe."""
    return CATALOG.get(scenario_id)


def by_event_name(event_name: str) -> dict[str, object] | None:
    """Devuelve la ficha del catalogo asociada a un nombre de evento de CloudTrail."""
    for entry in CATALOG.values():
        if event_name in entry["event_names"]:
            return entry
    return None


def scenario_ids() -> list[str]:
    """Lista de scenario_id en el catalogo (orden del fichero)."""
    return list(CATALOG)
