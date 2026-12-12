"""Saneado de eventos antes de guardarlos y de enviarlos al modelo.

Reglas segun docs/architecture.md:
- Descartar: accessKeyId, principalId, accountId, ARN de Identity Center y la
  sesion completa.
- Enmascarar: ARN (`...:role/NombreRol`, sin cuenta) e IP (`203.0.113.x`).
- Al modelo solo: nombre y hora del evento, region, tipo de identidad, nombre
  del rol, IP enmascarada, cliente y los parametros relevantes (puerto,
  protocolo, CIDR, bucket, ...).

Se aplica dos veces: al recolectar (Hito 5) y antes de la llamada a Bedrock.
El resultado se trata siempre como dato, nunca como instruccion: el prompt lo
delimita con <evento> (ver analyzer/handler.py).
"""

from __future__ import annotations

import re
from typing import Any

# Campos del evento que pueden llegar al modelo (allowlist).
EVENT_FIELDS = (
    "name",
    "time",
    "region",
    "actor_type",
    "actor_name",
    "source_ip_masked",
    "client",
    "params",
)

# Parametros relevantes por escenario: identifican el recurso afectado y lo que
# hizo el atacante. Cualquier otro parametro se descarta.
RELEVANT_PARAMS = frozenset(
    {
        "group_id",
        "protocol",
        "port",
        "cidr",
        "bucket",
        "effect",
        "principal",
        "action",
        "user_name",
        "status",
    }
)

# Claves descartadas, normalizadas (sin guiones, puntos ni mayusculas):
# accessKeyId, principalId, accountId, Identity Center y la sesion completa.
DISCARDED_KEYS = frozenset(
    {
        "accesskeyid",
        "principalid",
        "accountid",
        "session",
        "sessionname",
        "sessioncontext",
        "sessionissuer",
        "identity",
        "useridentity",
        "credentials",
        "identitystore",
        "instancearn",
        "ssoarn",
    }
)

# Un valor que parezca un ARN de Identity Center / SSO se descarta entero.
DISCARDED_VALUE_MARKERS = ("identitystore", "ssoins-", ":sso", "/sso/")

_IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
# arn:<particion>:<servicio>:<region>:<cuenta>:<recurso>
_ARN_RE = re.compile(r"arn:[^:\s]*:[^:\s]*:[^:\s]*:[^:\s]*:([^\s\"']+)")


def _normalize_key(key: object) -> str:
    """`access_key_id`, `accessKeyId` y `Access-Key-Id` -> `accesskeyid`."""
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


_NORMALIZED_RELEVANT_PARAMS = frozenset(
    _normalize_key(param) for param in RELEVANT_PARAMS
)


def mask_ip(value: str) -> str:
    """Enmascara la ultima parte de una IP: `203.0.113.42` -> `203.0.113.x`.

    Idempotente con las IPs ya enmascaradas. `0.0.0.0/0` se conserva: es un
    CIDR comodin, la indicacion de riesgo del escenario, no una direccion.
    """
    def _mask(match: re.Match) -> str:
        if match.group(0) == "0.0.0.0":
            return match.group(0)
        return f"{match.group(1)}.x"

    return _IPV4_RE.sub(_mask, value)


def mask_arn(value: str) -> str:
    """`arn:aws:iam::123456789012:role/NombreRol` -> `...:role/NombreRol`.

    Sin particion, servicio, region ni cuenta (docs/architecture.md).
    """
    return _ARN_RE.sub(lambda match: f"...:{match.group(1)}", value)


def _is_discarded_key(key: object) -> bool:
    return _normalize_key(key) in DISCARDED_KEYS


def _clean_value(value: Any) -> Any:
    """Enmascara IPs y ARNs; devuelve None si el valor debe descartarse."""
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if _is_discarded_key(key):
                continue
            item = _clean_value(item)
            if item is not None:
                cleaned[key] = item
        return cleaned
    if isinstance(value, list):
        items = [_clean_value(item) for item in value]
        return [item for item in items if item is not None]
    if isinstance(value, str):
        lowered = value.lower()
        if any(marker in lowered for marker in DISCARDED_VALUE_MARKERS):
            return None
        return mask_arn(mask_ip(value))
    return value


def _sanitize_params(params: Any) -> dict:
    """Solo los parametros relevantes, ya saneados y enmascarados."""
    if not isinstance(params, dict):
        return {}
    safe = {}
    for key, value in params.items():
        if _is_discarded_key(key):
            continue
        if _normalize_key(key) not in _NORMALIZED_RELEVANT_PARAMS:
            continue
        value = _clean_value(value)
        if value is not None:
            safe[key] = value
    return safe


def sanitize_event(event: Any) -> dict:
    """Copia del evento apta para el modelo: allowlist de campos y saneado.

    Los campos que falten no se inventan; los descartados no aparecen.
    """
    if not isinstance(event, dict):
        return {}
    safe: dict[str, Any] = {}
    for field in EVENT_FIELDS:
        if field not in event:
            continue
        value = event[field]
        if field == "params":
            safe["params"] = _sanitize_params(value)
            continue
        value = _clean_value(value)
        if value is not None:
            safe[field] = value
    return safe
