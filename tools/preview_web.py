"""Previsualizacion local de la web con una API mock y datos sinteticos.

Sirve `web/` y responde a la API del contrato (docs/api-contract.md) con
incidentes de ejemplo en memoria: todas las severidades y estados, ambos
origenes y entradas de auditoria (incluida una denegacion). No llama a AWS.

Envia las mismas cabeceras de seguridad que CloudFront (CSP con
connect-src 'self', nosniff, no-referrer), asi que cualquier violacion de la
CSP aparece en la consola del navegador igual que en produccion.

Uso (desde la raiz del repo):

    python3 tools/preview_web.py            # http://127.0.0.1:8765
    python3 tools/preview_web.py --port 9000

`config.json` lo genera este servidor (`{"api_base_url": "http://127.0.0.1:<puerto>"}`);
nunca se escribe en web/. Las decisiones (aprobar/rechazar) y "crear
incidente" se simulan en memoria; el modo real responde 403.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import uuid
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

# Mismas cabeceras que la ResponseHeadersPolicy del stack; la API es el
# propio origen, asi que connect-src queda en 'self'.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

MITRE = {
    "sg-ssh-abierto": {"id": "T1133", "name": "External Remote Services",
                       "url": "https://attack.mitre.org/techniques/T1133/"},
    "bucket-publico": {"id": "T1530", "name": "Data from Cloud Storage",
                       "url": "https://attack.mitre.org/techniques/T1530/"},
    "clave-iam-nueva": {"id": "T1098.001", "name": "Additional Cloud Credentials",
                        "url": "https://attack.mitre.org/techniques/T1098/001/"},
}
REMEDIACION = {
    "sg-ssh-abierto": {"command": "aws ec2 revoke-security-group-ingress --group-id <sg> "
                                  "--protocol tcp --port 22 --cidr 0.0.0.0/0",
                       "modes": ["simulated", "real"]},
    "bucket-publico": {"command": "aws s3api put-public-access-block --bucket <bucket> "
                                  "--public-access-block-configuration BlockPublicAcls=true,"
                                  "IgnorePublicAcls=true,BlockPublicPolicy=true,"
                                  "RestrictPublicBuckets=true",
                       "modes": ["simulated", "real"]},
    "clave-iam-nueva": {"command": "aws iam update-access-key --user-name <usuario> "
                                   "--access-key-id <id> --status Inactive",
                        "modes": ["simulated"]},
}
PARAMS = {
    "sg-ssh-abierto": {"group_id": "sg-0123456789abcdef0", "protocol": "tcp",
                       "port": 22, "cidr": "0.0.0.0/0"},
    "bucket-publico": {"bucket": "demo-bucket-secops-lab", "effect": "Allow",
                       "principal": "*", "action": "s3:GetObject"},
    "clave-iam-nueva": {"user_name": "usuario-oculto", "status": "Active"},
}
EVENTOS = {
    "sg-ssh-abierto": "AuthorizeSecurityGroupIngress",
    "bucket-publico": "PutBucketPolicy",
    "clave-iam-nueva": "CreateAccessKey",
}


def _incidente(numero, escenario, origen, estado, severidad=None, score=None,
               resumen="", auditoria=None, error=False):
    creado = f"2026-12-12T{8 + numero:02d}:00:00Z"
    item = {
        "id": f"{numero:02d}" + "ab" * 15,
        "status": estado,
        "scenario": escenario,
        "source": origen,
        "created_at": creado,
        "event": {
            "name": EVENTOS[escenario],
            "time": f"2026-12-12T{7 + numero:02d}:58:30Z",
            "region": "us-east-1" if escenario == "clave-iam-nueva" else "eu-north-1",
            "actor_type": "assumed-role",
            "actor_name": "RoleSecopsLabDemo",
            "source_ip_masked": "oculta" if origen == "cloudtrail" else "203.0.113.x",
            "client": "aws-cli",
            "params": copy.deepcopy(PARAMS[escenario]),
        },
        "report": None,
        "decision": None,
        "audit": auditoria or [],
    }
    if error:
        item["report"] = {"error": "No se pudo completar el analisis"}
    elif severidad:
        item["report"] = {
            "severity": severidad, "summary": resumen, "score": score,
            "mitre": MITRE[escenario], "remediation": REMEDIACION[escenario],
            "model_id": "eu.amazon.nova-2-lite-v1:0",
            "usage": {"input_tokens": 1200, "output_tokens": 180, "cost_usd": 0.00081},
        }
    return item


def _auditoria(accion, por, modo, resultado, hora, motivo=None, codigo=None):
    entrada = {"action": accion, "by": por, "mode": modo, "result": resultado,
               "note": "", "at": hora}
    if motivo:
        entrada["reason"] = motivo
    if codigo:
        entrada["aws_error_code"] = codigo
    return entrada


def incidentes_de_ejemplo() -> list[dict]:
    """Un incidente por severidad y por estado, con datos sinteticos."""
    return [
        _incidente(1, "sg-ssh-abierto", "cloudtrail", "ANALYZED", "CRITICAL", 95,
                   "Regla que abre el puerto 22 a cualquier direccion de Internet"),
        _incidente(2, "bucket-publico", "demo", "ANALYZED", "HIGH", 78,
                   "Politica de bucket que permite leer objetos a cualquiera"),
        _incidente(3, "clave-iam-nueva", "cloudtrail", "ANALYZED", "MEDIUM", 50,
                   "Nueva clave de acceso para un usuario IAM"),
        _incidente(4, "sg-ssh-abierto", "demo", "ANALYZED", "LOW", 15,
                   "Cambio de regla revisado en un entorno de laboratorio"),
        _incidente(5, "bucket-publico", "demo", "APPROVED_SIMULATED", "HIGH", 70,
                   "Bucket con politica publica corregido en simulacion",
                   [_auditoria("APPROVE", "demo", "simulated", "APPROVED_SIMULATED",
                               "2026-12-12T13:05:00Z")]),
        _incidente(6, "clave-iam-nueva", "demo", "REJECTED", "MEDIUM", 45,
                   "Clave creada por el equipo de laboratorio",
                   [_auditoria("REJECT", "demo", "simulated", "REJECTED",
                               "2026-12-12T14:10:00Z")]),
        _incidente(7, "sg-ssh-abierto", "cloudtrail", "APPROVED_EXECUTED", "HIGH", 82,
                   "Regla SSH abierta revocada en el security group de laboratorio",
                   [_auditoria("APPROVE", "demo", "real", "DENIED",
                               "2026-12-12T15:00:00Z", "token_invalido"),
                    _auditoria("APPROVE", "admin", "real", "ERROR",
                               "2026-12-12T15:01:00Z", "ejecucion_fallida", "AccessDenied"),
                    _auditoria("APPROVE", "admin", "real", "APPROVED_EXECUTED",
                               "2026-12-12T15:02:00Z")]),
        _incidente(8, "bucket-publico", "cloudtrail", "NEW"),
        _incidente(9, "clave-iam-nueva", "demo", "FAILED", error=True),
    ]


class Handler(SimpleHTTPRequestHandler):
    """Ficheros de web/ + API mock, con las cabeceras de seguridad de CloudFront."""

    incidentes: dict[str, dict] = {}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def end_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, formato, *args):  # silencioso salvo errores
        pass

    def _json(self, estado, cuerpo):
        datos = json.dumps(cuerpo, ensure_ascii=False).encode("utf-8")
        self.send_response(estado)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(datos)))
        self.end_headers()
        self.wfile.write(datos)

    def _cuerpo(self):
        largo = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(largo) or b"{}")
        except ValueError:
            return None

    def do_GET(self):
        ruta = self.path.split("?", 1)[0]
        if ruta == "/config.json":
            host, puerto = self.server.server_address[:2]
            return self._json(200, {"api_base_url": f"http://{host}:{puerto}"})
        if ruta == "/api/health":
            return self._json(200, {"ok": True})
        if ruta == "/api/incidents":
            lista = sorted(self.incidentes.values(), key=lambda i: i["created_at"],
                           reverse=True)
            return self._json(200, {"incidents": [dict(i, audit=[]) for i in lista]})
        coincidencia = re.fullmatch(r"/api/incidents/([0-9a-f]{32})", ruta)
        if coincidencia:
            item = self.incidentes.get(coincidencia.group(1))
            return self._json(200, item) if item else self._json(
                404, {"error": "Recurso no encontrado"})
        if ruta.startswith("/api/"):
            return self._json(404, {"error": "Recurso no encontrado"})
        return super().do_GET()

    def do_POST(self):
        ruta = self.path.split("?", 1)[0]
        cuerpo = self._cuerpo()
        if cuerpo is None:
            return self._json(400, {"error": "Solicitud invalida"})
        ahora = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        demo = re.fullmatch(r"/api/demo/([a-z-]+)", ruta)
        if demo and demo.group(1) in EVENTOS:
            numero = len(self.incidentes) + 1
            item = _incidente(numero, demo.group(1), "demo", "NEW")
            item["id"] = uuid.uuid4().hex
            item["created_at"] = item["event"]["time"] = ahora
            self.incidentes[item["id"]] = item
            return self._json(201, item)
        decision = re.fullmatch(r"/api/incidents/([0-9a-f]{32})/(approve|reject)", ruta)
        if decision:
            item = self.incidentes.get(decision.group(1))
            if item is None:
                return self._json(404, {"error": "Recurso no encontrado"})
            if item["status"] != "ANALYZED" or cuerpo.get("mode") == "real":
                return self._json(403, {"error": "Prohibido"})
            estado = "REJECTED" if decision.group(2) == "reject" else "APPROVED_SIMULATED"
            item["status"] = estado
            item["decision"] = {"by": "demo", "at": ahora, "mode": "simulated",
                                "note": str(cuerpo.get("note") or "")[:200]}
            item["audit"].append(_auditoria(decision.group(2).upper(), "demo",
                                            "simulated", estado, ahora))
            return self._json(200, item)
        return self._json(404, {"error": "Recurso no encontrado"})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    Handler.incidentes = {item["id"]: item for item in incidentes_de_ejemplo()}
    servidor = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Previsualizacion en http://127.0.0.1:{args.port} (Ctrl+C para parar)")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
