# SecOps Copilot

Copiloto de seguridad para AWS: detecta cambios de riesgo, los explica, propone la
correccion y espera la decision de una persona. El diseno esta en `docs/`
(arquitectura, contrato de la API y prompts por hito).

## Estado: hito 1 (infraestructura y API base)

- **DynamoDB** tabla unica `secops-incidents` (bajo demanda, clave `pk`/`sk` y
  `GSI1` por fecha de creacion para el listado).
- **Lambda `api`** (Python 3.12, 256 MB, timeout 10 s, concurrencia reservada 5,
  logs con retencion de 7 dias) con **Function URL publica** y CORS abierto:
  - `GET /api/health` → `{"ok": true}`
  - `GET /api/incidents` → `{"incidents": [...]}`, max. 50 y mas nuevos primero
  - `GET /api/incidents/{id}` → objeto incidente con `report`, `decision` y `audit`
  - `POST /api/demo/{scenario_id}` → crea un incidente `NEW` desde `scenarios.json`
- **Catalogo** `secops_copilot/api/catalog.py`: tecnica MITRE, severidad minima y
  remediacion. La tecnica y la remediacion salen del catalogo, nunca del modelo.
- **3 escenarios sinteticos**: `sg-ssh-abierto`, `bucket-publico`, `clave-iam-nueva`
  (datos falsos, IP enmascarada, sin ARN ni IDs de cuenta).

Errores fijos: `{"error": "mensaje"}` con 400, 404, 405 o 502. El CORS se
configura en la Function URL y no en el handler para no duplicar cabeceras.

## Comandos

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

pytest -v        # tests con clientes boto3 reales y botocore.stub.Stubber
cdk synth        # plantilla CloudFormation en cdk.out/
cdk diff         # comparar con lo desplegado (requiere credenciales)
cdk deploy       # solo con OK previo, segun AGENTS.md
```

La region `eu-north-1` esta fijada en `app.py`. Ningun comando de despliegue se
ejecuta sin OK explicito.
