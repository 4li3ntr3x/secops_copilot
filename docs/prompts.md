# Prompts para el agente (en orden)

## Hito 1: infraestructura y API base
Lee AGENTS.md y docs/. Crea el stack CDK con la tabla DynamoDB de docs/architecture.md, la Lambda `api` (Function URL publica con CORS abierto, concurrencia reservada 5, timeout 10 s) con GET /api/health, GET /api/incidents, GET /api/incidents/{id} y POST /api/demo/{scenario_id}, que crea un incidente NEW desde `scenarios.json` (3 escenarios sinteticos), y el catalogo `catalog.py`. Etiqueta todo el stack con project=secops-copilot. Tests con Stubber. No despliegues: ejecuta pytest y cdk synth, muestrame la salida y propon los comandos de cdk diff y deploy.

## Hito 2: analizador
Lambda `analyzer` invocada de forma asincrona por la API tras crear el incidente. Converse con tool use forzado y esquema con severidad y resumen; la tecnica MITRE y la remediacion salen del catalogo. Modulo de saneado segun docs/architecture.md. Cache por escenario. Si falla Bedrock, estado FAILED con mensaje generico. Coste desde `usage`. Tests con Stubber que validen la forma de los parametros. No despliegues.

## Hito 3: decision y auditoria
POST approve y reject, auditoria en DynamoDB, modo real con token (parametro de SSM) y acotado por etiqueta secops-lab=true, permisos IAM minimos para revocar la regla del security group y reactivar el bloqueo de acceso publico. No despliegues.

## Hito 4: web
Pagina estatica (HTML, CSS y JavaScript sin framework): lista de incidentes, detalle con informe, botones de escenarios, aprobar y rechazar. S3 con OAC y CloudFront, desplegado con CDK. Texto en espanol. No despliegues.

## Hito 5 (dia 13): recolector
Lambda `collector` programada cada minuto con LookupEvents, saneado, deduplicacion y marca de tiempo inicial, segun docs/architecture.md.
