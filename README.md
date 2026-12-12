# SecOps Copilot

Copiloto de seguridad para AWS: detecta cambios de riesgo, los explica, propone la
correccion y espera la decision de una persona. El diseno esta en `docs/`
(arquitectura, contrato de la API y prompts por hito).

## Estado: hito 5 (recolector de CloudTrail)

- **Lambda `collector`** (Python 3.12, 256 MB, timeout 60 s, concurrencia
  reservada 1) programada cada minuto con EventBridge: `LookupEvents` por cada
  evento del catalogo (IAM en us-east-1) desde la ultima marca menos 5 minutos,
  como maximo 2 peticiones por segundo. Ignora los eventos de los roles del
  propio stack, extrae solo hechos acotados (nunca politicas ni ACL
  completas), sanea, deduplica por EventId con escritura condicional y crea
  como maximo 10 incidentes nuevos (`source: "cloudtrail"`) por ejecucion,
  que se analizan siempre con el modelo (sin cache). En el primer arranque
  solo guarda la marca inicial. Detalle en `docs/architecture.md`.

- **Web** `web/` (HTML + CSS + JS sin framework ni build, en espanol):
  botones de los 3 escenarios con recurso concreto opcional (modo admin),
  lista de incidentes, detalle con informe, decision
  (aprobar simulado / rechazar / aprobar en real) y auditoria. Texto de la
  API siempre con `textContent` (sin `innerHTML`); el token de administrador
  solo vive en memoria, nunca en `localStorage` ni en la URL.
- **S3 privado + CloudFront con OAC**: bucket bloqueado al 100% y politica
  que solo permite `s3:GetObject` a la distribution; cabeceras de seguridad
  con `ResponseHeadersPolicy` (CSP restrictiva que solo admite la propia API,
  `nosniff` y `no-referrer`).
- **`config.json` generado por el stack** en el despliegue: la URL de la API
  (Function URL) no esta escrita en el codigo de la pagina. Salida
  `WebsiteUrl` con la direccion de CloudFront.
- **DynamoDB** tabla unica `secops-incidents` (bajo demanda, clave `pk`/`sk` y
  `GSI1` por fecha de creacion para el listado; auditoria en `AUDIT#<iso>`).
- **Lambda `api`** (Python 3.12, 256 MB, timeout 10 s, concurrencia reservada 5,
  logs con retencion de 7 dias) con **Function URL publica** y CORS abierto:
  - `GET /api/health` → `{"ok": true}`
  - `GET /api/incidents` → `{"incidents": [...]}`, max. 50 y mas nuevos primero
  - `GET /api/incidents/{id}` → objeto incidente con `report`, `decision` y `audit`
  - `POST /api/demo/{scenario_id}` → crea un incidente `NEW` (con `event.time` =
    hora actual en UTC) y lanza el analisis de forma asincrona; si la invocacion
    falla responde igualmente 201 y el fallo solo va al log. Cuerpo opcional
    `{"params": {...}}` para sustituir los parametros del escenario, solo con
    `x-admin-token` valido y validado con las mismas expresiones regulares que
    la remediacion real (sin token → 403)
  - `POST /api/incidents/{id}/approve` y `/reject` → decision **solo desde
    `ANALYZED`**, con escritura condicionada al estado y entrada de auditoria
    (sin `pk`/`sk` en la respuesta: la hora va en `at`)
- **Lambda `analyzer`** (timeout 30 s, concurrencia reservada 3): **Bedrock
  Converse con tool use forzado** (`registrar_informe`: severidad, resumen sin
  palabras de severidad y puntuacion de 0 a 100, `maxTokens` limitado). La
  tecnica MITRE y la remediacion salen del **catalogo**, nunca del modelo, y la
  severidad no baja del minimo del catalogo. Si Bedrock falla → estado `FAILED`
  con mensaje generico; el coste se calcula desde `usage` con `PRICE_IN_PER_M` y
  `PRICE_OUT_PER_M` en variables de entorno.
- **Modo real acotado** (hito 3): cabecera `x-admin-token` comparada en tiempo
  constante con el parametro SSM SecureString `/secops-copilot/admin-token`
  (lo crea el administrador, el stack no), recurso con etiqueta
  `secops-lab=true` comprobada antes de actuar, y unicas acciones
  `ec2:RevokeSecurityGroupIngress` y `s3:PutPublicAccessBlock`. IAM con
  condicion `aws:ResourceTag/secops-lab=true` (excepciones documentadas en
  `docs/architecture.md`). Sin token valido o sin etiqueta → 403 generico y
  auditoria `DENIED`.
- **Cache por escenario** en DynamoDB (`CACHE#<scenario_id>`), solo para los
  incidentes de demo: el analisis se reutiliza, sin llamada al modelo y con
  coste cero.
- **Saneado** `secops_copilot/sanitize.py` (docs/architecture.md): allowlist de
  campos y parametros, descarta `accessKeyId`/`principalId`/`accountId`/ARN de
  Identity Center/sesion, y enmascara IPs (`203.0.113.x`) y ARNs
  (`...:role/NombreRol`). Los datos van delimitados en el prompt.
- **3 escenarios sinteticos**: `sg-ssh-abierto`, `bucket-publico`, `clave-iam-nueva`
  (datos falsos, IP enmascarada, sin ARN ni IDs de cuenta).

Errores fijos: `{"error": "mensaje"}` con 400, 403, 404, 405 o 502. El CORS se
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
ejecuta sin OK explicito. Tras el despliegue, la salida `WebsiteUrl` es la
direccion de la web (CloudFront), que lee su `config.json` generado por el
propio stack. El recolector empieza a funcionar en su primera ejecucion tras
el despliegue (un minuto despues): ese primer arranque solo guarda la marca.

Para el modo real de decision, el administrador crea (y nunca este stack) el
parametro SecureString que la API solo lee:

```bash
aws ssm put-parameter --name /secops-copilot/admin-token --type SecureString --value '<token>'
```

El modelo y las tarifas se pueden sobrescribir en el despliegue:
`cdk deploy -c model_id=... -c price_in_per_m=... -c price_out_per_m=...`
(por defecto `eu.amazon.nova-2-lite-v1:0`, `0.30` y `2.50` USD por millon de
tokens de entrada y salida).
