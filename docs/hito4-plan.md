# Traspaso del hito 4 (web estatica)

Documento para que otro agente continúe el trabajo. Sin IDs de cuenta, ARNs,
IPs, correos ni el token de administrador (solo su nombre de parametro).

## Objetivo

Hito 4 de `docs/prompts.md`: una sola página estática (HTML + CSS + JS, sin
framework ni build, en español) desplegada en un **bucket S3 privado** delante
de **CloudFront con OAC**, donde el stack inyecta la URL de la API en un
`config.json` generado (nunca escrita en el código de la página), con cabeceras
de seguridad (CSP restrictiva, `nosniff`, `no-referrer`) y un modo admin
opcional cuyo token vive solo en memoria. Mantener en verde `pytest` y
`cdk synth`; `cdk diff`, `cdk deploy` y la prueba en navegador los ejecuta el
usuario (AGENTS.md: nada de comandos de escritura en AWS ni `git push`).

## Decisiones tomadas y su motivo

1. **El campo de recurso concreto va en la CREACIÓN del incidente, no en
   approve.** En modo admin (token en memoria), junto a los botones de
   escenario hay un campo opcional que se envía como `{"params": {...}}` en
   `POST /api/demo/{scenario_id}` con la cabecera `x-admin-token` (soportado
   desde el hito 3: allowlist `_OVERRIDE_KEYS` por escenario y validación con
   `_validate_params`). Motivo: el recurso es un dato de entrada del escenario;
   la decisión posterior debe actuar sobre el recurso ya registrado en el
   incidente. Por eso **approve no cambia**: solo recibe `{mode, note}`. El
   detalle muestra el recurso (group_id/bucket) en solo lectura.
2. **`config.json` lo genera el stack** (`Source.json_data` con el token de la
   Function URL, resuelto en el despliegue por marcadores de CloudFormation):
   la página no conoce el entorno y la CSP se construye con el mismo token.
3. **Token solo en memoria**: variable `adminToken` de `app.js`; el campo se
   vacía al activarlo. Nunca `localStorage`, `sessionStorage`, cookies ni URL;
   viaja únicamente en la cabecera `x-admin-token` de las peticiones POST.
4. **Todo el texto de la API con `textContent`/`createElement`, nunca
   `innerHTML`**: los datos del evento no son de confianza (posible inyección
   de prompt/HTML). El enlace MITRE solo se monta si la URL empieza por
   `https://`.
5. **Sin scripts ni estilos en línea ni handlers `on*`**: obligatorio para
   cumplir la CSP `script-src 'self'` / `style-src 'self'`.
6. **Bucket privado + OAC en lugar de website hosting público**: acceso
   bloqueado al 100%, bucket policy con única lectura `s3:GetObject` para el
   servicio de CloudFront condicionada a la distribution, y denegación de
   cualquier conexión sin TLS.
7. **Cabeceras vía `ResponseHeadersPolicy`** (no meta tags en el HTML): se
   aplican a todas las respuestas, incluidos errores y redirects.
8. **`BucketDeployment` con `distribution_paths=["/*"]`**: invalidación en
   cada despliegue, para que el `config.json` cacheado no quede obsoleto.
9. **Etiquetas a nivel de stack** (`Tags.of(self)` con `project` y
   `secops-lab`) para alcanzar también a los recursos que genera CDK; el
   proveedor de auto-eliminación se materializa como `CfnResource` crudo (sin
   `TagManager`) y se etiqueta a mano con `add_property_override("Tags", ...)`.
10. **Log group propio del despliegue** con retención de 7 días y
    `RemovalPolicy.DESTROY` (AGENTS.md), y `auto_delete_objects=True` en el
    bucket de la web para poder destruir el stack en el laboratorio.
11. **`web/` vive en la raíz del repo**, fuera de `secops_copilot/`
    (`CODE_DIR`), para que no se empaquete con el código de las Lambdas.
12. **La web no se prueba con navegador**: la seguridad estática se cubre con
    lint de textos en `tests/unit/test_web.py` (sin ejecutar JS).
13. Campo "recurso" deshabilitado hasta activar el modo admin; `clave-iam-nueva`
    no admite recurso concreto (allowlist vacía) y la propia página lo avisa.

## Qué se implementó (tal como está en el código)

### Ficheros nuevos: `web/`

- `web/index.html`: cabecera con campo de token (password, `autocomplete=off`)
  y botón "Activar modo admin"; 3 botones `.escenario` con `data-scenario`
  (`sg-ssh-abierto`, `bucket-publico`, `clave-iam-nueva`); campo `#recurso`
  deshabilitado por defecto; `#mensaje`, `#lista`, `#detalle`; único
  `<script src="app.js">` sin cuerpo.
- `web/style.css`: tema oscuro con variables, sin estilos en línea.
- `web/app.js`: `PARAMETRO_RECURSO` (`group_id` / `bucket`), `cargarConfig()`
  (lee `config.json` con `cache: "no-store"`), `api()` (cabeceras; añade
  `x-admin-token` solo en POST), `crearIncidente()` (monta `params`),
  `cargarLista()`, `renderDetalle()` (+ `agregarCampo`, `agregarMitre`,
  `agregarAuditoria`, `agregarAcciones`), `abrirDetalle()`, `decidir()`,
  `activarAdmin()` / `desactivarAdmin()`, arranque en `DOMContentLoaded`
  (lista inicial y enganche de botones).

### Cambios en `secops_copilot/secops_copilot_stack.py`

- Imports: `CfnResource`, `aws_cloudfront`, `aws_cloudfront_origins`,
  `aws_s3`, `aws_s3_deployment`.
- Constantes: `WEB_DIR` (raíz `web/`) y `STACK_TAGS` (etiquetas en formato
  CloudFormation para recursos crudos).
- `Tags.of(self).add("project", ...)` y `Tags.of(self).add("secops-lab", ...)`
  a nivel de stack; se eliminaron los `Tags.of(x).add("secops-lab")`
  individuales (eran redundantes).
- **`WebsiteBucket`**: `BlockPublicAccess.BLOCK_ALL`, `enforce_ssl=True`,
  `RemovalPolicy.DESTROY`, `auto_delete_objects=True`; etiquetas manuales a
  los `CfnResource` del proveedor auto-delete.
- **`WebsiteSecurityHeaders`** (`ResponseHeadersPolicy`): CSP
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'
  data:; connect-src 'self' <function-url>; object-src 'none'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'`, `X-Content-Type-Options` y
  `Referrer-Policy: no-referrer`, todos con `override=True`.
- **`WebsiteDistribution`**: origen `S3BucketOrigin.with_origin_access_control`,
  `default_root_object="index.html"`, `redirect-to-https`, GET/HEAD/OPTIONS,
  `CACHING_OPTIMIZED`, `PriceClass.PRICE_CLASS_100`.
- **`WebsiteDeployLogGroup`**: retención 7 días, DESTROY.
- **`WebsiteDeployment`** (`BucketDeployment`): `Source.asset(WEB_DIR)` +
  `Source.json_data("config.json", {"api_base_url": function_url.url})`,
  `distribution_paths=["/*"]`, `prune` por defecto, log group propio.
- **Salida `WebsiteUrl`** = `https://<domain_name>` (además de las existentes
  `ApiFunctionUrl`, `AnalyzerFunctionName`, `IncidentsTableName`).

### Tests

- `tests/unit/test_secops_copilot_stack.py`: `test_dos_lambdas_python_312`
  pasó a `test_lambdas_python_312` (2 Lambdas nuestras + 2 helpers de CDK con
  timeout 900); log groups 2 → 3; `test_etiquetas_del_stack` ampliado a S3,
  CloudFront e IAM; `test_iam_minimo_privilegio` y el test de Bedrock ignoran
  ahora las declaraciones sin `Sid` (las genera el BucketDeployment, acotadas
  a `CDK_HELPER_ACTIONS`); 6 tests nuevos de web (ver abajo).
- `tests/unit/test_web.py` (nuevo): lint estático de `web/`.

### Documentación

- `README.md`: estado "hito 4" con la web, nota de `WebsiteUrl` tras deploy.
- `docs/architecture.md`: sección "Web estatica (hito 4)".
- `docs/api-contract.md`: nota de que la web consume la API vía `config.json`
  y de que esa es la única URL permitida en `connect-src`.

## Tests existentes

90 tests en total (`12` analyzer, `43` api_handler, `5` catalog, `8` sanitize,
`15` stack, `7` web). Los nuevos del hito 4:

| Test | Qué comprueba |
|---|---|
| `test_web_bucket_privado` | Bucket único, `PublicAccessBlockConfiguration` al 100%, DeletionPolicy Delete |
| `test_web_bucket_policy_solo_cloudfront` | Deny sin TLS + única lectura `s3:GetObject` para CloudFront condicionada a la distribution |
| `test_cloudfront_con_oac` | 1 OAC, `index.html`, `redirect-to-https`, GET/HEAD/OPTIONS |
| `test_cabeceras_seguridad_cloudfront` | CSP (incluye la Function URL), `nosniff`, `no-referrer`, con override |
| `test_despliegue_web_genera_config_json` | 2 fuentes, marcador con la Function URL, invalidación `/*`, poda |
| `test_salida_website_url` | Salida `WebsiteUrl` con prefijo `https://` |
| `test_archivos_de_la_web` | Existen `index.html`, `style.css`, `app.js` y no están vacíos |
| `test_js_sin_html_dinamico_ni_almacenamiento` | Sin `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`localStorage`/`sessionStorage`/`document.cookie`/`eval(`/`new Function` (ignorando comentarios); ≥ 8 usos de `textContent` |
| `test_js_sin_url_de_la_api_codificada` | Sin `lambda-url`, `.on.aws`, `.amazonaws.com` en `web/`; lee `fetch("config.json"` |
| `test_html_sin_scripts_ni_eventos_en_linea` | Todo `<script>` con `src=`; sin `on*` en línea; sin `<style` ni `style="` |
| `test_html_es_una_pagina_en_espanol` | `lang="es"`, charset, enlaces a `style.css` y `app.js` |
| `test_token_de_admin_solo_en_memoria` | Existe `adminToken`, se vacía el campo, `x-admin-token` solo como cabecera (nunca en la URL) |
| `test_config_json_lo_genera_el_stack` | `web/config.json` no está versionado |

Adaptaciones existentes: `test_lambdas_python_312`, 
`test_log_groups_con_retencion_7_dias` (3), `test_etiquetas_del_stack`
(S3, CloudFront, IAM), `test_iam_minimo_privilegio` (declaraciones sin Sid).

## Riesgos conocidos

- **`cdk diff` pendiente**: habrá bucket + bucket policy, OAC, distribution,
  ResponseHeadersPolicy, BucketDeployment (con 2 Lambdas helpers de CDK,
  runtime `nodejs24.x`/`python3.13`, timeout 900 y 128 MB: no siguen la regla
  python3.12/256 MB porque son recursos de CDK, y el test los distingue),
  log group del despliegue, salida `WebsiteUrl` y cambios de etiquetas
  (ahora `secops-lab=true` a nivel de stack, también en helpers).
- **CSP atada a la Function URL concreta**: si se borra y recrea la Lambda
  `api`, cambia la URL y hay que redesplegar para regenerar `config.json` y
  la CSP (mismo token en ambos).
- **`CACHING_OPTIMIZED` cachea `config.json`**: lo mitiga la invalidación
  `/*` de cada despliegue; una edición manual del objeto esperaría al TTL.
- **API pública sin autenticación** (Function URL `AuthType: NONE`, CORS `*`):
  la CSP solo acota al navegador; no sustituye a un auth. El token admin
  protege el modo real, no el listado de incidentes.
- **Token efímero**: al recargar la página se pierde (diseño deseado); un
  token incorrecto da 403 genérico de la API.
- **Etiquetas del proveedor auto-delete**: si CDK cambia su estructura interna,
  `try_find_child` puede no encontrarlo (el `if` lo tolera) y algún helper
  quedaría sin etiqueta; `test_etiquetas_del_stack` lo detectaría.
- **`AWS::Lambda::Url` no admite etiquetas** en CloudFormation: es el único
  recurso sin `project`/`secops-lab` (el test no lo incluye a propósito).
- **Sin prueba de navegador todavía**: CORS real desde el navegador, efectiva
  de la CSP y comportamiento del modo admin están sin verificar en vivo.
- **Sin validación de sintaxis JS** en la CI: el lint es de textos; un error
  de sintaxis solo se vería al abrir la página.

## Qué NO se hizo

- `cdk diff`, `cdk deploy`, `cdk destroy`, `git push` ni ningún comando de
  escritura en AWS (prohibido para el agente; los ejecuta el usuario).
- Prueba en navegador (pendiente tras el deploy).
- Hito 5 (colector de CloudTrail), README final y video (ver "Siguientes
  pasos").
- Login/autenticación real, rate limiting, dominio propio con certificado
  (queda el dominio `*.cloudfront.net`), WAF, access logs de CloudFront.
- Tests E2E de navegador (Playwright u otro) y build/minificación de assets
  (por requisito: sin build).
- Cambios en la API, el analizador o el catálogo (el hito 4 no los tocó;
  el modo `params` del demo ya venía del hito 3).

## Estado actual

- **Hecho y commiteado** (árbol limpio salvo config local de Claude Code):
  - código: `web/` (3 ficheros) y el stack con bucket, OAC, cabeceras,
    despliegue y salida `WebsiteUrl`;
  - tests: **90 passed** en la última ejecución real
    (`.venv/bin/python -m pytest -q` → `90 passed in 180.52s`);
  - `cdk synth` → `exit=0`, plantilla de ~33 KB en
    `cdk.out/SecopsCopilotStack.template.json`;
  - docs: README, architecture, api-contract.
  - Commits del hito 4: `56ac0c0` (web + tests de web), `d39771c` (stack +
    tests del stack), `5c60f75` (docs).
- **Pendiente (lo hace el usuario)**: `cdk diff` y su revisión, `cdk deploy`,
  y prueba en navegador (crear incidente con cada escenario, detalle,
  decisión simulada, modo admin con el token y recurso concreto).

## Cómo verificar cada cosa (comandos de solo lectura)

Ninguno toca AWS; `cdk synth` solo escribe `cdk.out/`.

```bash
# 1. Tests (90 en verde)
.venv/bin/python -m pytest -q

# 2. Sintesis de la plantilla (exit=0) y recursos de la web
PATH="$PWD/.venv/bin:$PATH" cdk synth
.venv/bin/python - <<'EOF'
import json
t = json.load(open("cdk.out/SecopsCopilotStack.template.json"))
tipos = ["AWS::S3::Bucket", "AWS::S3::BucketPolicy",
         "AWS::CloudFront::OriginAccessControl",
         "AWS::CloudFront::Distribution",
         "AWS::CloudFront::ResponseHeadersPolicy",
         "Custom::CDKBucketDeployment"]
for tipo in tipos:
    print(tipo, sum(1 for r in t["Resources"].values() if r["Type"] == tipo))
print("salidas:", sorted(t["Outputs"]))
EOF

# 3. La web no lleva la URL de la API ni HTML dinamico (mismo lint que pytest)
grep -RniE "innerHTML|localStorage|sessionStorage|lambda-url|on\.aws" web/ || echo "sin coincidencias (los comentarios pueden mencionarlo: revisarlos)"

# 4. Estado del repo
git status --short
git log --oneline -6

# 5. Tras el deploy del usuario (solo lectura, requiere credenciales)
aws cloudformation describe-stacks --stack-name SecopsCopilotStack \
  --query 'Stacks[0].Outputs' --output table
# -> la salida WebsiteUrl es la direccion de la web; abrirla en el navegador:
#    crear incidente con cada escenario, abrir el detalle, aprobar simulado,
#    rechazar, y con el token: modo admin, recurso concreto y aprobar en real.
```

## Siguientes pasos

1. **Hito 5** (`docs/prompts.md`): recolector de CloudTrail. EventBridge
   `rate(1 min)` → Lambda collector con `LookupEvents` (eu-north-1 y
   us-east-1 para IAM, 2 peticiones/s), saneado (`sanitize.py`), dedupe por
   EventId con escritura condicional en DynamoDB y marca de tiempo inicial al
   desplegar; el flujo ya está descrito en `docs/architecture.md`
   ("Recolector"). Mantener etiquetas, log groups de 7 días/DESTROY, tests con
   Stubber y los mismos límites de AGENTS.md.
2. **README final**: estado consolidado del proyecto, arquitectura resumida,
   cómo desplegar y usar la web (incluida la salida `WebsiteUrl` y el token
   de administrador sin exponerlo).
3. **Video**: demo del recorrido completo (crear incidente, detalle con
   informe y MITRE, decisión simulada, modo admin con recurso concreto y
   aprobación real, auditoría).
