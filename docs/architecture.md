# Arquitectura: SecOps Copilot

Vertical: Copilotos inteligentes. Un copiloto de seguridad para AWS: detecta cambios de riesgo, los explica, propone la correccion y espera la decision de una persona.

## Flujo

```
EventBridge (rate 1 min) -> Lambda collector -> cloudtrail:LookupEvents (eu-north-1, y us-east-1 para IAM)
   -> saneado -> DynamoDB (dedupe por EventId) -> Lambda analyzer (invocacion asincrona)
   -> Bedrock Converse + tool use (Nova 2 Lite) -> catalogo (MITRE, remediacion) -> DynamoDB (ANALYZED)
Web (S3 + CloudFront) -> Function URL -> Lambda api -> DynamoDB
Aprobacion -> simulada o real acotada por etiqueta secops-lab=true -> auditoria en DynamoDB
```

## Estados
NEW -> ANALYZED -> APPROVED_SIMULATED | APPROVED_EXECUTED | REJECTED | FAILED

Si Bedrock falla, el incidente pasa a FAILED con un mensaje generico
(`No se pudo completar el analisis`); el detalle solo va a los logs.

Las decisiones (hito 3) solo se aceptan desde ANALYZED y con escritura
condicionada al estado; una decision que no llega a aplicarse responde 403 y no
genera auditoria. Si la remediacion real falla, el incidente sigue ANALYZED
(para reintentar) y el fallo se audita como ERROR.

## DynamoDB (tabla unica `secops-incidents`, bajo demanda)
- Incidente: pk `INC#<id>`, sk `META`
- Auditoria: pk `INC#<id>`, sk `AUDIT#<iso>`
- Cache del analisis: pk `CACHE#<scenario_id>`, sk `META` (severidad, resumen,
  puntuacion y modelo; evita repetir la llamada al modelo en la demo)
- Estado del recolector: pk `STATE#collector`, sk `META` (ultima marca de tiempo)
- GSI1: gsi1pk = `INCIDENT`, gsi1sk = created_at (listado, mas nuevos primero)

## Catalogo de escenarios (`catalog.py`)
Verificar cada tecnica en attack.mitre.org antes de usarla.

| scenario_id | Evento | Tecnica MITRE | Severidad minima | Remediacion | Modo |
|---|---|---|---|---|---|
| sg-ssh-abierto | ec2 AuthorizeSecurityGroupIngress (puerto 22 y 0.0.0.0/0) | T1133 External Remote Services | HIGH | `aws ec2 revoke-security-group-ingress --group-id <sg> --protocol tcp --port 22 --cidr 0.0.0.0/0` | real con etiqueta o simulada |
| bucket-publico | s3 PutBucketPolicy / DeletePublicAccessBlock / PutBucketAcl | T1530 Data from Cloud Storage | HIGH | `aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` | real con etiqueta o simulada |
| clave-iam-nueva | iam CreateAccessKey (consulta en us-east-1) | T1098.001 Additional Cloud Credentials | MEDIUM | `aws iam update-access-key --user-name <usuario> --access-key-id <id> --status Inactive` | solo simulada |

## Saneado (antes de guardar y de llamar al modelo)
- Descartar: accessKeyId, principalId, accountId, ARN de Identity Center, sesion completa.
- Enmascarar: ARN (`...:role/NombreRol`, sin cuenta) e IP (`203.0.113.x`).
- Al modelo solo: eventName, eventTime, region, tipo de identidad, nombre del rol, IP enmascarada, cliente y los parametros relevantes (puerto, protocolo, CIDR, bucket).

## Remediacion real (hito 3)
- Token: cabecera `x-admin-token` comparada en tiempo constante con el parametro
  SSM SecureString `/secops-copilot/admin-token` (lo crea el administrador; el
  stack solo lo lee con `ssm:GetParameter` sobre esa ARN).
- Antes de actuar se comprueba la etiqueta `secops-lab=true` en el propio
  recurso (`ec2:DescribeSecurityGroups` o `s3:GetBucketTagging`); sin etiqueta,
  403 y auditoria `DENIED`.
- Acciones permitidas, y unicas: `ec2:RevokeSecurityGroupIngress` y
  `s3:PutBucketPublicAccessBlock` (la accion IAM de la API
  `s3.PutPublicAccessBlock`; no existe `s3:PutPublicAccessBlock`).
- IAM con condicion `aws:ResourceTag/secops-lab=true` en ambas acciones, segun
  la referencia de autorizacion de AWS. Excepcion documentada:
  `ec2:DescribeSecurityGroups` es accion List y **no admite permisos a nivel de
  recurso** (solo `ec2:Region`), por lo que su recurso es `*`; se compensa en
  codigo: la llamada sirve para leer la etiqueta y sin ella no se actua.
  `s3:GetBucketTagging` si admite recurso por bucket, pero **no puede llevar la
  condicion de etiqueta**: con ella, un recurso sin etiqueta devolveria
  AccessDenied en vez de la etiqueta que hay que comprobar.
- Los parametros del incidente (group_id, puerto, CIDR, bucket) se validan en
  codigo antes de llamar a AWS: los datos no son de confianza.

## Analisis (hito 2 y 3)
- Converse con tool use forzado; `maxTokens` limitado y concurrencia reservada 3
  en la Lambda analyzer.
- En el prompt, el resumen no debe usar palabras de severidad (critico, alto,
  medio, bajo): la severidad va unicamente en su campo.

## Recolector
- Consulta LookupEvents por cada nombre de evento (una llamada por nombre; limite de 2 peticiones por segundo).
- Marca de tiempo inicial al desplegar, para no recoger eventos antiguos.
- Deduplica por EventId con escritura condicional en DynamoDB.
- Filtra: solo puerto 22 con 0.0.0.0/0 para el security group.

## Web estatica (hito 4)
- `web/` con `index.html`, `style.css` y `app.js`: pagina unica en espanol,
  sin framework ni build. Botones de los 3 escenarios, lista de incidentes,
  detalle (severidad, resumen, tecnica MITRE, remediacion propuesta,
  recurso del incidente en solo lectura), decision (aprobar simulado,
  rechazar y aprobar en real con modo admin) y auditoria.
- **Bucket S3 privado**: `BlockPublicAccess` al 100%, HTTPS obligatorio,
  `RemovalPolicy.DESTROY` y auto-eliminacion de objetos. La bucket policy
  solo admite `s3:GetObject` a `cloudfront.amazonaws.com` con la condicion
  `AWS:SourceArn` de la distribution (OAC) y niega cualquier plano sin TLS.
- **CloudFront** con `OriginAccessControl`, raiz `index.html`, solo
  GET/HEAD/OPTIONS, `redirect-to-HTTPS` y `PriceClass_100`.
- **`config.json` lo genera el stack** en el `BucketDeployment` (junto a los
  assets de `web/`): contiene `api_base_url` con la Function URL, que la pagina
  lee con `fetch`. La URL de la API no esta escrita en ningun fichero de `web/`.
- **Cabeceras de seguridad** con `ResponseHeadersPolicy`: CSP restrictiva
  (`default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'
  <function-url>; object-src 'none'; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'`), `X-Content-Type-Options: nosniff` y
  `Referrer-Policy: no-referrer`. Por eso la pagina no usa scripts ni estilos
  en linea ni manejadores `on*`.
- **Token de administrador solo en memoria**: variable `adminToken` de
  `app.js`; el campo se vacia al activarlo y jamas se escribe en
  `localStorage`, `sessionStorage`, cookies ni la URL. Viaja en la cabecera
  `x-admin-token` de las peticiones POST.
- **Datos de la API sin interpretar**: todo el texto que llega del servidor se
  inserta con `textContent` (nunca `innerHTML`); el enlace MITRE solo se
  monta si la URL empieza por `https://`.
- Salida `WebsiteUrl` (`https://<distribution>`). Todos los recursos, incluidos
  los helpers de CDK, llevan `project=secops-copilot` y `secops-lab=true`.

## Seguridad y costes
- Demo publica sin login: botones con escenarios predefinidos, analisis cacheado, aprobacion simulada.
- Modo administrador: cabecera `x-admin-token` comparada con un parametro de SSM; permite la remediacion real, solo sobre recursos con `secops-lab=true`.
- Concurrencia reservada 5 en la Lambda de la API, `maxTokens` limitado, alarma de AWS Budgets.
- Coste por analisis calculado con `usage` de Converse y precios en variables de entorno (PRICE_IN_PER_M, PRICE_OUT_PER_M).
