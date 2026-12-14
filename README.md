# SecOps Copilot

Copiloto de seguridad para AWS: **detecta cambios de riesgo en tu cuenta, los explica con IA, los mapea a MITRE ATT&CK, propone la corrección y espera la decisión de una persona**. Si la persona aprueba, la corrección se aplica de verdad, queda auditada y solo puede tocar recursos de laboratorio explícitamente etiquetados.

Proyecto individual para el hackathon **AWS desde Cero** (Código Facilito × AWS), vertical **Copilotos inteligentes**.

| | |
|---|---|
| **Demo en vivo** | [https://d20wo4fglnh4x8.cloudfront.net](https://d20wo4fglnh4x8.cloudfront.net) |
| **Video (≤ 5 min)** | Disponible en la entrega del hackathon |
| **Región** | `eu-north-1` (Estocolmo) |
| **Infraestructura** | 100 % como código con AWS CDK (Python) |

## El problema

Un equipo pequeño no tiene un SOC. Las alertas llegan como JSON de CloudTrail que nadie interpreta a tiempo: un security group abierto al mundo, un bucket con política pública, una clave de acceso nueva. Las herramientas del mercado (SIEM, CSPM) son caras y generan más ruido del que una persona sola puede triar.

SecOps Copilot convierte cada evento de riesgo en un **incidente explicado y accionable en segundos y por céntimos**: qué ha pasado, qué técnica de ataque es, cómo se corrige, y un botón para aprobar o rechazar.

## Qué hace

1. **Detecta**: cada minuto lee el historial de eventos de CloudTrail y se queda solo con los de riesgo (SSH abierto a `0.0.0.0/0`, política o ACL pública en S3, bloqueo de acceso público eliminado, clave de acceso IAM nueva).
2. **Analiza**: Amazon Bedrock (Nova 2 Lite) resume el evento y puntúa su gravedad.
3. **Mapea a MITRE ATT&CK**: la técnica y la corrección propuesta salen de un catálogo estático, **nunca del modelo**.
4. **Propone y espera**: una persona aprueba (simulado o real) o rechaza.
5. **Actúa y audita**: la corrección real solo se ejecuta con token de administrador, sobre recursos etiquetados `secops-lab=true`, y cada decisión queda en una tabla de auditoría.

## Capturas

Capturas con datos sintéticos de la previsualización local.

Pincha en una miniatura para verla en grande.

<p>
  <a href="docs/img/listado-escritorio.png"><img src="docs/img/listado-escritorio.png" width="184" height="215" alt="Listado de incidentes en escritorio: contadores por severidad y tarjetas con estado, origen CloudTrail o Demo y severidad; las CRITICAL y HIGH abiertas con borde rojo y sirena" title="Pincha para ampliar"></a>
  <a href="docs/img/detalle-critical-escritorio.png"><img src="docs/img/detalle-critical-escritorio.png" width="265" height="215" alt="Detalle de un incidente CRITICAL en escritorio: security group con SSH abierto, informe de Bedrock con puntuación 95 y barra de 10 bloques, técnica MITRE y remediación propuesta" title="Pincha para ampliar"></a>
  <a href="docs/img/detalle-auditoria-escritorio.png"><img src="docs/img/detalle-auditoria-escritorio.png" width="247" height="215" alt="Auditoría de un incidente HIGH aprobado en real, en escritorio: un intento denegado por token inválido (candado), una ejecución fallida y la aprobación ejecutada (escudo)" title="Pincha para ampliar"></a>
</p>

Versión móvil: [listado](docs/img/listado-movil.png) · [detalle](docs/img/detalle-critical-movil.png) · [auditoría](docs/img/detalle-auditoria-movil.png)

## Arquitectura

```mermaid
flowchart LR
  U["Persona"] --> CF["CloudFront + S3 privado<br/>web estática (OAC + CSP)"]
  CF -->|fetch| API["Lambda api<br/>Function URL"]
  API <--> DDB[("DynamoDB<br/>secops-incidents")]
  API -->|"invoca async"| AN["Lambda analyzer"]

  EB["EventBridge<br/>rate(1 minute)"] --> COL["Lambda collector"]
  COL -->|LookupEvents| CT[("CloudTrail<br/>historial de eventos")]
  COL -->|"sanea + deduplica"| DDB
  COL -->|"invoca async"| AN

  AN -->|"Converse + tool use forzado"| BR["Amazon Bedrock<br/>Nova 2 Lite"]
  AN -->|"informe ANALYZED"| DDB

  API -->|"solo modo real"| SSM["SSM Parameter Store<br/>token de admin"]
  API -->|"revoke / public-access-block<br/>solo secops-lab=true"| RES["Security groups<br/>y buckets de laboratorio"]
```

Estados de un incidente: `NEW → ANALYZED → APPROVED_SIMULATED | APPROVED_EXECUTED | REJECTED`, o `FAILED` si el análisis no se pudo completar.

## Uso de servicios de AWS

| Servicio | Para qué se usa |
|---|---|
| **Amazon Bedrock** | API *Converse* con modelo **Nova 2 Lite** a través de un perfil de inferencia de la UE. *Tool use* forzado (`registrar_informe`) con esquema cerrado: el modelo solo devuelve severidad, resumen y puntuación. Coste real medido: **≈ 0,0006 USD por análisis** (≈ 1.300 tokens de entrada, ≈ 80 de salida). |
| **AWS Lambda** (×3) | `api` (rutas REST tras Function URL), `analyzer` (llamada a Bedrock) y `collector` (lectura de CloudTrail). Python 3.12, concurrencia reservada en las tres para acotar el coste. |
| **AWS CloudTrail** | Fuente de los eventos reales mediante `LookupEvents` (eventos de gestión), con ventana solapada de 5 minutos y deduplicación por `EventId`. |
| **Amazon EventBridge** | Regla `rate(1 minute)` que dispara el colector. |
| **Amazon DynamoDB** | Tabla única bajo demanda: incidentes, auditoría (`AUDIT#…`), caché de análisis de la demo y marca de tiempo del colector. Índice `GSI1` para el listado. |
| **Amazon S3 + CloudFront** | Web estática en bucket **privado** con acceso solo vía *Origin Access Control*. Cabeceras de seguridad (CSP restrictiva, `nosniff`, `no-referrer`) con *Response Headers Policy*. |
| **AWS Systems Manager Parameter Store** | Token de administrador como `SecureString`; la API solo tiene permiso de lectura sobre ese parámetro. |
| **AWS IAM** | Mínimo privilegio por función. Las acciones que modifican recursos llevan la condición `aws:ResourceTag/secops-lab = true`. Sin `*` en acciones de escritura. |
| **Amazon EC2 / S3 (recursos de laboratorio)** | Destino de la corrección real: `RevokeSecurityGroupIngress` y `PutBucketPublicAccessBlock`, únicas acciones permitidas. |
| **Amazon CloudWatch Logs** | Registro de las tres Lambdas con retención de 7 días. |
| **AWS CDK / CloudFormation** | Toda la infraestructura en un único stack, etiquetado `project=secops-copilot`. |
| **AWS Budgets** | Presupuesto de control con alertas al 40 % y al 80 %. |

## Decisiones de diseño que importan

- **La IA no decide lo importante.** La técnica MITRE, la corrección y el suelo de severidad salen de `catalog.py`. El modelo no puede inventarse un identificador ni un comando.
- **Los datos del evento no son de fiar.** Se tratan como entrada hostil: lista de campos permitidos, descarte de identificadores sensibles (cuenta, claves, sesión, IP), nunca se pasan documentos de política completos y se delimitan en el prompt como datos.
- **Persona en el bucle.** Nada se ejecuta sin una decisión explícita. El modo real exige token, etiqueta en el recurso y permiso IAM condicionado a esa misma etiqueta: tres capas independientes.
- **Auditoría completa.** Cada aprobación, rechazo y denegación (con su motivo) queda registrada. Las escrituras son condicionales al estado, así que una decisión tardía no pisa a otra.
- **Coste acotado por diseño.** Caché de análisis en la demo, `maxTokens` limitado, concurrencia reservada, tope de 10 incidentes por ejecución del colector y alerta de presupuesto.
- **Se usó CloudTrail y no GuardDuty a propósito.** En la cuenta del hackathon una política de organización (SCP) bloquea GuardDuty, Security Hub y Access Analyzer, y los eventos de API de CloudTrail no llegan al bus por defecto de EventBridge sin un *trail*. El colector sobre el historial de eventos es la vía que funciona dentro de esas restricciones (retraso observado: 2-5 minutos).

## Cómo probar la demo

1. Abre la **demo en vivo** (enlace arriba).
2. Pulsa uno de los tres escenarios sintéticos (*Security group con SSH abierto*, *Bucket S3 con acceso público*, *Clave de acceso IAM nueva*). El incidente pasa de `NEW` a `ANALYZED` en pocos segundos.
3. Abre el incidente: gravedad, resumen, técnica MITRE enlazada, corrección propuesta y recurso afectado.
4. **Aprobar (simulado)** o **Rechazar**: la decisión queda en la auditoría.
5. La lista distingue con una etiqueta los incidentes **Demo** de los **CloudTrail** (eventos reales detectados en la cuenta).

La aprobación **real** y la creación de incidentes sobre un recurso concreto están protegidas con un token de administrador y no están abiertas en la demo pública. En el video se enseña el ciclo completo: un evento real en la cuenta, detectado y analizado por el copiloto y corregido tras la aprobación.

## Despliegue

Requisitos: AWS CLI v2, Node.js (para el CDK), Python 3.12 y una cuenta con permisos de despliegue y acceso a Bedrock en `eu-north-1`.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt

pytest -q                 # tests con clientes boto3 reales y botocore.stub.Stubber
cdk bootstrap             # una vez por cuenta y región
cdk synth
cdk diff
cdk deploy
```

La salida `WebsiteUrl` es la dirección de la web. Para activar el modo real, crea el token **fuera del stack** (el stack solo lo lee):

```bash
aws ssm put-parameter --name /secops-copilot/admin-token --type SecureString \
  --value "$(openssl rand -hex 32)" --region eu-north-1
```

**Recursos de laboratorio para la remediación real.** El security group solo necesita la etiqueta `secops-lab=true`. El bucket necesita la etiqueta `secops-lab=true` **y tener ABAC activado**:

```bash
aws s3api put-bucket-abac --bucket <bucket> --abac-status Status=Enabled
```

La política IAM condiciona `s3:PutBucketPublicAccessBlock` con `aws:ResourceTag/secops-lab`, y S3 no evalúa esa condición sobre buckets sin ABAC: sin él, AWS devuelve `AccessDenied` (denegación por defecto; el control funciona como está diseñado) y la API responde 502 con un aviso para revisar la etiqueta y ABAC.

El modelo y las tarifas se pueden cambiar sin tocar el código:
`cdk deploy -c model_id=... -c price_in_per_m=... -c price_out_per_m=...`
(por defecto `eu.amazon.nova-2-lite-v1:0`, 0,30 y 2,50 USD por millón de tokens de entrada y salida).

Para eliminarlo todo: `cdk destroy` (los recursos se crean con política de borrado).

## Estructura del repositorio

```
app.py                      punto de entrada del CDK
secops_copilot/
  secops_copilot_stack.py   stack completo (infraestructura como código)
  api/                      Lambda api, catálogo MITRE y escenarios sintéticos
  analyzer/                 Lambda analyzer (Bedrock Converse)
  collector/                Lambda collector (CloudTrail)
  sanitize.py               saneado de datos antes de guardar o enviar al modelo
web/                        página estática (HTML + CSS + JS, sin framework ni build)
tests/                      pruebas unitarias (174)
docs/                       arquitectura, contrato de la API y prompts por hito
AGENTS.md                   reglas que sigue el agente de código
```

Más detalle en [`docs/architecture.md`](docs/architecture.md) y [`docs/api-contract.md`](docs/api-contract.md).

## Calidad y pruebas

- **174 pruebas unitarias**; las que tocan AWS usan `botocore.stub.Stubber`, que valida la forma exacta de cada llamada (un simple *mock* no lo haría).
- Pruebas específicas de seguridad: ni IP, ni versiones, ni documentos de política en los incidentes de CloudTrail; token inválido, recurso sin etiqueta y estados no permitidos devuelven 403; la web no usa `innerHTML`, `localStorage` ni estilos en línea.
- Validado de punta a punta en una cuenta real: evento real → colector → Bedrock → aprobación con token → regla de security group revocada.

## Cómo se ha desarrollado

Código escrito durante el periodo oficial del hackathon con ayuda de agentes de programación (OpenCode y Claude Code) bajo supervisión: reglas explícitas en `AGENTS.md`, el agente no tenía permisos de escritura en AWS (credenciales de solo lectura) y cada `cdk diff` y `cdk deploy` los revisó y ejecutó una persona.

## Casos de uso

- **Equipos pequeños sin SOC propio** que necesitan entender qué riesgo tiene cada cambio en su cuenta de AWS, explicado en español y con una corrección propuesta.
- **Equipos de desarrollo** que quieren revisar los cambios de riesgo que se hacen en sus cuentas (por ejemplo, un security group abierto durante unas pruebas) antes de que se olviden.
- **Educación**: laboratorios de AWS en los que se provocan cambios de riesgo sobre recursos etiquetados `secops-lab=true` y una persona aprueba o rechaza cada corrección.

## Frente a otras soluciones

En la cuenta del hackathon no se pueden usar las alertas nativas de AWS para esto: una SCP de la organización bloquea GuardDuty, Security Hub y Access Analyzer. Frente a depender solo de alertas, SecOps Copilot aporta una explicación en español de cada cambio de riesgo (Amazon Bedrock); la técnica MITRE ATT&CK y la corrección propuesta salen de un catálogo propio, no del modelo; la remediación exige aprobación humana y está limitada por IAM a recursos con la etiqueta `secops-lab=true`; y no tiene coste fijo: es serverless y cada análisis cuesta unos 0,0006 USD (medido, ver «Uso de servicios de AWS»). No pretende sustituir a esos servicios: en una cuenta sin esas restricciones, lo natural es consumir también sus hallazgos.

## Limitaciones y trabajo futuro

| Riesgo habitual | Evento a vigilar | Estado hoy |
|---|---|---|
| Security group abierto a internet | `AuthorizeSecurityGroupIngress` | Cubierto, con remediación real |
| Bucket S3 público | `PutBucketPolicy`, `PutBucketAcl`, borrado del bloqueo de acceso público | Política y ACL: cubierto, con remediación real. Borrado del bloqueo: pendiente de corregir; el colector busca `DeletePublicAccessBlock`, pero CloudTrail registra estas operaciones con el nombre del bucket (en esta cuenta, la escritura aparece como `PutBucketPublicAccessBlock`) |
| Clave de acceso IAM nueva | `CreateAccessKey` | Cubierto, solo en modo simulado (decisión de seguridad) |
| Escalada de privilegios IAM | `AttachUserPolicy`, `PutUserPolicy` | Futuro |
| Evasión de defensa | `StopLogging`, `DeleteTrail` | Futuro (en esta cuenta no hay ningún trail) |
| Snapshots o AMI públicos | `ModifySnapshotAttribute`, `ModifyImageAttribute` | Futuro |
| Gasto anómalo | — | Parcial: AWS Budgets avisa por correo al 40 % y al 80 % del presupuesto, pero no genera incidentes |
| IMDSv1 y servidores sin parchear | — | Fuera de alcance: no son eventos de API |

Mejoras, por prioridad:

1. **Detección casi en tiempo real** con EventBridge en lugar de consultar el historial cada minuto. Los eventos de API de CloudTrail no llegan a EventBridge sin un trail y en esta cuenta no hay ninguno: queda por comprobar si las SCP de la organización permiten crearlo.
2. **Avisos activos** por correo o Slack con Amazon SNS.
3. **Más eventos y técnicas MITRE** en el catálogo (ver la tabla).
4. **Más regiones**: hoy el colector consulta la región del stack (y us-east-1 solo para los eventos de IAM, que son globales).
5. **Protección contra *Denial of Wallet***: ya hay concurrencia reservada en las tres Lambdas, caché del análisis en los escenarios de demo y alertas de Budgets. Faltan un límite de peticiones (AWS WAF, que exigiría servir la API a través de CloudFront o API Gateway, porque hoy es una Function URL) y una acción que frene el gasto al superar el presupuesto.
6. **Usuarios reales** con Amazon Cognito o SSO y roles de lector y aprobador. Hoy la parte pública no tiene autenticación y el modo real usa un único token guardado en SSM.

**Varios proyectos o cuentas.** El stack usa nombres fijos (la tabla `secops-incidents` y el parámetro SSM `/secops-copilot/admin-token`), así que no puede desplegarse dos veces en la misma cuenta y región; los presupuestos de Budgets se crearon aparte, fuera del stack. Para varias cuentas caben dos opciones: un stack por cuenta, o una cuenta central cuyo colector asuma en cada cuenta un rol de solo lectura y marque cada incidente con la cuenta y el proyecto de origen. Con varios proyectos en una misma cuenta conviene una etiqueta y un rol de remediación por proyecto.

## Licencia

Ver el archivo `LICENSE`.
