# Contrato de la API

Una unica Lambda `api` con Function URL (CORS abierto en el MVP). Todas las respuestas son JSON. Errores: `{"error": "mensaje fijo"}` con 400, 403, 404, 405 o 502.

La web estatica (hito 4) consume esta API con la URL que el stack escribe en
`config.json` al desplegar (junto a los assets de `web/`); esa es la unica URL
que la CSP de CloudFront permite en `connect-src`.

| Metodo y ruta | Acceso | Descripcion |
|---|---|---|
| GET /api/health | publico | `{"ok": true}` |
| GET /api/incidents | publico | Lista (max. 50), mas nuevos primero |
| GET /api/incidents/{id} | publico | Detalle con informe, decision y auditoria |
| POST /api/demo/{scenario_id} | publico / token (params) | Crea un incidente desde un escenario sintetico y lanza el analisis (cacheado por escenario); cuerpo opcional `{"params": {...}}` solo con `x-admin-token` |
| POST /api/incidents/{id}/approve | publico (simulada) / token (real) | Cuerpo `{"mode": "simulated" o "real", "note": "..."}` |
| POST /api/incidents/{id}/reject | publico | Cuerpo `{"note": "..."}` |

## Decisiones (hito 3)

Ambos endpoints responden **200 con el objeto incidente** (estado nuevo,
`decision` y `audit` completo) y solo se aceptan con `status: ANALYZED`; en
cualquier otro estado, **403** `{"error": "Prohibido"}`. Incidente inexistente:
404. Cuerpo que no es JSON o `mode` desconocido: 400. Metodo distinto de POST:
405. La escritura en DynamoDB va condicionada al estado: si otra decision gana
la carrera, la respuesta es 403 y no se pisa lo anterior.

- `mode` por defecto `simulated` (sin token, sin llamadas a AWS).
- `mode: real` exige la cabecera `x-admin-token`, comparada en tiempo constante
  con el parametro SSM SecureString `/secops-copilot/admin-token` (lo crea el
  administrador). Sin token valido: **403** generico.
- `reject` no ejecuta nada: su modo es siempre `simulated`.
- `note` se guarda acotado (max. 200 caracteres) y sin datos sensibles.

Modo real, en este orden; cada denegacion responde 403 y queda **auditada**:

1. token de administrador valido (`reason: token_invalido`)
2. el escenario admite remediacion real en el catalogo
   (`reason: modo_no_permitido`; `clave-iam-nueva` es solo simulado)
3. el recurso tiene la etiqueta `secops-lab=true`, comprobada con
   `DescribeSecurityGroups` o `GetBucketTagging` (`reason: recurso_sin_etiqueta`)
4. ejecucion de la unica accion permitida:
   - `sg-ssh-abierto` → `ec2:RevokeSecurityGroupIngress` (quita la regla)
   - `bucket-publico` → `s3:PutPublicAccessBlock` (reactiva el bloqueo)

Si la accion falla con un error de AWS (`ClientError`), el incidente **sigue
en ANALYZED** para reintentar, se audita `result: ERROR` con
`reason: ejecucion_fallida` y `aws_error_code` (solo el codigo de AWS, p. ej.
`AccessDenied`), y la respuesta es **502**:

- `AccessDenied`, `AccessDeniedException` o `UnauthorizedOperation` →
  `{"error": "AWS denegó la remediación real. Revisa la etiqueta secops-lab y, en buckets, ABAC activado."}`.
  En S3 la causa habitual es un bucket sin ABAC: la politica IAM condiciona
  por `aws:ResourceTag/secops-lab` y S3 no evalua esa condicion sin ABAC, asi
  que aplica la denegacion por defecto (ver README).
- Cualquier otro `ClientError` → `{"error": "Error interno"}`.

El mensaje original de AWS (con ARNs e IDs de cuenta) nunca llega a la
respuesta ni a la auditoria; solo va al log. Un `aws_error_code` sin forma de
codigo se audita como `Desconocido`.

### Auditoria

Cada decision o denegacion crea una entrada en DynamoDB con pk `INC#<id>` y sk
`AUDIT#<iso>`; en las respuestas esa entrada sale **sin `pk` ni `sk`** y con la
hora en `at` (el contenido de `sk` sin el prefijo `AUDIT#`):

```json
{"action": "APPROVE", "by": "demo o admin", "mode": "simulated o real",
 "result": "APPROVED_SIMULATED | APPROVED_EXECUTED | REJECTED | DENIED | ERROR",
 "reason": "token_invalido | modo_no_permitido | recurso_sin_etiqueta | datos_invalidos | ejecucion_fallida",
 "aws_error_code": "AccessDenied",
 "note": "", "at": "2026-12-12T12:00:00Z"}
```

`reason` solo aparece en denegaciones y fallos; `aws_error_code` solo en
`result: ERROR` (fallo de la accion real); `by` es `admin` cuando el token
es valido y `demo` en el resto. El token presentado nunca se guarda.

### Params sustituidos en el demo (hito 3)

`POST /api/demo/{scenario_id}` acepta un cuerpo JSON opcional
`{"params": {...}}` que **sustituye los parametros del escenario** (los no
indicados se conservan):

- Exige la cabecera `x-admin-token` valida (misma comprobacion en tiempo
  constante que `approve`). Sin token valido: **403** `{"error": "Prohibido"}`
  y no se crea nada.
- Solo se admiten los parametros de remediacion de cada escenario:
  `group_id`, `protocol`, `port`, `cidr` en `sg-ssh-abierto` y `bucket` en
  `bucket-publico`. `clave-iam-nueva` no admite sustitucion.
- Los valores se validan con las mismas expresiones regulares que la
  remediacion real (`_SG_ID_RE`, `_BUCKET_RE`, `_CIDR_RE`): invalidos o
  desconocidos → **400**.
- Sin `params` en el cuerpo el comportamiento es el de siempre (publico).

Ademas, `POST /api/demo/{scenario_id}` devuelve **201** aunque falle la
invocacion asincrona del analizador: el incidente queda en `NEW` y el fallo
solo va al log. Un cuerpo que no es JSON valido responde 400.

## Objeto incidente

```json
{
  "id": "string",
  "status": "ANALYZED",
  "scenario": "sg-ssh-abierto",
  "source": "cloudtrail o demo",
  "created_at": "2026-12-12T00:00:00Z",
  "event": {"name": "", "time": "", "region": "", "actor_type": "", "actor_name": "",
            "source_ip_masked": "", "client": "", "params": {}},
  "report": {"severity": "HIGH", "summary": "", "score": 0,
             "mitre": {"id": "T1133", "name": "", "url": ""},
             "remediation": {"command": "", "modes": ["simulated", "real"]},
             "model_id": "", "usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}},
  "decision": null,
  "audit": []
}
```

`decision`, una vez decidida: `{"by": "demo o admin", "at": "", "mode": "", "note": ""}`.

`audit` es una lista de entradas sin las claves internas `pk`/`sk`:
`{"action", "by", "mode", "result", "note", "at", "reason"?, "aws_error_code"?}`.

El `event.time` de un incidente creado por la API es la hora actual (UTC), no
la fecha fija del fichero de escenarios.

Si el analisis falla, `status` es `FAILED` y el informe es
`{"error": "No se pudo completar el analisis"}`: un mensaje generico, el detalle
solo va a los logs. En un analisis cacheado por escenario, `usage` es cero
(hubo una unica llamada al modelo).

Los incidentes del recolector (hito 5) llevan `source: "cloudtrail"`,
`event.time` con la hora del evento de CloudTrail y en `event.params` solo los
hechos acotados de `docs/architecture.md` ("Recolector"). No usan la cache por
escenario: su `usage` refleja siempre una llamada al modelo.
