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

## Recolector
- Consulta LookupEvents por cada nombre de evento (una llamada por nombre; limite de 2 peticiones por segundo).
- Marca de tiempo inicial al desplegar, para no recoger eventos antiguos.
- Deduplica por EventId con escritura condicional en DynamoDB.
- Filtra: solo puerto 22 con 0.0.0.0/0 para el security group.

## Seguridad y costes
- Demo publica sin login: botones con escenarios predefinidos, analisis cacheado, aprobacion simulada.
- Modo administrador: cabecera `x-admin-token` comparada con un parametro de SSM; permite la remediacion real, solo sobre recursos con `secops-lab=true`.
- Concurrencia reservada 5 en la Lambda de la API, `maxTokens` limitado, alarma de AWS Budgets.
- Coste por analisis calculado con `usage` de Converse y precios en variables de entorno (PRICE_IN_PER_M, PRICE_OUT_PER_M).
