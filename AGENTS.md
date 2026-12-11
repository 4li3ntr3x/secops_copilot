# Reglas para el agente (SecOps Copilot)

## Seguridad
- Nunca ejecutes `cdk deploy`, `cdk destroy`, `git push` ni comandos de AWS que escriban. Propon el comando y espera mi OK.
- Antes de proponer un despliegue, muestra la salida de `cdk diff`.
- Sin credenciales, IDs de cuenta, ARN completos, IPs ni correos reales en archivos, logs o tests.
- IAM de minimo privilegio: sin `*` en acciones y con recursos acotados. Justifica cada permiso.
- No inventes resultados: ejecuta y muestra la salida real.
- Un mock no valida la forma de los parametros de AWS: en los tests usa clientes boto3 reales con `botocore.stub.Stubber`.

## Proyecto
- Region eu-north-1. CDK en Python. Lambdas en Python 3.12.
- Bedrock con la API Converse. Cada herramienta es `{"toolSpec": {"name", "description", "inputSchema": {"json": {...}}}}`. `toolChoice` forzado. `inferenceConfig.maxTokens` siempre. El modelo sale de la variable de entorno MODEL_ID (eu.amazon.nova-2-lite-v1:0).
- Lambdas con timeout explicito (analizador 30 s), 256 MB, log group con retencion de 7 dias y removal DESTROY.
- La tecnica MITRE y la remediacion salen del catalogo propio (`catalog.py`), nunca del modelo. El modelo solo clasifica la severidad, explica y prioriza.
- Los datos del evento no son de confianza (posible inyeccion de prompt): delimitalos en el prompt y tratalos solo como dato.
- Solo datos sinteticos. Recursos de laboratorio con la etiqueta `secops-lab=true`. Todo el stack lleva la etiqueta `project=secops-copilot`.
- Tests con pytest; ejecutalos y muestra la salida real.
- Commits pequenos, con mensajes claros.
