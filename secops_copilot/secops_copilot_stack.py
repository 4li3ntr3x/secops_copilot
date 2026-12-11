"""Stack base de SecOps Copilot (hito 1): DynamoDB + Lambda api con Function URL.

Diseno segun docs/architecture.md y docs/api-contract.md.
"""

from pathlib import Path

from aws_cdk import (
    CfnOutput,
    Duration,
    RemovalPolicy,
    Stack,
    Tags,
    aws_dynamodb as dynamodb,
    aws_iam as iam,
    aws_lambda as _lambda,
    aws_logs as logs,
)
from constructs import Construct

# Codigo de la Lambda api (handler.py + catalog.py + scenarios.json)
API_ASSET_DIR = str(Path(__file__).resolve().parent / "api")


class SecopsCopilotStack(Stack):
    """Tabla de incidentes `secops-incidents` y Lambda `api` publica."""

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Todo el stack (y por tanto todos sus recursos) lleva la etiqueta del proyecto.
        Tags.of(self).add("project", "secops-copilot")

        # --- DynamoDB (docs/architecture.md) --------------------------------
        # Unica tabla: incidentes (pk INC#<id>/sk META), auditoria
        # (pk INC#<id>/sk AUDIT#<iso>) y estado del recolector (STATE#collector).
        table = dynamodb.Table(
            self,
            "IncidentsTable",
            table_name="secops-incidents",
            partition_key=dynamodb.Attribute(
                name="pk", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(name="sk", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        # GSI1: listado de incidentes, mas nuevos primero (gsi1sk = created_at).
        table.add_global_secondary_index(
            index_name="GSI1",
            partition_key=dynamodb.Attribute(
                name="gsi1pk", type=dynamodb.AttributeType.STRING
            ),
            sort_key=dynamodb.Attribute(
                name="gsi1sk", type=dynamodb.AttributeType.STRING
            ),
            projection_type=dynamodb.ProjectionType.ALL,
        )
        Tags.of(table).add("secops-lab", "true")

        # --- Lambda api ------------------------------------------------------
        api_log_group = logs.LogGroup(
            self,
            "ApiLogGroup",
            # Retencion de 7 dias y eliminacion con el stack (laboratorio).
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )
        Tags.of(api_log_group).add("secops-lab", "true")

        api_fn = _lambda.Function(
            self,
            "ApiFunction",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="handler.handler",
            code=_lambda.Code.from_asset(
                API_ASSET_DIR,
                exclude=["__pycache__", "__pycache__/**", "*.pyc", "*.pyo"],
            ),
            timeout=Duration.seconds(10),
            memory_size=256,
            # Concurrencia reservada 5 (coste acotado, docs/architecture.md).
            reserved_concurrent_executions=5,
            log_group=api_log_group,
            environment={"TABLE_NAME": table.table_name},
        )
        Tags.of(api_fn).add("secops-lab", "true")

        # --- Function URL publica con CORS abierto (MVP) ---------------------
        # El CORS se configura aqui y no en el handler para no duplicar cabeceras.
        function_url = api_fn.add_function_url(
            auth_type=_lambda.FunctionUrlAuthType.NONE,
            cors=_lambda.FunctionUrlCorsOptions(
                allowed_origins=["*"],
                allowed_methods=[_lambda.HttpMethod.GET, _lambda.HttpMethod.POST],
                allowed_headers=["*"],
                max_age=Duration.minutes(5),
            ),
        )

        # --- IAM (minimo privilegio) ----------------------------------------
        # GetItem: detalle de un incidente (GET /api/incidents/{id}).
        # Query sobre la tabla: auditoria del incidente (sk AUDIT#<iso>).
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentsRead",
                actions=["dynamodb:GetItem", "dynamodb:Query"],
                resources=[table.table_arn],
            )
        )
        # Query sobre GSI1: listado (GET /api/incidents).
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentsList",
                actions=["dynamodb:Query"],
                resources=[f"{table.table_arn}/index/GSI1"],
            )
        )
        # PutItem: crear el incidente NEW en POST /api/demo/{scenario_id}.
        # Sin Scan/Delete/Update: el Hito 3 anadira UpdateItem para decisiones.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentsCreate",
                actions=["dynamodb:PutItem"],
                resources=[table.table_arn],
            )
        )

        CfnOutput(
            self,
            "ApiFunctionUrl",
            value=function_url.url,
            description="URL publica de la Lambda api",
        )
        CfnOutput(
            self,
            "ApiFunctionName",
            value=api_fn.function_name,
            description="Nombre de la Lambda api",
        )
        CfnOutput(
            self,
            "IncidentsTableName",
            value=table.table_name,
            description="Tabla de incidentes",
        )
