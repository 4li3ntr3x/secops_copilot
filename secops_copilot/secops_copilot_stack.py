"""Stack de SecOps Copilot: DynamoDB, Lambdas api, analyzer y collector, y la
web estatica (hitos 1 a 5).

Diseno segun docs/architecture.md y docs/api-contract.md.
"""

from pathlib import Path

from aws_cdk import (
    Aws,
    CfnOutput,
    CfnResource,
    Duration,
    Fn,
    RemovalPolicy,
    Stack,
    Tags,
    aws_cloudfront as cloudfront,
    aws_cloudfront_origins as origins,
    aws_dynamodb as dynamodb,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as _lambda,
    aws_logs as logs,
    aws_s3 as s3,
    aws_s3_deployment as s3_deployment,
)
from constructs import Construct

# Codigo compartido por las Lambdas: el paquete secops_copilot/ (api/,
# analyzer/, collector/ y sanitize.py). El stack se excluye: es codigo de CDK.
CODE_DIR = str(Path(__file__).resolve().parent)
CODE_EXCLUDE = [
    "secops_copilot_stack.py",
    "**/__pycache__",
    "**/__pycache__/**",
    "**/*.pyc",
    "**/*.pyo",
]

# Web estatica del hito 4 (HTML + CSS + JS, sin framework ni build). La URL de
# la API no esta aqui: el stack genera config.json junto a la web.
WEB_DIR = str(Path(__file__).resolve().parent.parent / "web")

# Modelo y tarifas por millon de tokens (docs/architecture.md: coste desde
# `usage` con PRICE_IN_PER_M y PRICE_OUT_PER_M). Tarifa estandar de Nova 2 Lite
# publicada en aws.amazon.com/bedrock/pricing (dic-2026); se pueden sobrescribir
# en el despliegue: cdk deploy -c model_id=... -c price_in_per_m=...
DEFAULT_MODEL_ID = "eu.amazon.nova-2-lite-v1:0"
DEFAULT_PRICE_IN_PER_M = "0.30"
DEFAULT_PRICE_OUT_PER_M = "2.50"

# Perfil geografico `eu.*`: ademas del perfil (region origen + cuenta) hace
# falta permiso sobre el foundation model en cada region de destino del perfil.
# Regioneras exactas que enruta el perfil eu.amazon.nova-2-lite-v1:0 (6).
# Si se cambia MODEL_ID a otro perfil geografico/global, ampliar estas regiones.
GEO_PREFIX = "eu."
GEO_PROFILE_REGIONS = (
    "eu-north-1",
    "eu-west-3",
    "eu-south-1",
    "eu-south-2",
    "eu-west-1",
    "eu-central-1",
)

# Parameter SSM SecureString con el token del modo real (hito 3). Lo crea el
# administrador fuera del stack: este codigo solo lo lee, nunca lo escribe.
ADMIN_TOKEN_PARAM = "/secops-copilot/admin-token"

# Etiquetas de todo el recurso de laboratorio, en formato de CloudFormation
# (para los recursos crudos de CDK que no llevan TagManager).
STACK_TAGS = [
    {"Key": "project", "Value": "secops-copilot"},
    {"Key": "secops-lab", "Value": "true"},
]


class SecopsCopilotStack(Stack):
    """Tabla de incidentes `secops-incidents`, Lambda api y Lambda analyzer."""

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Todo el stack (y por tanto todos sus recursos) lleva las etiquetas del
        # proyecto y del laboratorio. Se aplican a nivel de stack para que
        # alcancen tambien a los recursos que genera CDK (BucketDeployment,
        # auto-delete del bucket de la web).
        Tags.of(self).add("project", "secops-copilot")
        Tags.of(self).add("secops-lab", "true")

        model_id = self.node.try_get_context("model_id") or DEFAULT_MODEL_ID
        price_in = str(
            self.node.try_get_context("price_in_per_m") or DEFAULT_PRICE_IN_PER_M
        )
        price_out = str(
            self.node.try_get_context("price_out_per_m") or DEFAULT_PRICE_OUT_PER_M
        )
        is_geo_profile = model_id.startswith(GEO_PREFIX)
        foundation_model_id = (
            model_id[len(GEO_PREFIX) :] if is_geo_profile else model_id
        )
        foundation_regions = (
            GEO_PROFILE_REGIONS if is_geo_profile else (self.region,)
        )

        # --- DynamoDB (docs/architecture.md) --------------------------------
        # Unica tabla: incidentes (pk INC#<id>/sk META), auditoria
        # (pk INC#<id>/sk AUDIT#<iso>), cache de analisis (pk CACHE#<scenario>)
        # y estado del recolector (STATE#collector).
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

        # --- Lambda analyzer (hito 2) ---------------------------------------
        # Timeout explicito de 30 s (AGENTS.md): incluye la llamada a Bedrock.
        analyzer_log_group = logs.LogGroup(
            self,
            "AnalyzerLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        analyzer_fn = _lambda.Function(
            self,
            "AnalyzerFunction",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="analyzer.handler.handler",
            code=_lambda.Code.from_asset(CODE_DIR, exclude=CODE_EXCLUDE),
            timeout=Duration.seconds(30),
            memory_size=256,
            # Concurrencia reservada 3: coste acotado del analisis (hito 3).
            reserved_concurrent_executions=3,
            log_group=analyzer_log_group,
            environment={
                "TABLE_NAME": table.table_name,
                "MODEL_ID": model_id,
                "PRICE_IN_PER_M": price_in,
                "PRICE_OUT_PER_M": price_out,
            },
        )

        # --- IAM del analizador (minimo privilegio) -------------------------
        # GetItem: lee el incidente y su cache por escenario.
        analyzer_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentRead",
                actions=["dynamodb:GetItem"],
                resources=[table.table_arn],
            )
        )
        # UpdateItem: guarda ANALYZED/FAILED y el informe, solo desde NEW.
        analyzer_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentUpdate",
                actions=["dynamodb:UpdateItem"],
                resources=[table.table_arn],
            )
        )
        # PutItem: cache del analisis por escenario (pk CACHE#<scenario>).
        analyzer_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="AnalysisCache",
                actions=["dynamodb:PutItem"],
                resources=[table.table_arn],
            )
        )
        # Bedrock Converse exige bedrock:InvokeModel. Para un perfil geografico
        # hace falta permiso sobre el perfil (con la cuenta del despliegue, como
        # pseudo-parametro de CloudFormation) y sobre el foundation model en la
        # region de origen y las de destino.
        if is_geo_profile:
            analyzer_fn.add_to_role_policy(
                iam.PolicyStatement(
                    sid="BedrockInferenceProfile",
                    actions=["bedrock:InvokeModel"],
                    resources=[
                        self.format_arn(
                            service="bedrock",
                            resource="inference-profile",
                            resource_name=model_id,
                            account=self.account,
                        )
                    ],
                )
            )
        analyzer_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="BedrockFoundationModel",
                actions=["bedrock:InvokeModel"],
                resources=[
                    self.format_arn(
                        service="bedrock",
                        region=region,
                        account="",
                        resource="foundation-model",
                        resource_name=foundation_model_id,
                    )
                    for region in foundation_regions
                ],
            )
        )

        # --- Lambda api ------------------------------------------------------
        api_log_group = logs.LogGroup(
            self,
            "ApiLogGroup",
            # Retencion de 7 dias y eliminacion con el stack (laboratorio).
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        api_fn = _lambda.Function(
            self,
            "ApiFunction",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="api.handler.handler",
            code=_lambda.Code.from_asset(CODE_DIR, exclude=CODE_EXCLUDE),
            timeout=Duration.seconds(10),
            memory_size=256,
            # Concurrencia reservada 5 (coste acotado, docs/architecture.md).
            reserved_concurrent_executions=5,
            log_group=api_log_group,
            environment={
                "TABLE_NAME": table.table_name,
                "ANALYZER_FUNCTION_NAME": analyzer_fn.function_name,
                # Parametro SSM SecureString del token de administrador.
                "ADMIN_TOKEN_PARAM": ADMIN_TOKEN_PARAM,
            },
        )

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

        # --- IAM de la api (minimo privilegio) ------------------------------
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
        # PutItem: crear el incidente NEW en POST /api/demo/{scenario_id} y
        # registrar las entradas de auditoria (AUDIT#<iso>) de las decisiones.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentsCreate",
                actions=["dynamodb:PutItem"],
                resources=[table.table_arn],
            )
        )
        # Invocacion asincrona del analizador tras crear el incidente.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="AnalyzerInvoke",
                actions=["lambda:InvokeFunction"],
                resources=[analyzer_fn.function_arn],
            )
        )

        # --- IAM de decisiones (hito 3, minimo privilegio) ------------------
        # UpdateItem: transicion de estado de la decision (solo desde ANALYZED)
        # y campo `decision` en el propio incidente.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="IncidentDecision",
                actions=["dynamodb:UpdateItem"],
                resources=[table.table_arn],
            )
        )
        # GetParameter: la cabecera x-admin-token se compara con el SecureString
        # /secops-copilot/admin-token. Unico parametro al que se tiene acceso.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="AdminTokenRead",
                actions=["ssm:GetParameter"],
                resources=[
                    self.format_arn(
                        service="ssm",
                        resource="parameter",
                        resource_name=ADMIN_TOKEN_PARAM.lstrip("/"),
                    )
                ],
            )
        )
        # DescribeSecurityGroups (accion List): la documentacion de servicios de
        # AWS no le admite permisos a nivel de recurso (solo la condicion
        # ec2:Region), por lo que el recurso es '*'. Se compensa en codigo: la
        # llamada sirve para leer la etiqueta y no se actua sin secops-lab=true,
        # y la accion mutadora si lleva la condicion de etiqueta.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityGroupRead",
                actions=["ec2:DescribeSecurityGroups"],
                resources=["*"],
            )
        )
        # RevokeSecurityGroupIngress: recurso security-group acotado a los
        # laboratorios por la etiqueta (aws:ResourceTag admitida, segun la
        # referencia de autorizacion de Amazon EC2).
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityGroupRemediate",
                actions=["ec2:RevokeSecurityGroupIngress"],
                resources=[
                    self.format_arn(
                        service="ec2",
                        resource="security-group",
                        resource_name="*",
                    )
                ],
                conditions={
                    "StringEquals": {"aws:ResourceTag/secops-lab": "true"}
                },
            )
        )
        # GetBucketTagging: se usa justo para comprobar la etiqueta, por lo que
        # no puede llevar condicion de etiqueta (con ella, un recurso sin
        # etiqueta daria AccessDenied en vez de devolver sus etiquetas).
        # ARN de S3: sin region ni cuenta (`arn:<particion>:s3:::*`).
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="BucketTaggingRead",
                actions=["s3:GetBucketTagging"],
                resources=[f"arn:{Aws.PARTITION}:s3:::*"],
            )
        )
        # PutPublicAccessBlock: la accion IAM real de la API
        # s3.PutPublicAccessBlock es s3:PutBucketPublicAccessBlock (no existe
        # s3:PutPublicAccessBlock). Condicion de etiqueta admitida por la
        # referencia de autorizacion de Amazon S3.
        api_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="BucketRemediate",
                actions=["s3:PutBucketPublicAccessBlock"],
                resources=[f"arn:{Aws.PARTITION}:s3:::*"],
                conditions={
                    "StringEquals": {"aws:ResourceTag/secops-lab": "true"}
                },
            )
        )

        # --- Lambda collector (hito 5) --------------------------------------
        # Cada minuto: LookupEvents, saneado, dedupe y analisis asincrono.
        # Timeout de 60 s: 5 consultas espaciadas 0,5 s, paginacion acotada y
        # hasta 10 incidentes. Concurrencia reservada 1: dos ejecuciones nunca
        # se solapan sobre la misma marca de tiempo.
        collector_log_group = logs.LogGroup(
            self,
            "CollectorLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        collector_fn = _lambda.Function(
            self,
            "CollectorFunction",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="collector.handler.handler",
            code=_lambda.Code.from_asset(CODE_DIR, exclude=CODE_EXCLUDE),
            timeout=Duration.seconds(60),
            memory_size=256,
            reserved_concurrent_executions=1,
            log_group=collector_log_group,
            environment={
                "TABLE_NAME": table.table_name,
                "ANALYZER_FUNCTION_NAME": analyzer_fn.function_name,
            },
        )
        # Los cambios que hacen los roles de este stack (p. ej. la remediacion
        # real de la api) no son incidentes: el colector los ignora por nombre
        # de rol (sessionIssuer.userName en CloudTrail).
        collector_fn.add_environment(
            "IGNORED_ROLE_NAMES",
            Fn.join(
                ",",
                [
                    api_fn.role.role_name,
                    analyzer_fn.role.role_name,
                    collector_fn.role.role_name,
                ],
            ),
        )

        # EventBridge cada minuto. Sin reintentos: la siguiente ejecucion, un
        # minuto despues, repite la ventana con solape.
        events.Rule(
            self,
            "CollectorSchedule",
            description="Ejecuta el recolector de CloudTrail cada minuto",
            schedule=events.Schedule.rate(Duration.minutes(1)),
            targets=[targets.LambdaFunction(collector_fn, retry_attempts=0)],
        )

        # --- IAM del colector (minimo privilegio) ---------------------------
        # LookupEvents no admite permisos a nivel de recurso (referencia de
        # autorizacion de CloudTrail): el recurso es '*'. Es solo lectura del
        # historial de eventos de administracion y se usa con filtros por
        # nombre de evento en codigo.
        collector_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="CloudTrailLookup",
                actions=["cloudtrail:LookupEvents"],
                resources=["*"],
            )
        )
        # GetItem: lee la marca de tiempo (pk STATE#collector).
        collector_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="CollectorStateRead",
                actions=["dynamodb:GetItem"],
                resources=[table.table_arn],
            )
        )
        # PutItem: guarda la marca y crea los incidentes NEW con escritura
        # condicional (attribute_not_exists: deduplicacion por EventId).
        collector_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="CollectorWrite",
                actions=["dynamodb:PutItem"],
                resources=[table.table_arn],
            )
        )
        # Invocacion asincrona del analizador tras crear el incidente.
        collector_fn.add_to_role_policy(
            iam.PolicyStatement(
                sid="CollectorAnalyzerInvoke",
                actions=["lambda:InvokeFunction"],
                resources=[analyzer_fn.function_arn],
            )
        )

        # --- Web estatica (hito 4) ------------------------------------------
        # Bucket privado: sin acceso publico, solo CloudFront con OAC.
        # auto_delete_objects para poder destruir el stack en el laboratorio.
        website_bucket = s3.Bucket(
            self,
            "WebsiteBucket",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
        )
        # El proveedor de auto-eliminacion de CDK se materializa como
        # CfnResource generico (sin TagManager): los aspectos de etiquetas no
        # lo alcanzan, asi que sus recursos crudos se etiquetan a mano para que
        # tambien lleven project=secops-copilot y secops-lab=true.
        proveedor_auto_delete = self.node.try_find_child(
            "Custom::S3AutoDeleteObjectsCustomResourceProvider"
        )
        if proveedor_auto_delete is not None:
            for hijo in proveedor_auto_delete.node.find_all():
                if isinstance(hijo, CfnResource):
                    hijo.add_property_override("Tags", STACK_TAGS)

        # Cabeceras de seguridad en todas las respuestas de CloudFront. La CSP
        # solo permite cargar recursos propios y hablar con esta API (la URL
        # sale del stack, no del codigo de la web).
        website_csp = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self' "
            f"{function_url.url}; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'"
        )
        security_headers = cloudfront.ResponseHeadersPolicy(
            self,
            "WebsiteSecurityHeaders",
            comment="Cabeceras de seguridad de la web de SecOps Copilot",
            security_headers_behavior=cloudfront.ResponseSecurityHeadersBehavior(
                content_security_policy=cloudfront.ResponseHeadersContentSecurityPolicy(
                    content_security_policy=website_csp,
                    override=True,
                ),
                content_type_options=cloudfront.ResponseHeadersContentTypeOptions(
                    override=True
                ),
                referrer_policy=cloudfront.ResponseHeadersReferrerPolicy(
                    referrer_policy=cloudfront.HeadersReferrerPolicy.NO_REFERRER,
                    override=True,
                ),
            ),
        )

        # Distribution con OAC: origen S3 privado y HTTPS obligatorio.
        distribution = cloudfront.Distribution(
            self,
            "WebsiteDistribution",
            default_root_object="index.html",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3BucketOrigin.with_origin_access_control(website_bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                allowed_methods=cloudfront.AllowedMethods.ALLOW_GET_HEAD_OPTIONS,
                cache_policy=cloudfront.CachePolicy.CACHING_OPTIMIZED,
                response_headers_policy=security_headers,
            ),
            price_class=cloudfront.PriceClass.PRICE_CLASS_100,
        )

        # Log group del despliegue: retencion de 7 dias y DESTROY (AGENTS.md).
        website_deploy_log_group = logs.LogGroup(
            self,
            "WebsiteDeployLogGroup",
            retention=logs.RetentionDays.ONE_WEEK,
            removal_policy=RemovalPolicy.DESTROY,
        )

        # Despliegue de la web con BucketDeployment: los assets de web/ mas
        # config.json, que el stack genera con la URL de la Function URL (la
        # URL de la API no va escrita en el codigo de la pagina).
        website_deployment = s3_deployment.BucketDeployment(
            self,
            "WebsiteDeployment",
            sources=[
                s3_deployment.Source.asset(WEB_DIR),
                s3_deployment.Source.json_data(
                    "config.json", {"api_base_url": function_url.url}
                ),
            ],
            destination_bucket=website_bucket,
            distribution=distribution,
            distribution_paths=["/*"],
            log_group=website_deploy_log_group,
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
            "AnalyzerFunctionName",
            value=analyzer_fn.function_name,
            description="Nombre de la Lambda analyzer",
        )
        CfnOutput(
            self,
            "CollectorFunctionName",
            value=collector_fn.function_name,
            description="Nombre de la Lambda collector",
        )
        CfnOutput(
            self,
            "IncidentsTableName",
            value=table.table_name,
            description="Tabla de incidentes",
        )
        CfnOutput(
            self,
            "WebsiteUrl",
            value=f"https://{distribution.domain_name}",
            description="URL de la web estatica (CloudFront)",
        )
