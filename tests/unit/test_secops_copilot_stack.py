"""Tests del stack CDK: tabla, Lambdas api, analyzer y collector, Function URL,
logs, IAM, la web estatica del hito 4 (S3 privado + CloudFront con OAC) y la
programacion del recolector del hito 5."""

import json

import aws_cdk as core
import aws_cdk.assertions as assertions

from secops_copilot.secops_copilot_stack import SecopsCopilotStack

# Acciones permitidas en todo el stack, con su justificacion en el codigo.
ALLOWED_ACTIONS = {
    "dynamodb:GetItem",
    "dynamodb:Query",
    "dynamodb:PutItem",
    "dynamodb:UpdateItem",
    "lambda:InvokeFunction",
    "bedrock:InvokeModel",
    # Hito 3: decision y auditoria.
    "ssm:GetParameter",  # unico parametro: /secops-copilot/admin-token
    "ec2:DescribeSecurityGroups",  # accion List: recurso '*' documentado
    "ec2:RevokeSecurityGroupIngress",  # unica accion real en EC2
    "s3:GetBucketTagging",  # lectura de la etiqueta antes de actuar
    # La accion IAM de la API s3.PutPublicAccessBlock es PutBucketPublicAccessBlock.
    "s3:PutBucketPublicAccessBlock",  # unica accion real en S3
    # Hito 5: recolector.
    "cloudtrail:LookupEvents",  # sin permisos a nivel de recurso: '*' documentado
}
EXPECTED_SIDS = {
    # Lambda api
    "IncidentsRead",
    "IncidentsList",
    "IncidentsCreate",
    "AnalyzerInvoke",
    # Lambda api, hito 3 (decision y auditoria)
    "IncidentDecision",
    "AdminTokenRead",
    "SecurityGroupRead",
    "SecurityGroupRemediate",
    "BucketTaggingRead",
    "BucketRemediate",
    # Lambda analyzer
    "IncidentRead",
    "IncidentUpdate",
    "AnalysisCache",
    "BedrockInferenceProfile",
    "BedrockFoundationModel",
    # Lambda collector (hito 5)
    "CloudTrailLookup",
    "CollectorStateRead",
    "CollectorWrite",
    "CollectorAnalyzerInvoke",
}
# Sids cuyo recurso es la tabla de incidentes (sin tocar el GSI1 salvo listado).
TABLE_SIDS = {
    "IncidentsRead",
    "IncidentsList",
    "IncidentsCreate",
    "IncidentDecision",
    "IncidentRead",
    "IncidentUpdate",
    "AnalysisCache",
    "CollectorStateRead",
    "CollectorWrite",
}
# Acciones reales de remediacion: condicion de etiqueta obligatoria.
REMEDIATION_SIDS = {"SecurityGroupRemediate", "BucketRemediate"}
# Etiqueta que acota el modo real al laboratorio.
TAG_CONDITION = {"StringEquals": {"aws:ResourceTag/secops-lab": "true"}}


def _template() -> assertions.Template:
    app = core.App()
    stack = SecopsCopilotStack(
        app,
        "SecopsCopilotStack",
        env=core.Environment(region="eu-north-1"),
    )
    return assertions.Template.from_stack(stack)


def _handlers(template: assertions.Template) -> dict:
    functions = template.find_resources("AWS::Lambda::Function")
    return {
        logical_id: resource["Properties"]["Handler"]
        for logical_id, resource in functions.items()
    }


def _statements(template: assertions.Template) -> list:
    statements = []
    for logical_id, resource in template.find_resources("AWS::IAM::Policy").items():
        document = resource["Properties"]["PolicyDocument"]
        for statement in document["Statement"]:
            statements.append((logical_id, statement))
    return statements


def test_tabla_incidents_con_gsi1():
    template = _template()

    template.resource_count_is("AWS::DynamoDB::Table", 1)
    template.has_resource_properties(
        "AWS::DynamoDB::Table",
        {
            "TableName": "secops-incidents",
            "BillingMode": "PAY_PER_REQUEST",
            "KeySchema": [
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            "GlobalSecondaryIndexes": assertions.Match.array_with(
                [
                    assertions.Match.object_like(
                        {
                            "IndexName": "GSI1",
                            "KeySchema": [
                                {"AttributeName": "gsi1pk", "KeyType": "HASH"},
                                {"AttributeName": "gsi1sk", "KeyType": "RANGE"},
                            ],
                            "Projection": {"ProjectionType": "ALL"},
                        }
                    )
                ]
            ),
        },
    )
    # Laboratorio: la tabla se elimina junto con el stack.
    template.has_resource(
        "AWS::DynamoDB::Table",
        {"DeletionPolicy": "Delete", "UpdateReplacePolicy": "Delete"},
    )


def test_lambdas_python_312():
    """Las Lambdas del proyecto son Python 3.12, 256 MB y con timeout
    explicito; las otras dos las genera CDK para desplegar la web."""
    ours = ("api.handler.handler", "analyzer.handler.handler", "collector.handler.handler")
    template = _template()

    functions = template.find_resources("AWS::Lambda::Function")
    nuestras = {
        logical_id: resource["Properties"]
        for logical_id, resource in functions.items()
        if resource["Properties"]["Handler"]
        in ours
    }
    assert len(nuestras) == 3
    assert {p["Handler"] for p in nuestras.values()} == set(ours)
    for properties in nuestras.values():
        assert properties["Runtime"] == "python3.12"
        assert properties["MemorySize"] == 256
        assert properties["Timeout"] in (10, 30, 60)

    # Helpers de CDK (BucketDeployment y auto-delete del bucket de la web):
    # generados por CDK, tambien con timeout explicito.
    helpers = [
        resource["Properties"]
        for logical_id, resource in functions.items()
        if logical_id not in nuestras
    ]
    assert len(helpers) == 2
    for properties in helpers:
        assert properties["Handler"] == "index.handler"
        assert properties["Timeout"] == 900


def test_lambda_api_configuracion():
    template = _template()
    analyzer_id = next(
        logical_id
        for logical_id, handler in _handlers(template).items()
        if handler == "analyzer.handler.handler"
    )

    template.has_resource_properties(
        "AWS::Lambda::Function",
        {
            "Handler": "api.handler.handler",
            "Timeout": 10,
            # Concurrencia reservada 5 (coste acotado, docs/architecture.md).
            "ReservedConcurrentExecutions": 5,
            "Environment": {
                "Variables": assertions.Match.object_like(
                    {
                        "TABLE_NAME": assertions.Match.any_value(),
                        # La api solo conoce el nombre del analizador.
                        "ANALYZER_FUNCTION_NAME": assertions.Match.any_value(),
                        # Parametro SSM del token de administrador (hito 3).
                        "ADMIN_TOKEN_PARAM": "/secops-copilot/admin-token",
                    }
                )
            },
        },
    )
    api_functions = [
        resource
        for resource in template.find_resources("AWS::Lambda::Function").values()
        if resource["Properties"]["Handler"] == "api.handler.handler"
    ]
    environment = json.dumps(api_functions[0]["Properties"]["Environment"])
    assert analyzer_id in environment


def test_lambda_analyzer_configuracion():
    template = _template()

    # Timeout explicito de 30 s (AGENTS.md), precios en variables de entorno y
    # concurrencia reservada 3 para acotar el coste del analisis (hito 3).
    template.has_resource_properties(
        "AWS::Lambda::Function",
        {
            "Handler": "analyzer.handler.handler",
            "Timeout": 30,
            "ReservedConcurrentExecutions": 3,
            "Environment": {
                "Variables": assertions.Match.object_like(
                    {
                        "TABLE_NAME": assertions.Match.any_value(),
                        "MODEL_ID": "eu.amazon.nova-2-lite-v1:0",
                        "PRICE_IN_PER_M": "0.30",
                        "PRICE_OUT_PER_M": "2.50",
                    }
                )
            },
        },
    )
    template.has_output("AnalyzerFunctionName", {"Value": assertions.Match.any_value()})


def test_function_url_publica_con_cors_abierto():
    template = _template()

    template.has_resource_properties(
        "AWS::Lambda::Url",
        {
            "AuthType": "NONE",
            "Cors": assertions.Match.object_like(
                {
                    "AllowOrigins": ["*"],
                    "AllowMethods": ["GET", "POST"],
                    "AllowHeaders": ["*"],
                }
            ),
        },
    )
    template.has_output("ApiFunctionUrl", {"Value": assertions.Match.any_value()})


def test_log_groups_con_retencion_7_dias():
    template = _template()

    # api, analyzer, collector y el despliegue de la web.
    template.resource_count_is("AWS::Logs::LogGroup", 4)
    for resource in template.find_resources("AWS::Logs::LogGroup").values():
        properties = resource["Properties"]
        assert properties["RetentionInDays"] == 7
        tags = properties["Tags"]
        assert {"Key": "project", "Value": "secops-copilot"} in tags
        assert {"Key": "secops-lab", "Value": "true"} in tags
        # Laboratorio: los logs se eliminan con el stack.
        assert resource["DeletionPolicy"] == "Delete"
        assert resource["UpdateReplacePolicy"] == "Delete"


def test_etiquetas_del_stack():
    """project=secops-copilot y secops-lab=true en todos los recursos
    etiquetables, incluidos los que genera CDK para la web."""
    template = _template()

    for resource_type in (
        "AWS::DynamoDB::Table",
        "AWS::Lambda::Function",
        "AWS::IAM::Role",
        "AWS::S3::Bucket",
        "AWS::CloudFront::Distribution",
        "AWS::Logs::LogGroup",
        "AWS::Events::Rule",
    ):
        resources = template.find_resources(resource_type)
        assert resources, resource_type
        for resource in resources.values():
            tags = resource["Properties"]["Tags"]
            assert {"Key": "project", "Value": "secops-copilot"} in tags
            assert {"Key": "secops-lab", "Value": "true"} in tags


# Acciones de las politicas que genera CDK para desplegar la web (BucketDeployment):
# helpers, no codigo nuestro, y siempre sobre los buckets del propio stack.
CDK_HELPER_ACTIONS = {
    "s3:GetBucket*",
    "s3:GetObject*",
    "s3:List*",
    "s3:Abort*",
    "s3:DeleteObject*",
    "s3:PutObject",
    "s3:PutObjectLegalHold",
    "s3:PutObjectRetention",
    "s3:PutObjectTagging",
    "s3:PutObjectVersionTagging",
    "cloudfront:CreateInvalidation",
    "cloudfront:GetInvalidation",
}


def test_iam_minimo_privilegio():
    """Sin '*' en acciones y con cada recurso acotado a lo que justifica."""
    template = _template()
    table_logical_ids = set(template.find_resources("AWS::DynamoDB::Table"))
    assert table_logical_ids
    analyzer_id = next(
        logical_id
        for logical_id, handler in _handlers(template).items()
        if handler == "analyzer.handler.handler"
    )

    statements = _statements(template)
    assert statements, "se esperaba al menos una politica IAM inline"
    # Las declaraciones con Sid son las nuestras (con justificacion por Sid);
    # las que no llevan Sid las genera CDK para el BucketDeployment.
    con_sid = [(logical_id, st) for logical_id, st in statements if "Sid" in st]
    helpers = [(logical_id, st) for logical_id, st in statements if "Sid" not in st]
    by_sid = {statement["Sid"]: statement for _, statement in con_sid}
    assert set(by_sid) == EXPECTED_SIDS

    for logical_id, statement in helpers:
        # Las declaraciones sin Sid son del helper de BucketDeployment que
        # genera CDK: acciones acotadas (el recurso "*" de CreateInvalidation
        # lo emite CDK, no hay codigo nuestro ahi).
        assert logical_id.startswith("CustomCDKBucketDeployment"), logical_id
        actions = statement["Action"]
        if isinstance(actions, str):
            actions = [actions]
        assert set(actions) <= CDK_HELPER_ACTIONS, actions
        assert "*" not in actions

    for logical_id, statement in con_sid:
        sid = statement["Sid"]
        actions = statement["Action"]
        if isinstance(actions, str):
            actions = [actions]
        assert "*" not in actions, f"{sid}: accion con comodin"
        assert set(actions) <= ALLOWED_ACTIONS, (
            f"{sid}: acciones fuera de lo justificado: {actions}"
        )

        resources = statement["Resource"]
        if isinstance(resources, (str, dict)):
            resources = [resources]
        dumped = [json.dumps(resource) for resource in resources]
        joined = "".join(dumped)

        if sid.startswith("Bedrock"):
            # Recurso de Bedrock: perfil de inferencia o foundation model.
            assert "bedrock" in joined, f"{sid}: recurso de Bedrock acotado al modelo"
            assert any(
                marker in joined
                for marker in ("foundation-model", "inference-profile")
            ), f"{sid}: debe apuntar al modelo o a su perfil"
            assert table_logical_ids.isdisjoint(set(dumped)), sid
        elif sid in ("AnalyzerInvoke", "CollectorAnalyzerInvoke"):
            # Solo la Lambda analyzer de este stack: ARN via GetAtt, sin comodines.
            assert analyzer_id in joined, f"{sid}: recurso acotado al analizador"
            assert "Fn::GetAtt" in joined, f"{sid}: debe referenciar la funcion"
            assert "*" not in joined, f"{sid}: recurso con comodin"
        elif sid == "SecurityGroupRead":
            # Documentado en la referencia de autorizacion de EC2: Describe es
            # accion List y no admite permisos a nivel de recurso. Compensado en
            # codigo: solo se leen etiquetas y no se actua sin secops-lab=true.
            assert actions == ["ec2:DescribeSecurityGroups"], actions
            assert resources == ["*"], f"{sid}: la accion List exige recurso '*'"
        elif sid == "CloudTrailLookup":
            # Referencia de autorizacion de CloudTrail: LookupEvents no admite
            # permisos a nivel de recurso. Solo lectura, unica accion.
            assert actions == ["cloudtrail:LookupEvents"], actions
            assert resources == ["*"], f"{sid}: LookupEvents exige recurso '*'"
        elif sid in REMEDIATION_SIDS:
            # Recursos acotados + condicion de etiqueta en ambas acciones.
            assert statement.get("Condition") == TAG_CONDITION, (
                f"{sid}: falta la condicion aws:ResourceTag/secops-lab=true"
            )
            if sid == "SecurityGroupRemediate":
                assert "security-group" in joined, sid
            else:
                assert ":s3:::" in joined, sid
        elif sid == "BucketTaggingRead":
            # Lectura de etiquetas: no puede llevar condicion de etiqueta (con
            # ella, un recurso sin etiqueta daria AccessDenied en vez de la
            # etiqueta que hay que comprobar).
            assert actions == ["s3:GetBucketTagging"], actions
            assert ":s3:::" in joined, sid
            assert "Condition" not in statement, f"{sid}: sin condicion de etiqueta"
        elif sid == "AdminTokenRead":
            # Unico parametro SSM al que se tiene acceso.
            assert actions == ["ssm:GetParameter"], actions
            assert ":parameter/secops-copilot/admin-token" in joined, sid
        elif sid in TABLE_SIDS:
            # Todo lo demas son operaciones sobre la tabla de incidentes.
            for item in dumped:
                assert any(
                    table_id in item for table_id in table_logical_ids
                ), f"{sid}: recurso acotado a la tabla, no a {item}"
            if sid == "IncidentsList":
                assert "/index/GSI1" in joined, f"{sid}: debe apuntar al GSI1"
            else:
                assert "/index/" not in joined, f"{sid}: no debe tocar el GSI1"
        else:
            raise AssertionError(f"sid sin justificacion: {sid}")


def test_iam_bedrock_sin_ids_de_cuenta_en_el_codigo():
    """La cuenta del perfil de inferencia es un pseudo-parametro de CFN."""
    template = _template()
    by_sid = {
        statement["Sid"]: statement
        for _, statement in _statements(template)
        if "Sid" in statement
    }

    profile = json.dumps(by_sid["BedrockInferenceProfile"]["Resource"])
    assert "AWS::AccountId" in profile
    assert "inference-profile" in profile
    assert "eu.amazon.nova-2-lite-v1:0" in profile

    foundation = json.dumps(by_sid["BedrockFoundationModel"]["Resource"])
    # Las 6 regiones exactas que enruta el perfil eu.*, sin comodines:
    # una ARN foundation-model por region (el particion es el pseudo-parametro
    # AWS::Partition, por eso la ARN sale como Fn::Join).
    regions = (
        "eu-north-1",
        "eu-west-3",
        "eu-south-1",
        "eu-south-2",
        "eu-west-1",
        "eu-central-1",
    )
    resources = by_sid["BedrockFoundationModel"]["Resource"]
    assert len(resources) == len(regions)
    dumped = [json.dumps(resource) for resource in resources]
    for region in regions:
        expected = f":bedrock:{region}::foundation-model/amazon.nova-2-lite-v1:0"
        assert any(expected in item for item in dumped), expected
        assert region in foundation
    assert "foundation-model" in foundation
    assert "amazon.nova-2-lite-v1:0" in foundation
    # Sin comodines: cada ARN apunta al modelo concreto de su region.
    for item in dumped:
        assert item.count("foundation-model/amazon.nova-2-lite-v1:0") == 1
        assert '"*"' not in item


# --- Web estatica (hito 4) ---------------------------------------------------


def test_web_bucket_privado():
    """Bucket de la web sin acceso publico: bloqueado al 100% y destruible."""
    template = _template()

    template.resource_count_is("AWS::S3::Bucket", 1)
    template.has_resource_properties(
        "AWS::S3::Bucket",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            }
        },
    )
    template.has_resource(
        "AWS::S3::Bucket",
        {"DeletionPolicy": "Delete", "UpdateReplacePolicy": "Delete"},
    )


def test_web_bucket_policy_solo_cloudfront():
    """Politica del bucket: HTTPS obligatorio y lectura unica por OAC."""
    template = _template()

    policies = template.find_resources("AWS::S3::BucketPolicy")
    assert len(policies) == 1
    statements = next(iter(policies.values()))["Properties"]["PolicyDocument"][
        "Statement"
    ]

    denegar_plano = [
        statement
        for statement in statements
        if statement["Effect"] == "Deny"
        and statement.get("Condition")
        == {"Bool": {"aws:SecureTransport": "false"}}
    ]
    assert len(denegar_plano) == 1

    oac = [
        statement
        for statement in statements
        if statement["Principal"]
        == {"Service": "cloudfront.amazonaws.com"}
    ]
    assert len(oac) == 1
    assert oac[0]["Action"] == "s3:GetObject"
    dumped = json.dumps(oac[0])
    assert "distribution" in dumped, "la condicion SourceArn debe ser la distribution"
    assert "/*" in json.dumps(oac[0]["Resource"]), "GetObject sobre objetos/*"


def test_cloudfront_con_oac():
    """Distribution con OAC hacia el bucket privado, HTTPS y raiz index.html."""
    template = _template()

    template.resource_count_is("AWS::CloudFront::OriginAccessControl", 1)
    template.has_resource_properties(
        "AWS::CloudFront::Distribution",
        {
            "DistributionConfig": assertions.Match.object_like(
                {
                    "DefaultRootObject": "index.html",
                    "DefaultCacheBehavior": assertions.Match.object_like(
                        {
                            "ViewerProtocolPolicy": "redirect-to-https",
                            "AllowedMethods": ["GET", "HEAD", "OPTIONS"],
                        }
                    ),
                }
            )
        },
    )


def test_cabeceras_seguridad_cloudfront():
    """CSP restrictiva (solo la propia API), nosniff y sin referrer."""
    template = _template()

    policies = template.find_resources("AWS::CloudFront::ResponseHeadersPolicy")
    assert len(policies) == 1
    config = next(iter(policies.values()))["Properties"][
        "ResponseHeadersPolicyConfig"
    ]
    security = config["SecurityHeadersConfig"]

    # La CSP se construye con la Function URL (token de CloudFormation).
    csp = json.dumps(security["ContentSecurityPolicy"]["ContentSecurityPolicy"])
    assert security["ContentSecurityPolicy"]["Override"] is True
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "connect-src 'self'" in csp
    assert "ApiFunctionFunctionUrl" in csp, "connect-src debe incluir la API"
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action 'none'" in csp
    assert "frame-ancestors 'none'" in csp

    assert security["ContentTypeOptions"] == {"Override": True}
    assert security["ReferrerPolicy"] == {
        "ReferrerPolicy": "no-referrer",
        "Override": True,
    }


def test_despliegue_web_genera_config_json():
    """BucketDeployment sube web/ y config.json con la Function URL."""
    template = _template()

    deployments = template.find_resources("Custom::CDKBucketDeployment")
    assert len(deployments) == 1
    properties = next(iter(deployments.values()))["Properties"]

    # Dos fuentes: los assets de web/ y config.json generado.
    assert len(properties["SourceObjectKeys"]) == 2
    assert len(properties["SourceMarkers"]) == 2
    # El segundo marcador sustituye la URL de la Function en config.json.
    marcador = json.dumps(properties["SourceMarkers"][1])
    assert "ApiFunctionFunctionUrl" in marcador
    assert "FunctionUrl" in marcador
    # Invalidacion de la distribution y poda de objetos obsoletos.
    assert properties["WaitForDistributionInvalidation"] is True
    assert properties["Prune"] is True
    assert properties["DistributionPaths"] == ["/*"]
    assert "DestinationBucketName" in properties


def test_salida_website_url():
    template = _template()

    template.has_output(
        "WebsiteUrl",
        {
            "Value": assertions.Match.object_like(
                {"Fn::Join": ["", ["https://", assertions.Match.any_value()]]}
            )
        },
    )


# --- Recolector (hito 5) -------------------------------------------------------

def _function_id(template: assertions.Template, handler: str) -> str:
    return next(
        logical_id
        for logical_id, name in _handlers(template).items()
        if name == handler
    )


def test_lambda_collector_configuracion():
    template = _template()
    analyzer_id = _function_id(template, "analyzer.handler.handler")

    template.has_resource_properties(
        "AWS::Lambda::Function",
        {
            "Handler": "collector.handler.handler",
            "Runtime": "python3.12",
            "MemorySize": 256,
            "Timeout": 60,
            # Una sola ejecucion a la vez sobre la marca de tiempo.
            "ReservedConcurrentExecutions": 1,
            "Environment": {
                "Variables": {
                    "TABLE_NAME": assertions.Match.any_value(),
                    "ANALYZER_FUNCTION_NAME": assertions.Match.any_value(),
                    "IGNORED_ROLE_NAMES": assertions.Match.any_value(),
                }
            },
        },
    )
    collector = template.find_resources("AWS::Lambda::Function")[
        _function_id(template, "collector.handler.handler")
    ]
    variables = collector["Properties"]["Environment"]["Variables"]
    assert variables["ANALYZER_FUNCTION_NAME"] == {"Ref": analyzer_id}
    template.has_output("CollectorFunctionName", {"Value": assertions.Match.any_value()})


def test_collector_ignora_los_roles_del_stack():
    """IGNORED_ROLE_NAMES lleva los roles de las tres Lambdas del proyecto."""
    template = _template()
    functions = template.find_resources("AWS::Lambda::Function")
    collector = functions[_function_id(template, "collector.handler.handler")]
    joined = collector["Properties"]["Environment"]["Variables"]["IGNORED_ROLE_NAMES"]
    separator, refs = joined["Fn::Join"]
    assert separator == ","
    expected = {
        functions[_function_id(template, handler)]["Properties"]["Role"]["Fn::GetAtt"][0]
        for handler in (
            "api.handler.handler",
            "analyzer.handler.handler",
            "collector.handler.handler",
        )
    }
    assert {ref["Ref"] for ref in refs} == expected


def test_collector_programado_cada_minuto():
    template = _template()
    collector_id = _function_id(template, "collector.handler.handler")

    template.resource_count_is("AWS::Events::Rule", 1)
    template.has_resource_properties(
        "AWS::Events::Rule",
        {
            "ScheduleExpression": "rate(1 minute)",
            "State": "ENABLED",
            "Targets": [
                assertions.Match.object_like(
                    {
                        "Arn": {"Fn::GetAtt": [collector_id, "Arn"]},
                        "RetryPolicy": {"MaximumRetryAttempts": 0},
                    }
                )
            ],
        },
    )
    # Solo EventBridge, y solo desde esta regla, puede invocar al colector.
    rule_id = next(iter(template.find_resources("AWS::Events::Rule")))
    template.has_resource_properties(
        "AWS::Lambda::Permission",
        {
            "Action": "lambda:InvokeFunction",
            "FunctionName": {"Fn::GetAtt": [collector_id, "Arn"]},
            "Principal": "events.amazonaws.com",
            "SourceArn": {"Fn::GetAtt": [rule_id, "Arn"]},
        },
    )
