"""Tests del stack CDK (hito 1): tabla, Lambda api, Function URL, logs e IAM."""

import json

import aws_cdk as core
import aws_cdk.assertions as assertions

from secops_copilot.secops_copilot_stack import SecopsCopilotStack


def _template() -> assertions.Template:
    app = core.App()
    stack = SecopsCopilotStack(
        app,
        "SecopsCopilotStack",
        env=core.Environment(region="eu-north-1"),
    )
    return assertions.Template.from_stack(stack)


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


def test_lambda_api_configuracion():
    template = _template()

    template.resource_count_is("AWS::Lambda::Function", 1)
    template.has_resource_properties(
        "AWS::Lambda::Function",
        {
            "Runtime": "python3.12",
            "Handler": "handler.handler",
            "Timeout": 10,
            "MemorySize": 256,
            "ReservedConcurrentExecutions": 5,
            "Environment": {
                "Variables": assertions.Match.object_like(
                    {"TABLE_NAME": assertions.Match.any_value()}
                )
            },
        },
    )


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


def test_log_group_retencion_7_dias():
    template = _template()

    template.has_resource_properties(
        "AWS::Logs::LogGroup",
        {
            "RetentionInDays": 7,
            "Tags": assertions.Match.array_with(
                [
                    assertions.Match.object_like(
                        {"Key": "project", "Value": "secops-copilot"}
                    ),
                    assertions.Match.object_like(
                        {"Key": "secops-lab", "Value": "true"}
                    ),
                ]
            ),
        },
    )
    template.has_resource(
        "AWS::Logs::LogGroup",
        {"DeletionPolicy": "Delete", "UpdateReplacePolicy": "Delete"},
    )


def test_etiquetas_del_stack():
    template = _template()

    for resource_type in ("AWS::DynamoDB::Table", "AWS::Lambda::Function"):
        template.has_resource_properties(
            resource_type,
            {
                "Tags": assertions.Match.array_with(
                    [
                        assertions.Match.object_like(
                            {"Key": "project", "Value": "secops-copilot"}
                        ),
                        assertions.Match.object_like(
                            {"Key": "secops-lab", "Value": "true"}
                        ),
                    ]
                )
            },
        )


def test_iam_minimo_privilegio():
    """Sin '*' en acciones y recursos acotados a la tabla de incidentes."""
    template = _template()
    allowed_actions = {"dynamodb:GetItem", "dynamodb:Query", "dynamodb:PutItem"}
    table_logical_ids = set(template.find_resources("AWS::DynamoDB::Table"))
    assert table_logical_ids

    policies = template.find_resources("AWS::IAM::Policy")
    assert policies, "se esperaba al menos una politica IAM inline"

    statements = []
    for logical_id, resource in policies.items():
        document = resource["Properties"]["PolicyDocument"]
        for statement in document["Statement"]:
            statements.append((logical_id, statement))

    by_sid = {statement["Sid"]: statement for _, statement in statements}
    # GetItem + Query (tabla), Query (GSI1) y PutItem: nada mas.
    assert set(by_sid) == {"IncidentsRead", "IncidentsList", "IncidentsCreate"}

    for logical_id, statement in statements:
        sid = statement["Sid"]
        actions = statement["Action"]
        if isinstance(actions, str):
            actions = [actions]
        assert "*" not in actions, f"{sid}: accion con comodin"
        assert set(actions) <= allowed_actions, (
            f"{sid}: acciones fuera de lo justificado: {actions}"
        )

        resources = statement["Resource"]
        if isinstance(resources, (str, dict)):
            resources = [resources]
        for arn in resources:
            dumped = json.dumps(arn)
            assert any(table_id in dumped for table_id in table_logical_ids), (
                f"{sid}: recurso acotado a la tabla de incidentes, no a {arn}"
            )
            if sid == "IncidentsList":
                assert "/index/GSI1" in dumped, f"{sid}: debe apuntar al GSI1"
            else:
                assert "/index/" not in dumped, f"{sid}: no debe tocar el GSI1"
