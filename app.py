#!/usr/bin/env python3
import aws_cdk as cdk

from secops_copilot.secops_copilot_stack import SecopsCopilotStack

# Region fija del proyecto (docs/AGENTS.md). La cuenta se resuelve en el
# despliegue, para no guardar IDs de cuenta en el codigo.
app = cdk.App()
SecopsCopilotStack(
    app,
    "SecopsCopilotStack",
    env=cdk.Environment(region="eu-north-1"),
)

app.synth()
