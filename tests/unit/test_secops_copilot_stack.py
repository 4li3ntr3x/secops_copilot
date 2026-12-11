import aws_cdk as core
import aws_cdk.assertions as assertions

from secops_copilot.secops_copilot_stack import SecopsCopilotStack

# example tests. To run these tests, uncomment this file along with the example
# resource in secops_copilot/secops_copilot_stack.py
def test_sqs_queue_created():
    app = core.App()
    stack = SecopsCopilotStack(app, "secops-copilot")
    template = assertions.Template.from_stack(stack)

#     template.has_resource_properties("AWS::SQS::Queue", {
#         "VisibilityTimeout": 300
#     })
