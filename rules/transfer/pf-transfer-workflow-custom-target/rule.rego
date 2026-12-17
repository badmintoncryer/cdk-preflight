package cdk_preflight

import rego.v1

# The registry schema leaves CustomStepDetails.Target optional, but CreateWorkflow refuses a CUSTOM
# step without a Lambda function ("Invalid function provided").
violation contains make_diag_full("pf-transfer-workflow-custom-target", "ERROR", name,
	sprintf("Properties.%s.%d.CustomStepDetails.Target", [prop, i]),
	sprintf("%s[%d] is a CUSTOM step without Target; CreateWorkflow fails with \"Invalid function provided\"", [prop, i]),
	"Set CustomStepDetails.Target to the ARN of the Lambda function the step invokes (lambda.Function.functionArn in CDK); the function must call SendWorkflowStepState to finish the step",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CustomStepDetails.html") if {
	some name in resources_of_type("AWS::Transfer::Workflow")
	some s in _pf_transferlib_steps(name)
	prop := s.prop
	i := s.i
	step := s.step
	_pf_transferlib_type(step) == "CUSTOM"
	d := step.CustomStepDetails
	is_object(d)
	not _pf_marker(d)
	not _pf_oval(d, "Target")
}
