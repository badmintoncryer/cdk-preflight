package cdk_preflight

import rego.v1

# The registry schema leaves WorkflowStep.Type optional, but CreateWorkflow refuses a step without one
# ("Unrecognized workflow step type"), in Steps and in OnExceptionSteps alike.
violation contains make_diag_full("pf-transfer-workflow-step-type-required", "ERROR", name,
	sprintf("Properties.%s.%d.Type", [prop, i]),
	sprintf("%s[%d] has %v but no Type; CreateWorkflow fails with \"Unrecognized workflow step type\" (the CloudFormation schema marks Type optional)", [prop, i, sort(details)]),
	"Set Type to the step kind that matches its details object: COPY for CopyStepDetails, CUSTOM for CustomStepDetails, DECRYPT for DecryptStepDetails, DELETE for DeleteStepDetails, TAG for TagStepDetails",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_WorkflowStep.html") if {
	some name in resources_of_type("AWS::Transfer::Workflow")
	some s in _pf_transferlib_steps(name)
	prop := s.prop
	i := s.i
	step := s.step
	not _pf_oval(step, "Type")
	details := _pf_transferlib_written_details(step)
	count(details) > 0
}
