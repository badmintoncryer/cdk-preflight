package cdk_preflight

import rego.v1

# CreateWorkflow wants the details object named after the step's Type: without it the call
# fails ("Must specify delete step details"). A second details object beside it is refused by
# the API ("Expected one and only one StepDetails. Found multiple."), but the CloudFormation
# handler drops it and the stack deploys (measured 2026-12-17), so that case is not judged.
violation contains make_diag_full("pf-transfer-workflow-step-details", "ERROR", name,
	sprintf("Properties.%s.%d.%s", [prop, i, want]),
	sprintf("%s[%d] has Type %s but no %s; CreateWorkflow fails with \"Must specify %s step details\"", [prop, i, stype, want, lower(stype)]),
	sprintf("Add %s with the step's settings, or change Type to the kind of details object the step carries", [want]),
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_WorkflowStep.html") if {
	some name in resources_of_type("AWS::Transfer::Workflow")
	some s in _pf_transferlib_steps(name)
	prop := s.prop
	i := s.i
	step := s.step
	stype := _pf_transferlib_type(step)
	want := _pf_transferlib_details_key[stype]
	not _pf_oval(step, want)
}
