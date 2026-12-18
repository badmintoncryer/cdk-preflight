package cdk_preflight

import rego.v1

# The registry schema leaves CopyStepDetails.DestinationFileLocation optional, but CreateWorkflow
# refuses a COPY step without it ("Must specify file location for copy step").
violation contains make_diag_full("pf-transfer-workflow-copy-destination", "ERROR", name,
	sprintf("Properties.%s.%d.CopyStepDetails.DestinationFileLocation", [prop, i]),
	sprintf("%s[%d] is a COPY step without DestinationFileLocation; CreateWorkflow fails with \"Must specify file location for copy step\"", [prop, i]),
	"Set CopyStepDetails.DestinationFileLocation.S3FileLocation to the Bucket and Key prefix to copy the file to (a COPY step copies to S3 only; use a DECRYPT step for an EFS destination)",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CopyStepDetails.html") if {
	some name in resources_of_type("AWS::Transfer::Workflow")
	some s in _pf_transferlib_steps(name)
	prop := s.prop
	i := s.i
	step := s.step
	_pf_transferlib_type(step) == "COPY"
	d := step.CopyStepDetails
	is_object(d)
	not _pf_marker(d)
	not _pf_oval(d, "DestinationFileLocation")
}
