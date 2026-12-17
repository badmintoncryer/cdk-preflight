package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-athena-wg-name-not-primary", "ERROR", name,
	"Properties.Name",
	"'primary' is the workgroup every account already has; CloudFormation stops the deploy with \"Resource of type 'AWS::Athena::WorkGroup' with identifier 'primary' already exists.\" (CreateWorkGroup itself answers \"primary workGroup could not be created\")",
	"Give the workgroup another name (the check is case-sensitive, so only the exact name 'primary' is refused). The built-in primary workgroup cannot be created or taken over from a template; change its settings with UpdateWorkGroup or in the console",
	"https://docs.aws.amazon.com/athena/latest/APIReference/API_CreateWorkGroup.html") if {
	some name in resources_of_type("AWS::Athena::WorkGroup")
	_pf_lit(name, "Properties.Name") == "primary"
}
