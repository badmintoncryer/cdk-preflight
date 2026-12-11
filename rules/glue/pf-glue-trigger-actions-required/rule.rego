package cdk_preflight

import rego.v1

# The resource schema requires Actions but accepts an empty list; CreateTrigger
# refuses it.
violation contains make_diag_full("pf-glue-trigger-actions-required", "ERROR", name,
	"Properties.Actions",
	"The trigger has an empty Actions list; the CloudFormation handler fails with \"Required keys [Type]/[Actions] cannot be empty\" (CreateTrigger itself says \"Actions cannot be null or empty\")",
	"Add at least one action naming the job (JobName) or crawler (CrawlerName) the trigger starts",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateTrigger.html") if {
	some name in resources_of_type("AWS::Glue::Trigger")
	a := _pf_gluelib_get(name, "Actions")
	is_array(a)
	count(a) == 0
}
