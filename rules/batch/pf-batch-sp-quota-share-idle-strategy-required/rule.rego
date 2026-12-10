package cdk_preflight

import rego.v1

# The registry schema closes the value (enum FIFO) but does not require it;
# the service does.
violation contains make_diag_full("pf-batch-sp-quota-share-idle-strategy-required", "ERROR", name,
	"Properties.QuotaSharePolicy",
	"QuotaSharePolicy has no IdleResourceAssignmentStrategy (\"Idle resource assignment strategy is required.\")",
	"Set IdleResourceAssignmentStrategy: FIFO",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-batch-schedulingpolicy-quotasharepolicy.html") if {
	some name in resources_of_type("AWS::Batch::SchedulingPolicy")
	q := _pf_batch_get(name, "QuotaSharePolicy")
	_pf_batch_plain(q)
	not _pf_batch_ohas(q, "IdleResourceAssignmentStrategy")
}
