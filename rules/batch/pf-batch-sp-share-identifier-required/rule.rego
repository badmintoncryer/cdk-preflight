package cdk_preflight

import rego.v1

# The registry schema lists no required key for ShareAttributes; the service
# requires ShareIdentifier.
violation contains make_diag_full("pf-batch-sp-share-identifier-required", "ERROR", name,
	sprintf("Properties.FairsharePolicy.ShareDistribution.%d", [e.index]),
	"this ShareDistribution entry has no ShareIdentifier (\"ShareIdentifier is required.\")",
	"Add a ShareIdentifier to the entry",
	"https://docs.aws.amazon.com/batch/latest/APIReference/API_ShareAttributes.html") if {
	some name in resources_of_type("AWS::Batch::SchedulingPolicy")
	some e in flatten_list(name, "Properties.FairsharePolicy.ShareDistribution")
	_pf_batch_plain(e.value)
	not _pf_batch_ohas(e.value, "ShareIdentifier")
}
