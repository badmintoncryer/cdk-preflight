package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: iterating a collection while requiring
# count == 0 of the same collection.
_pf_syn_items(name) := flatten_list(name, "Properties.Tags")

violation contains make_diag_full("pf-synthetic-dead-count-vs-iteration", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_syn_items(name)
	is_object(c.value)
	count(_pf_syn_items(name)) == 0
}
