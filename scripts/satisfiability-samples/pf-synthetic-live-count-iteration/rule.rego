package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: iterating a collection with count > 0.
_pf_syn_items(name) := flatten_list(name, "Properties.Tags")

violation contains make_diag_full("pf-synthetic-live-count-iteration", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_syn_items(name)
	is_object(c.value)
	object.get(c.value, "Key", null) == "env"
	count(_pf_syn_items(name)) > 0
}
