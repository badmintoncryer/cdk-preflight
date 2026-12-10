package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: not-has(BucketName) contradicts
# BucketName == "aaa" (which requires presence).
_pf_syn_get(o, k) := v if {
	v := object.get(o, k, "__pf_absent")
	v != "__pf_absent"
}

_pf_syn_has(o, k) if {
	_pf_syn_get(o, k)
}

violation contains make_diag_full("pf-synthetic-dead-negated-presence", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	not _pf_syn_has(input.resources[name].properties, "BucketName")
	resolve(name, "Properties.BucketName") == "aaa"
}
