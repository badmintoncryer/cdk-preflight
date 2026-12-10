package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: not chas(c, "Key") contradicts
# c.value.Key == "env" (which requires presence).
_pf_syn_cget(c, k) := v if {
	v := object.get(c.value, k, "__pf_absent")
	v != "__pf_absent"
}

_pf_syn_chas(c, k) if {
	_pf_syn_cget(c, k)
}

violation contains make_diag_full("pf-synthetic-dead-container-presence", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in flatten_list(name, "Properties.Tags")
	not _pf_syn_chas(c, "Key")
	object.get(c.value, "Key", null) == "env"
}
