package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: helper local v must not capture the caller
# variable v bound to a different literal.
_pf_syn_cap(name) := v if {
	v := resolve(name, "Properties.BucketName")
	v == "aaa"
}

violation contains make_diag_full("pf-synthetic-live-variable-capture", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := "bbb"
	u := _pf_syn_cap(name)
	u == "aaa"
	v == "bbb"
}
