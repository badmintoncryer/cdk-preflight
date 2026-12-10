package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: not port_ok(p) contradicts p == 8006.
_pf_syn_port_ok(p) if {
	p >= 1150
	p <= 8004
}

_pf_syn_port_ok(p) if {
	p >= 8006
	p <= 65535
}

violation contains make_diag_full("pf-synthetic-dead-negated-range", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	p := _pf_num(name, "Properties.BucketName")
	not _pf_syn_port_ok(p)
	p == 8006
}
