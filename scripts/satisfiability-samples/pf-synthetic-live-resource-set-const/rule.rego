package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: resource-set constant iteration, consistent.
_pf_syn_buckets := resources_of_type("AWS::S3::Bucket")

violation contains make_diag_full("pf-synthetic-live-resource-set-const", "ERROR", name,
	"Properties.BucketName",
	"synthetic sample",
	"n/a", "n/a") if {
	some name in _pf_syn_buckets
	resolve(name, "Properties.BucketName") == "aaa"
}
