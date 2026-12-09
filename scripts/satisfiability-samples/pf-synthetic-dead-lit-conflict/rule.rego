package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: a value extracted through _pf_s3lib_lit is required
# to equal two different literals in one block, so the guard can never hold.
# Without _lit modelling the binding is dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-lit-conflict", "ERROR", name,
	"Properties.BucketName",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	b := _pf_s3lib_lit(resolve(name, "Properties.BucketName"))
	b == "alpha"
	b == "beta"
}
