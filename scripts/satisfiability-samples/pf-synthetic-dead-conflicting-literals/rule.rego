package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: the same path is required to equal two different
# literals in one block, so the guard can never hold.
violation contains make_diag_full("pf-synthetic-dead-conflicting-literals", "ERROR", name,
	"Properties.AccessControl",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	resolve(name, "Properties.AccessControl") == "Private"
	resolve(name, "Properties.AccessControl") == "PublicRead"
}
