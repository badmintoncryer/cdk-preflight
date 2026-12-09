package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: Properties.NonexistentThing does not exist in the
# AWS::S3::Bucket schema, so resolve() there is always undefined.
violation contains make_diag_full("pf-synthetic-dead-nonexistent-property", "ERROR", name,
	"Properties.NonexistentThing.Enabled",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	resolve(name, "Properties.NonexistentThing.Enabled") == "Yes"
}
