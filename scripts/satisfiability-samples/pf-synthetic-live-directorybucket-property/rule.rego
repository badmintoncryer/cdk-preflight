package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: DataRedundancy is a real property of
# AWS::S3Express::DirectoryBucket (it does not exist on AWS::S3::Bucket).
# A scanner that applies the Bucket schema to every rule wrongly reports
# this DEAD; the per-type schema must keep it SAT.
violation contains make_diag_full("pf-synthetic-live-directorybucket-property", "ERROR", name,
	"Properties.DataRedundancy",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3Express::DirectoryBucket")
	resolve(name, "Properties.DataRedundancy") == "SingleAvailabilityZone"
}
