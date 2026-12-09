package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: AccessControl exists on AWS::S3::Bucket but NOT
# on AWS::S3Express::DirectoryBucket, so resolve() there is always
# undefined for a DirectoryBucket. Only a per-type existence check can
# see this; a Bucket-fixed check would miss it.
violation contains make_diag_full("pf-synthetic-dead-directorybucket-bucket-only-property", "ERROR", name,
	"Properties.AccessControl",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3Express::DirectoryBucket")
	resolve(name, "Properties.AccessControl") == "Private"
}
