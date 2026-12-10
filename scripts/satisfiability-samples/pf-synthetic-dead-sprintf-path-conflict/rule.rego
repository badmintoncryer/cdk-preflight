package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: the pf-s3-storagelens-include-empty path shape.
# The resolve() path is built by sprintf with a constant argument, so it
# is Properties.AccessControl, and the value must equal two different
# literals. Without constant-sprintf path evaluation the binding is
# dropped and this reads UNKNOWN.
violation contains make_diag_full("pf-synthetic-dead-sprintf-path-conflict", "ERROR", name,
	"Properties.AccessControl",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	v := resolve(name, sprintf("Properties.%v", ["AccessControl"]))
	v == "Private"
	v == "PublicRead"
}
