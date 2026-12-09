package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: a value extracted through _pf_s3lib_lit is required
# NOT to be one of two literals (the pf-s3-bucket-policy-version shape).
# Other literals satisfy the guard, so this must stay SAT; the negated
# membership is modelled exactly, as a conjunction of != over the set.
violation contains make_diag_full("pf-synthetic-live-lit-version", "ERROR", p,
	"Properties.PolicyDocument.Version",
	"synthetic live sample",
	"n/a", "n/a") if {
	some p in resources_of_type("AWS::S3::BucketPolicy")
	v := _pf_s3lib_lit(resolve(p, "Properties.PolicyDocument.Version"))
	not v in {"2012-10-17", "2008-10-17"}
}
