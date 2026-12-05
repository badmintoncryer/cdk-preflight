package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-iam-policy-resource-arn-segments", "ERROR", name,
	sprintf("%s.Statement.%d", [path, i]),
	sprintf("S3 resource ARN '%s' has %d colon-separated segments; an S3 ARN keeps all six with empty region and account (arn:aws:s3:::bucket), and IAM rejects the document (\"The policy failed legacy parsing\" or \"can not contain region information\")", [v, count(split(v, ":"))]),
	"Keep the empty segments: an S3 bucket is arn:aws:s3:::bucket, not arn:aws:s3:bucket",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html") if {
	some [name, path, d] in _pf_iamlib_all
	some [i, s] in _pf_iamlib_stmts(d)
	is_object(s)
	some v in _pf_iamlib_resources(s)
	is_string(v)
	startswith(v, "arn:")
	# Only S3 is measured to reject a short ARN. IAM pads one to six segments with "*" for every other
	# service (arn:aws:logs:*, arn:aws:sns:*:*, arn:aws:sqs:us-east-1:123456789012 and arn:aws:logs are all
	# accepted, api 2026-12-05), so the rule fired on policies that deploy.
	parts := split(v, ":")
	parts[2] == "s3"
	count(parts) < 6
}
