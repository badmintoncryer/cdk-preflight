package cdk_preflight

import rego.v1

# The resource part of an ARN in an identity policy (everything after the fifth
# colon) holds at most 1,280 characters; a longer one is rejected with "The policy
# failed legacy parsing". Not documented: measured with PutGroupPolicy on
# 2026-12-10 for S3 (arn:aws:s3:::<1280> passes, <1281> fails) and SQS ARNs
# (the same 1,280 after arn:aws:sqs:us-east-1:123456789012:), and through
# CloudFormation on a role and a managed policy. Only literal strings are judged.
_pf_iamprl_max := 1280

_pf_iamprl_tail(v) := t if {
	parts := split(v, ":")
	count(parts) >= 6
	parts[0] == "arn"
	t := concat(":", array.slice(parts, 5, count(parts)))
}

violation contains make_diag_full("pf-iam-policy-resource-length", "ERROR", name,
	sprintf("%s.Statement.%d.%s", [path, i, k]),
	sprintf("the resource part of '%s...' (after the fifth colon) is %d characters; IAM rejects more than %d with \"The policy failed legacy parsing\"", [substring(v, 0, 60), count(t), _pf_iamprl_max]),
	"Shorten the resource: use a wildcard for the variable tail (arn:aws:s3:::bucket/prefix/*) instead of spelling out a long key or name",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html") if {
	some [name, path, d] in _pf_iamlib_docs
	some [i, s] in _pf_iamlib_stmts(d)
	is_object(s)
	some k in ["Resource", "NotResource"]
	some v in _pf_iamlib_list(object.get(s, k, null))
	is_string(v)
	t := _pf_iamprl_tail(v)
	count(t) > _pf_iamprl_max
}
