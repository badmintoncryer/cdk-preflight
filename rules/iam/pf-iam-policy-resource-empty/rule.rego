package cdk_preflight

import rego.v1

# An empty Resource list scopes the statement to nothing and is rejected with the
# same message as a missing Resource. The engine (E3510) and the retired
# pf-iam-policy-statement-resource-required catch a missing Resource, not an empty
# list (measured with the bundled engine 2026-12-10). A Resource that is not a
# literal list (a marker for Ref / Fn::If) is left alone.
violation contains make_diag_full("pf-iam-policy-resource-empty", "ERROR", name,
	sprintf("%s.Statement.%d.Resource", [path, i]),
	"Statement has an empty Resource list; the policy is rejected with \"Policy statement must contain resources.\"",
	"Put at least one ARN (or *) in Resource, or remove the statement. In CDK an empty list usually comes from building resources from a list that turned out empty (addResources(...[]))",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html") if {
	some [name, path, d] in _pf_iamlib_docs
	some [i, s] in _pf_iamlib_stmts(d)
	is_object(s)
	r := object.get(s, "Resource", "__pf_absent")
	is_array(r)
	count(r) == 0
	object.get(s, "NotResource", "__pf_absent") == "__pf_absent"
}
