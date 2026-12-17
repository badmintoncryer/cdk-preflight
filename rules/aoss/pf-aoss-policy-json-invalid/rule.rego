package cdk_preflight

import rego.v1

# Policy is a 1-20480 character string in the CFN schema of all three policy
# resources, so a document that is not JSON at all passes every schema layer.
# The service parses it with gson in strict mode and answers "Policy json is
# invalid, error: Use JsonReader.setStrictness(Strictness.LENIENT) to accept
# malformed JSON ..." (trailing text, a missing bracket). Only a literal string
# is judged: _pf_lit skips a reference (its logical id is not the document) and
# resolve() is undefined for a Fn::Sub over another resource's attribute.

violation contains make_diag_full("pf-aoss-policy-json-invalid", "ERROR", name,
	"Properties.Policy",
	"the policy document is not valid JSON; Create*Policy answers \"Policy json is invalid, error: Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON\"",
	"Write Policy as strict JSON (no trailing text, comments or single quotes); in CDK, build the document as an object and pass JSON.stringify(document)",
	"https://docs.aws.amazon.com/opensearch-service/latest/developerguide/serverless-security.html") if {
	some name in _pf_aoss_jsoninv_names
	raw := _pf_lit(name, "Properties.Policy")
	is_string(raw)
	not json.is_valid(raw)
}

_pf_aoss_jsoninv_names := {name |
	some t in ["AWS::OpenSearchServerless::SecurityPolicy", "AWS::OpenSearchServerless::AccessPolicy", "AWS::OpenSearchServerless::LifecyclePolicy"]
	some name in resources_of_type(t)
}
