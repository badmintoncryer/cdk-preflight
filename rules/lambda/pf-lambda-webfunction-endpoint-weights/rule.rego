package cdk_preflight

import rego.v1

# RevisionWeights: "1 or 2 entries. With 1 entry, weight must be 100. With 2 entries, weights must
# sum to 100." (registry schema prose; the schema bounds each weight to 1..100 only).
# Judged only when the list is static and every weight is a literal number.
violation contains make_diag_full("pf-lambda-webfunction-endpoint-weights", "ERROR", name,
	"Properties.RevisionWeights",
	sprintf("the revision weights add up to %v; an endpoint's RevisionWeights must add up to 100", [total]),
	"Give a single revision weight 100, or split 100 between two revisions",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-webfunctionendpoint.html") if {
	some name in resources_of_type("AWS::Lambda::WebFunctionEndpoint")
	_pf_countable_list(name, "Properties.RevisionWeights")
	items := flatten_list(name, "Properties.RevisionWeights")
	count(items) > 0
	ws := [w | some it in items; w := _pf_tonum(_pf_lit(name, sprintf("Properties.RevisionWeights.%d.Weight", [it.index])))]
	count(ws) == count(items)
	total := sum(ws)
	total != 100
}
