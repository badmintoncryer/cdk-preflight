package cdk_preflight

import rego.v1

# CreateWebFunctionEndpoint: "The revisionWeights must contain unique revisionIds, and the weights
# must total exactly 100." (bench 2026-12-05). Two entries are the same revision when their
# RevisionId values are identical as written (the same literal, or the same Ref / Fn::GetAtt);
# an Fn::If entry or value is skipped.
violation contains make_diag_full("pf-lambda-webfunction-endpoint-revision-unique", "ERROR", name,
	sprintf("Properties.RevisionWeights.%d.RevisionId", [j]),
	sprintf("RevisionWeights entries %d and %d name the same revision; an endpoint splits traffic between two different revisions", [i, j]),
	"Point the two entries at different revisions, or keep one entry with weight 100",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-webfunctionendpoint.html") if {
	some name in resources_of_type("AWS::Lambda::WebFunctionEndpoint")
	l := input.resources[name].properties.RevisionWeights
	is_array(l)
	some i, a in l
	some j, b in l
	i < j
	not _pf_ll_conditional(a)
	not _pf_ll_conditional(b)
	ra := object.get(a, "RevisionId", null)
	rb := object.get(b, "RevisionId", null)
	ra != null
	not _pf_ll_conditional(ra)
	ra == rb
}
