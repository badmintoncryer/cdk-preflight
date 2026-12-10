package cdk_preflight

import rego.v1

# LambdaFunctionAssociations[].EventType は viewer-request / viewer-response / origin-request / origin-response の
# どれか（大文字小文字も区別）。CreateDistribution は VIEWER-REQUEST を「Member must satisfy enum value set」で断る
# （2026-12-10 実測）。
_pf_cf_lambda_association_event_type_enum_fix := "Use viewer-request, viewer-response, origin-request or origin-response (lower case, hyphenated); with CDK, cloudfront.LambdaEdgeEventType"

_pf_cf_lambda_association_event_type_enum_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-cloudfront-distribution-lambdafunctionassociation.html"

violation contains make_diag_full("pf-cloudfront-lambda-association-event-type-enum", "ERROR", name, sprintf("%s.LambdaFunctionAssociations.%d.EventType", [b.path, i]),
	sprintf("EventType %v is not a valid value", [e]),
	_pf_cf_lambda_association_event_type_enum_fix, _pf_cf_lambda_association_event_type_enum_url) if {
	some name in resources_of_type("AWS::CloudFront::Distribution")
	some b in _pf_cflib_behaviors(name)
	is_object(b.value)
	las := object.get(b.value, "LambdaFunctionAssociations", [])
	is_array(las)
	some i, la in las
	is_object(la)
	e := object.get(la, "EventType", null)
	is_string(e)
	not e in {"viewer-request", "viewer-response", "origin-request", "origin-response"}
}
