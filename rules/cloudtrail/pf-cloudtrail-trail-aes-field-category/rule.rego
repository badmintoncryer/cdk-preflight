package cdk_preflight

import rego.v1

# PutEventSelectors が eventCategory ごとに拒否したフィールドだけを並べる（us-east-1 2026-12-17 に 1 組ずつ実測）。
# 許すフィールドの補集合では書かない: AWS がカテゴリにフィールドを足しても、ここに無い組は鳴らない。
_pf_ctfcat_denied := {
	"Management": {
		"eventName", "eventType", "errorCode", "resources.type", "resources.ARN",
		"sessionCredentialFromConsole", "userIdentity.arn", "vpcEndpointId",
	},
	"Data": {"errorCode", "vpcEndpointId"},
	"NetworkActivity": {"readOnly", "eventType", "resources.type", "resources.ARN", "sessionCredentialFromConsole"},
}

_pf_ctfcat_allowed := {
	"Management": "eventCategory, eventSource and readOnly",
	"Data": "eventCategory, eventName, eventSource, eventType, readOnly, resources.type, resources.ARN, sessionCredentialFromConsole and userIdentity.arn",
	"NetworkActivity": "eventCategory, eventName, eventSource, errorCode, userIdentity.arn and vpcEndpointId",
}

violation contains make_diag_full("pf-cloudtrail-trail-aes-field-category", "ERROR", name,
	"Properties.AdvancedEventSelectors.FieldSelectors.Field",
	sprintf("advanced event selector %v logs eventCategory %v but has a '%v' field selector; PutEventSelectors rejects it with \"The following field is not allowed when the eventCategory field value equals %v\"", [i, cat, fld, cat]),
	sprintf("Remove the '%v' condition, or move it to a selector of a category that accepts it. A %v selector accepts only %v", [fld, cat, _pf_ctfcat_allowed[cat]]),
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-advancedfieldselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, s in _pf_ctlib_aes(name)
	some cat, denied in _pf_ctfcat_denied
	_pf_ctlib_category_is(s, cat)
	some fs in _pf_ctlib_field_selectors(s)
	fld := object.get(fs, "Field", null)
	is_string(fld)
	fld in denied
}
