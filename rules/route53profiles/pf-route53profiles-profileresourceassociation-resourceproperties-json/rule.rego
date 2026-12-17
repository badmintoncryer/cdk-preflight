package cdk_preflight

import rego.v1

# The string must parse as a JSON object: a text that only starts with "{"
# but does not parse is refused with the same RSLVR-05021 (see meta.yaml).
_pf_r53rpj_object(s) if {
	json.is_valid(s)
	is_object(json.unmarshal(s))
}

violation contains make_diag_full("pf-route53profiles-profileresourceassociation-resourceproperties-json", "ERROR", name,
	"Properties.ResourceProperties",
	sprintf("ResourceProperties is '%s', which is not a JSON object", [s]),
	"Pass a JSON object string such as {\"priority\": 101}",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53profiles-profileresourceassociation.html") if {
	some name in resources_of_type("AWS::Route53Profiles::ProfileResourceAssociation")
	s := _pf_r53r_str(_pf_r53r_props(name), "ResourceProperties")
	not _pf_r53rpj_object(s)
}
