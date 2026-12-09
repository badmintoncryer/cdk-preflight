package cdk_preflight

import rego.v1

_pf_ssmpe_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-parameter.html"

_pf_ssmpe_fix := "Use Type String or StringList (SecureString cannot be created by CloudFormation) and Tier Standard, Advanced or Intelligent-Tiering, spelled exactly"

# The registry schema closes both properties with an enum and CloudFormation validates it before the
# handler runs; the bundled engine does not report it (measured 2026-12-09).
_pf_ssmpe_enums := {
	"Type": {"String", "StringList"},
	"Tier": {"Standard", "Advanced", "Intelligent-Tiering"},
}

violation contains make_diag_full("pf-ssm-parameter-enums", "ERROR", name,
	sprintf("Properties.%s", [prop]),
	sprintf("%s '%s' is not one of %s; CloudFormation rejects the template with \"%s: %s is not a valid enum value\"", [prop, v, concat(", ", sort(allowed)), prop, v]),
	_pf_ssmpe_fix, _pf_ssmpe_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	some prop in object.keys(_pf_ssmpe_enums)
	allowed := _pf_ssmpe_enums[prop]
	v := _pf_lit(name, sprintf("Properties.%s", [prop]))
	is_string(v)
	not v in allowed
}
