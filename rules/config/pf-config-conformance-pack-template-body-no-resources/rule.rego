package cdk_preflight

import rego.v1

# The engine has no YAML builtin, so the body is read with the same regex the pack resource-type rule
# uses: a resource always names its type with a Type key whose value starts with AWS::. A body with
# none of them declares no resource ("Resources: {}", only Parameters, or text that is not a template).
_pf_cfgpnr_has_type(body) if regex.match(`(?m)(^|[\s{,])"?Type"?\s*:\s*"?AWS::[A-Za-z0-9:]+`, body)

_pf_cfgpnr_err := "the conformance pack create fails with \"Template passed in the input parameter is invalid\""

violation contains make_diag_full("pf-config-conformance-pack-template-body-no-resources", "ERROR", name,
	"Properties.TemplateBody",
	sprintf("the conformance pack template declares no AWS::Config::ConfigRule; %s", [_pf_cfgpnr_err]),
	"Put at least one AWS::Config::ConfigRule under Resources in the pack template",
	"https://docs.aws.amazon.com/config/latest/developerguide/conformance-pack-cli.html") if {
	some name in resources_of_type("AWS::Config::ConformancePack")
	body := _pf_lit(name, "Properties.TemplateBody")
	is_string(body)
	not _pf_cfgpnr_has_type(body)
}
