package cdk_preflight

import rego.v1

# The registry schema carries the pattern [a-zA-Z][-a-zA-Z0-9]* without anchors, so any name that
# contains one letter passes it; PutConformancePack matches the whole name.
_pf_cfgpnf_err := "the conformance pack create fails: PutConformancePack takes a name of letters, digits and hyphens that starts with a letter"

violation contains make_diag_full("pf-config-conformance-pack-name-format", "ERROR", name,
	"Properties.ConformancePackName",
	sprintf("ConformancePackName \"%s\" does not match [a-zA-Z][-a-zA-Z0-9]*; %s", [n, _pf_cfgpnf_err]),
	"Use only letters, digits and hyphens, starting with a letter (replace _ . and spaces with -)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_PutConformancePack.html") if {
	some name in resources_of_type("AWS::Config::ConformancePack")
	n := _pf_lit(name, "Properties.ConformancePackName")
	is_string(n)
	n != ""
	not regex.match(`^[a-zA-Z][-a-zA-Z0-9]*$`, n)
}
