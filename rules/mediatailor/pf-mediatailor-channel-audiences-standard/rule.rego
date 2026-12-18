package cdk_preflight

import rego.v1

# CreateChannel: "The audience only supports the STANDARD channel." (api-probe 2026-12-17: Audiences on a
# channel with Tier omitted, which MediaTailor creates as BASIC). An empty Audiences list is accepted.
violation contains make_diag_full("pf-mediatailor-channel-audiences-standard", "ERROR", name,
	"Properties.Audiences",
	sprintf("the channel has Audiences on Tier %s; MediaTailor supports audiences only on STANDARD channels", [t]),
	"Set Tier to STANDARD (a LINEAR channel; Tier can only be set at creation), or remove Audiences",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	t := _pf_mediatailorlib_tier(name)
	t != "STANDARD"
	_pf_unconditional_list(name, "Properties.Audiences")
	count(flatten_list(name, "Properties.Audiences")) > 0
}
