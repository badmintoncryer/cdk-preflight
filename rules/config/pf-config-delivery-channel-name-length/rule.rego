package cdk_preflight

import rego.v1

_pf_cfgdnl_err := "the delivery channel create fails: PutDeliveryChannel takes a name of at most 256 characters"

violation contains make_diag_full("pf-config-delivery-channel-name-length", "ERROR", name,
	"Properties.Name",
	sprintf("Name is %d characters; %s", [n, _pf_cfgdnl_err]),
	"Shorten Name to 256 characters or fewer, or leave it out (a Region has one delivery channel; the console names it default)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_DeliveryChannel.html") if {
	some name in resources_of_type("AWS::Config::DeliveryChannel")
	v := _pf_lit(name, "Properties.Name")
	is_string(v)
	n := count(v)
	n > 256
}
