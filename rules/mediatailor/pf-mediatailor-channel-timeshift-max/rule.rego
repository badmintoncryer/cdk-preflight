package cdk_preflight

import rego.v1

# Registry schema prose: "The minimum allowed maximum time delay is 0 seconds, and the maximum allowed maximum
# time delay is 21600 seconds (6 hours)."; CreateChannel: "MaxTimeDelaySeconds must be between 0 and 21600."
_pf_mtctm_out(n) if n < 0

_pf_mtctm_out(n) if n > 21600

violation contains make_diag_full("pf-mediatailor-channel-timeshift-max", "ERROR", name,
	"Properties.TimeShiftConfiguration.MaxTimeDelaySeconds",
	sprintf("TimeShiftConfiguration.MaxTimeDelaySeconds is %v; MediaTailor accepts 0 to 21600 (6 hours)", [n]),
	"Set MaxTimeDelaySeconds between 0 and 21600",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	n := _pf_tonum(_pf_lit(name, "Properties.TimeShiftConfiguration.MaxTimeDelaySeconds"))
	_pf_mtctm_out(n)
}
