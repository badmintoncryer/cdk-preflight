package cdk_preflight

import rego.v1

# Registry schema prose: "the maximum allowed maximum time delay is 21600 seconds (6 hours)".
violation contains make_diag_full("pf-mediatailor-channel-timeshift-max", "ERROR", name,
	"Properties.TimeShiftConfiguration.MaxTimeDelaySeconds",
	sprintf("TimeShiftConfiguration.MaxTimeDelaySeconds is %v; MediaTailor accepts at most 21600 (6 hours)", [n]),
	"Set MaxTimeDelaySeconds to 21600 or less",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html") if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	n := _pf_tonum(_pf_lit(name, "Properties.TimeShiftConfiguration.MaxTimeDelaySeconds"))
	n > 21600
}
