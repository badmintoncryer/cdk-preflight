package cdk_preflight

import rego.v1

# The LogAlarm counterpart of pf-cloudwatch-alarm-tags-propagation-include-exclude-exclusive.
# The schema says "Specify IncludedTagKeys or ExcludedTagKeys, but not both" in prose only.
# Read raw so that a key under Fn::If (it may resolve to AWS::NoValue) is not counted.
_pf_cwlatp_set(p, k) if {
	v := object.get(p, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-cloudwatch-logalarm-tags-propagation-include-exclude-exclusive", "ERROR", name,
	"Properties.ActionConfiguration.AlarmTagsPropagation",
	"AlarmTagsPropagation sets both IncludedTagKeys and ExcludedTagKeys; a log alarm takes one of them, not both",
	"Keep only one of IncludedTagKeys and ExcludedTagKeys",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudwatch-logalarm.html") if {
	some name in resources_of_type("AWS::CloudWatch::LogAlarm")
	p := object.get(input.resources[name], ["properties", "ActionConfiguration", "AlarmTagsPropagation"], null)
	is_object(p)
	not _pf_ll_marker(p)
	_pf_cwlatp_set(p, "IncludedTagKeys")
	_pf_cwlatp_set(p, "ExcludedTagKeys")
}
