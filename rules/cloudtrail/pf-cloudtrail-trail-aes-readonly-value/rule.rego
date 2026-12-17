package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-cloudtrail-trail-aes-readonly-value", "ERROR", name,
	"Properties.AdvancedEventSelectors.FieldSelectors.Equals",
	sprintf("readOnly is '%v' in advanced event selector %v; CloudTrail accepts only the lower-case strings true and false (\"The readOnly field value is not valid.\")", [v, i]),
	"Write Equals: [\"true\"] to log only read events or Equals: [\"false\"] to log only write events; leave the readOnly field selector out to log both",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-cloudtrail-trail-advancedfieldselector.html") if {
	some name in resources_of_type("AWS::CloudTrail::Trail")
	some i, s in _pf_ctlib_aes(name)
	some fs in _pf_ctlib_fields_named(s, "readOnly")
	some v in _pf_ctlib_operator_values(fs, "Equals")
	is_string(v)
	not v in {"true", "false"}
}
