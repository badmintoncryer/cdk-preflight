package cdk_preflight

import rego.v1

# CloudFormation のスキーマは MaxAgeRule / MaxCountRule の Enabled を必須にしていないが、CreateApplication の
# API モデルでは必須（Boolean, Required: Yes）。書かないと API が null を拒否する。

_pf_eb_lifecycle_rule_enabled_required_url := "https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_MaxCountRule.html"

violation contains make_diag_full("pf-elasticbeanstalk-lifecycle-rule-enabled-required", "ERROR", name, sprintf("Properties.ResourceLifecycleConfig.VersionLifecycleConfig.%s", [rk]),
	sprintf("%s does not set Enabled; Elastic Beanstalk requires Enabled on every version lifecycle rule it is given and rejects the application", [rk]),
	sprintf("Set %s.Enabled to true to apply the rule or to false to keep it off, or remove %s", [rk, rk]), _pf_eb_lifecycle_rule_enabled_required_url) if {
	some name in resources_of_type("AWS::ElasticBeanstalk::Application")
	vc := object.get(object.get(_pf_eblib_props(name), "ResourceLifecycleConfig", {}), "VersionLifecycleConfig", null)
	_pf_eblib_lit_obj(vc)
	some rk, _ in _pf_eblib_lc_field
	r := object.get(vc, rk, null)
	_pf_eblib_lit_obj(r)
	object.get(r, "Enabled", "__pf_absent") == "__pf_absent"
}
