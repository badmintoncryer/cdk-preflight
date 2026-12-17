package cdk_preflight

import rego.v1

_pf_kinpvl_url := "https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_PropertyGroup.html"

# [logical id, group index, key, value] for every literal PropertyMap value.
_pf_kinpvl_values contains [name, i, k, v] if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	ep := _pf_kinlib_obj(_pf_kinlib_appcfg(name), "EnvironmentProperties")
	gs := object.get(ep, "PropertyGroups", null)
	is_array(gs)
	some i, g in gs
	m := _pf_kinlib_obj(g, "PropertyMap")
	some k, v in m
	not startswith(k, "Fn::")
	k != "Ref"
	is_string(v)
}

violation contains make_diag_full("pf-kinesisanalytics-property-value-length", "ERROR", name,
	sprintf("Properties.ApplicationConfiguration.EnvironmentProperties.PropertyGroups.%v.PropertyMap.%v", [i, k]),
	sprintf("property '%v' in group %v is an empty string; CloudFormation's schema validation fails the stack with \"expected minLength: 1, actual: 0\"", [k, i]),
	"Give the property a value, or drop the key",
	_pf_kinpvl_url) if {
	some [name, i, k, v] in _pf_kinpvl_values
	n := count(v)
	n == 0
}

violation contains make_diag_full("pf-kinesisanalytics-property-value-length", "ERROR", name,
	sprintf("Properties.ApplicationConfiguration.EnvironmentProperties.PropertyGroups.%v.PropertyMap.%v", [i, k]),
	sprintf("property '%v' in group %v is %v characters long; CloudFormation's schema validation fails the stack with \"expected maxLength: 2048, actual: %v\"", [k, i, n, n]),
	"Keep each property value at 2048 characters or fewer (split it, or load it from S3 or Secrets Manager at run time)",
	_pf_kinpvl_url) if {
	some [name, i, k, v] in _pf_kinpvl_values
	n := count(v)
	n > 2048
}
