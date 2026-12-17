package cdk_preflight

import rego.v1

_pf_kinpgm_url := "https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_PropertyGroup.html"

# A property group written as a plain object (not a Fn::If or other intrinsic standing in for it).
_pf_kinpgm_groups contains [name, i, g] if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	ep := _pf_kinlib_obj(_pf_kinlib_appcfg(name), "EnvironmentProperties")
	gs := object.get(ep, "PropertyGroups", null)
	is_array(gs)
	some i, g in gs
	is_object(g)
	not _pf_kinpgm_intrinsic(g)
}

_pf_kinpgm_intrinsic(o) if {
	some k, _ in o
	startswith(k, "Fn::")
}

_pf_kinpgm_intrinsic(o) if _pf_kinlib_has(o, "Ref")

# the preprocessed document's markers for Ref / GetAtt / Sub / Fn::If ({"__kind"}, {"__dynamic"}, {"__conditional"})
_pf_kinpgm_intrinsic(o) if {
	some k, _ in o
	startswith(k, "__")
}

violation contains make_diag_full("pf-kinesisanalytics-property-group-members", "ERROR", name,
	sprintf("Properties.ApplicationConfiguration.EnvironmentProperties.PropertyGroups.%v", [i]),
	sprintf("property group %v has no PropertyMap; CreateApplication fails with \"Value null at 'applicationConfiguration.environmentProperties.propertyGroups.%v.member.propertyMap' failed to satisfy constraint: Member must not be null\"", [i, i + 1]),
	"Give every property group a PropertyMap with at least one key, or drop the group",
	_pf_kinpgm_url) if {
	some [name, i, g] in _pf_kinpgm_groups
	not _pf_kinlib_has(g, "PropertyMap")
}

violation contains make_diag_full("pf-kinesisanalytics-property-group-members", "ERROR", name,
	sprintf("Properties.ApplicationConfiguration.EnvironmentProperties.PropertyGroups.%v.PropertyMap", [i]),
	sprintf("property group %v has an empty PropertyMap; CreateApplication fails with \"Value '{}' at 'applicationConfiguration.environmentProperties.propertyGroups.%v.member.propertyMap' failed to satisfy constraint: Member must have length greater than or equal to 1\"", [i, i + 1]),
	"Put at least one key in the PropertyMap, or drop the group",
	_pf_kinpgm_url) if {
	some [name, i, g] in _pf_kinpgm_groups
	m := g.PropertyMap
	is_object(m)
	count(m) == 0
}

violation contains make_diag_full("pf-kinesisanalytics-property-group-members", "ERROR", name,
	sprintf("Properties.ApplicationConfiguration.EnvironmentProperties.PropertyGroups.%v", [i]),
	sprintf("property group %v has no PropertyGroupId; CreateApplication fails with \"Value null at 'applicationConfiguration.environmentProperties.propertyGroups.%v.member.propertyGroupId' failed to satisfy constraint: Member must not be null\"", [i, i + 1]),
	"Name every property group with a PropertyGroupId",
	_pf_kinpgm_url) if {
	some [name, i, g] in _pf_kinpgm_groups
	not _pf_kinlib_has(g, "PropertyGroupId")
}

violation contains make_diag_full("pf-kinesisanalytics-property-group-members", "ERROR", name,
	"Properties.ApplicationConfiguration.EnvironmentProperties",
	"EnvironmentProperties has no PropertyGroups; CreateApplication fails with \"Value null at 'applicationConfiguration.environmentProperties.propertyGroups' failed to satisfy constraint: Member must not be null\"",
	"Give EnvironmentProperties a PropertyGroups list (an empty list is accepted), or drop EnvironmentProperties",
	_pf_kinpgm_url) if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	ep := _pf_kinlib_obj(_pf_kinlib_appcfg(name), "EnvironmentProperties")
	not _pf_kinpgm_intrinsic(ep)
	not _pf_kinlib_has(ep, "PropertyGroups")
}
