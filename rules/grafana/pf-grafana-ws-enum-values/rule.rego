package cdk_preflight

import rego.v1

# AccountAccessType, PermissionType and AuthenticationProviders are closed enums
# in the registry schema, and the bundled engine reports a value outside them only
# as W3030/WARN, which blocks nothing (strict promotes ERROR/FATAL alone). What
# stops the deploy is CloudFormation's server-side validation, whose stack event
# names neither the resource nor the property ("Validation failed with 1
# error(s)..."). The enum is case-sensitive: the lower-case spelling of a valid
# value is refused like any other (measured 2026-12-17, one stack per block).
# Same shape as pf-grafana-ws-data-sources-enum, which covers DataSources.

_pf_gfenum_bad(name, key, allowed) := v if {
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
	not v in allowed
}

violation contains make_diag_full("pf-grafana-ws-enum-values", "ERROR", name,
	"Properties.AccountAccessType",
	sprintf("AccountAccessType \"%v\" is not CURRENT_ACCOUNT or ORGANIZATION (the values are case-sensitive); CloudFormation refuses the deploy with \"Validation failed with 1 error(s)\", which names neither the resource nor the property", [v]),
	"Write AccountAccessType as CURRENT_ACCOUNT or ORGANIZATION, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-grafana-workspace.html") if {
	some name in resources_of_type("AWS::Grafana::Workspace")
	v := _pf_gfenum_bad(name, "AccountAccessType", {"CURRENT_ACCOUNT", "ORGANIZATION"})
}

violation contains make_diag_full("pf-grafana-ws-enum-values", "ERROR", name,
	"Properties.PermissionType",
	sprintf("PermissionType \"%v\" is not CUSTOMER_MANAGED or SERVICE_MANAGED (the values are case-sensitive); CloudFormation refuses the deploy with \"Validation failed with 1 error(s)\", which names neither the resource nor the property", [v]),
	"Write PermissionType as CUSTOMER_MANAGED or SERVICE_MANAGED, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-grafana-workspace.html") if {
	some name in resources_of_type("AWS::Grafana::Workspace")
	v := _pf_gfenum_bad(name, "PermissionType", {"CUSTOMER_MANAGED", "SERVICE_MANAGED"})
}

violation contains make_diag_full("pf-grafana-ws-enum-values", "ERROR", name,
	"Properties.AuthenticationProviders",
	sprintf("AuthenticationProviders entry \"%v\" is not AWS_SSO or SAML (the values are case-sensitive); CloudFormation refuses the deploy with \"Validation failed with 1 error(s)\", which names neither the resource nor the property", [v]),
	"List AWS_SSO and/or SAML, in upper case",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-grafana-workspace.html") if {
	some name in resources_of_type("AWS::Grafana::Workspace")
	some v in _pf_grafana_strings(_pf_grafana_props(name), "AuthenticationProviders")
	not v in {"AWS_SSO", "SAML"}
}
