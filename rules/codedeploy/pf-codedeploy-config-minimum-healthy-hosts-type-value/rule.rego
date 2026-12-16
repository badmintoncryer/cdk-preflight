package cdk_preflight

import rego.v1

# The registry schema leaves both Type properties open strings, and the service
# compares them case-sensitively. The fleet-wide and the per-zone setting are
# refused with different exceptions and messages.
violation contains make_diag_full("pf-codedeploy-config-minimum-healthy-hosts-type-value", "ERROR", name,
	"Properties.MinimumHealthyHosts.Type",
	sprintf("MinimumHealthyHosts.Type is '%v'; the deployment configuration create fails with \"Invalid minimum healthy host type %v\"", [t, t]),
	"Write HOST_COUNT or FLEET_PERCENT, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_MinimumHealthyHosts.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	t := _pf_lit(name, "Properties.MinimumHealthyHosts.Type")
	not t in {"HOST_COUNT", "FLEET_PERCENT"}
}

violation contains make_diag_full("pf-codedeploy-config-minimum-healthy-hosts-type-value", "ERROR", name,
	"Properties.ZonalConfig.MinimumHealthyHostsPerZone.Type",
	sprintf("ZonalConfig.MinimumHealthyHostsPerZone.Type is '%v'; the deployment configuration create fails with \"The 'Type' value specified for the 'Minimum healthy hosts per zone' setting is not valid.\"", [t]),
	"Write HOST_COUNT or FLEET_PERCENT, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_MinimumHealthyHostsPerZone.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	t := _pf_lit(name, "Properties.ZonalConfig.MinimumHealthyHostsPerZone.Type")
	not t in {"HOST_COUNT", "FLEET_PERCENT"}
}
