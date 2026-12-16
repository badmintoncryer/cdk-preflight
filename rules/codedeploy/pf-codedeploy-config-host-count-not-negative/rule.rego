package cdk_preflight

import rego.v1

# A HOST_COUNT of 0 is accepted; only a negative count is refused. The negative
# FLEET_PERCENT cases belong to the two FLEET_PERCENT range rules, whose
# messages the service uses for them.
violation contains make_diag_full("pf-codedeploy-config-host-count-not-negative", "ERROR", name,
	"Properties.MinimumHealthyHosts.Value",
	sprintf("MinimumHealthyHosts is HOST_COUNT %v; the deployment configuration create fails with \"The value for the minimum healthy hosts should not be negative\"", [v]),
	"Use a HOST_COUNT of 0 or more (0 lets every instance be taken offline at once)",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_MinimumHealthyHosts.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	_pf_lit(name, "Properties.MinimumHealthyHosts.Type") == "HOST_COUNT"
	v := _pf_codedeploylib_num(_pf_lit(name, "Properties.MinimumHealthyHosts.Value"))
	v < 0
}

violation contains make_diag_full("pf-codedeploy-config-host-count-not-negative", "ERROR", name,
	"Properties.ZonalConfig.MinimumHealthyHostsPerZone.Value",
	sprintf("ZonalConfig.MinimumHealthyHostsPerZone is HOST_COUNT %v; the deployment configuration create fails with \"The value of the 'Minimum healthy hosts per zone' setting cannot be negative.\"", [v]),
	"Use a HOST_COUNT of 0 or more for MinimumHealthyHostsPerZone",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_MinimumHealthyHostsPerZone.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	_pf_lit(name, "Properties.ZonalConfig.MinimumHealthyHostsPerZone.Type") == "HOST_COUNT"
	v := _pf_codedeploylib_num(_pf_lit(name, "Properties.ZonalConfig.MinimumHealthyHostsPerZone.Value"))
	v < 0
}
