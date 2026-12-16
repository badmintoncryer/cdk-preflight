package cdk_preflight

import rego.v1

# The floor of both intervals is one minute: 0 and negative values are refused
# (the ceilings are pf-codedeploy-config-traffic-shift-interval-max).
violation contains make_diag_full("pf-codedeploy-config-traffic-shift-interval-min", "ERROR", name,
	"Properties.TrafficRoutingConfig.TimeBasedCanary.CanaryInterval",
	sprintf("CanaryInterval is %v minutes; the deployment configuration create fails with \"Canary interval must be between 1 and 2880 minutes (2 days)\"", [v]),
	"Wait at least 1 minute before shifting the rest of the traffic; to shift everything at once use TrafficRoutingConfig.Type AllAtOnce",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_TimeBasedCanary.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	v := _pf_codedeploylib_num(_pf_lit(name, "Properties.TrafficRoutingConfig.TimeBasedCanary.CanaryInterval"))
	v < 1
}

violation contains make_diag_full("pf-codedeploy-config-traffic-shift-interval-min", "ERROR", name,
	"Properties.TrafficRoutingConfig.TimeBasedLinear.LinearInterval",
	sprintf("LinearInterval is %v minutes; the deployment configuration create fails with \"Total Traffic shifting intervals must be positive integers up to 2880 minutes (2 days)\"", [v]),
	"Wait at least 1 minute between increments; to shift everything at once use TrafficRoutingConfig.Type AllAtOnce",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_TimeBasedLinear.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	v := _pf_codedeploylib_num(_pf_lit(name, "Properties.TrafficRoutingConfig.TimeBasedLinear.LinearInterval"))
	v < 1
}
