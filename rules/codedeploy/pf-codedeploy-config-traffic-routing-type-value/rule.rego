package cdk_preflight

import rego.v1

# The registry schema leaves Type an open string; the service knows three
# values, spelled in camel case (not the ALL_AT_ONCE style of its other enums).
violation contains make_diag_full("pf-codedeploy-config-traffic-routing-type-value", "ERROR", name,
	"Properties.TrafficRoutingConfig.Type",
	sprintf("TrafficRoutingConfig.Type is '%v'; the deployment configuration create fails with \"Unknown traffic routing type %v\"", [t, t]),
	"Write AllAtOnce, TimeBasedCanary or TimeBasedLinear, exactly as spelled here",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_TrafficRoutingConfig.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentConfig")
	t := _pf_lit(name, "Properties.TrafficRoutingConfig.Type")
	not t in {"AllAtOnce", "TimeBasedCanary", "TimeBasedLinear"}
}
