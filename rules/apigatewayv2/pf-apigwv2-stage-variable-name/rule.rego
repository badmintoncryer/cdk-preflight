package cdk_preflight

import rego.v1

# "a_b" and "A1" are accepted; "a-b", "a.b" and "a b" are rejected with the
# same message on HTTP and WebSocket APIs (real API 2026-12-10).
violation contains make_diag_full("pf-apigwv2-stage-variable-name", "ERROR", name,
	sprintf("Properties.StageVariables.%s", [k]),
	sprintf("Stage variable name '%s' has characters other than letters, digits and underscores; the stage create fails with \"Invalid stage variable name: %s.  Please use names with only word characters.\"", [k, k]),
	"Rename the variable to letters, digits and underscores only (for example my_var instead of my-var), and update every ${stageVariables.<name>} that reads it",
	"https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-stages.stage-variables.html") if {
	some name in resources_of_type("AWS::ApiGatewayV2::Stage")
	vars := resolve(name, "Properties.StageVariables")
	is_object(vars)
	some k, _ in vars
	not startswith(k, "__")
	not regex.match(`^[A-Za-z0-9_]+$`, k)
}
