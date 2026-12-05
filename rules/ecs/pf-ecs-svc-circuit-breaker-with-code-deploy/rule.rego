package cdk_preflight

import rego.v1

# Only an enabled breaker is rejected: CreateService with the EXTERNAL or
# CODE_DEPLOY controller and deploymentCircuitBreaker {enable: false} is
# accepted (api 2026-12-05, #461), so Enable false and an unresolvable Enable
# stay silent.
_pf_ecscbcd_enabled(cb) if object.get(cb, "Enable", null) == true

_pf_ecscbcd_enabled(cb) if {
	v := object.get(cb, "Enable", null)
	is_string(v)
	lower(v) == "true"
}

violation contains make_diag_full("pf-ecs-svc-circuit-breaker-with-code-deploy", "ERROR", name,
	"Properties.DeploymentConfiguration.DeploymentCircuitBreaker",
	sprintf("The service combines the %s deployment controller with a DeploymentCircuitBreaker, which only the ECS controller supports; CreateService fails", [t]),
	"Drop DeploymentCircuitBreaker, or use the ECS deployment controller",
	"https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service_definition_parameters.html") if {
	some name in resources_of_type("AWS::ECS::Service")
	t := resolve(name, "Properties.DeploymentController.Type")
	t != "ECS"
	dc := _pf_ecs_get(name, "DeploymentConfiguration")
	is_object(dc)
	cb := object.get(dc, "DeploymentCircuitBreaker", null)
	is_object(cb)
	_pf_ecscbcd_enabled(cb)
}
