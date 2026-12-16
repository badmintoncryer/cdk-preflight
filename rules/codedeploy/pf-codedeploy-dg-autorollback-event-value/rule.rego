package cdk_preflight

import rego.v1

# The registry schema leaves the events open strings; the service compares them
# case-sensitively.
violation contains make_diag_full("pf-codedeploy-dg-autorollback-event-value", "ERROR", name,
	path,
	sprintf("AutoRollbackConfiguration event '%v' is not a rollback event; the deployment group create fails with: Invalid autoRollback event: \"%v\"", [e, e]),
	"Use DEPLOYMENT_FAILURE, DEPLOYMENT_STOP_ON_ALARM or DEPLOYMENT_STOP_ON_REQUEST, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_AutoRollbackConfiguration.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	es := _pf_codedeploylib_obj(_pf_codedeploylib_props(name), "AutoRollbackConfiguration").Events
	is_array(es)
	some i, _ in es
	path := sprintf("Properties.AutoRollbackConfiguration.Events.%d", [i])
	e := _pf_lit(name, path)
	not e in {"DEPLOYMENT_FAILURE", "DEPLOYMENT_STOP_ON_ALARM", "DEPLOYMENT_STOP_ON_REQUEST"}
}
