package cdk_preflight

import rego.v1

# The three action properties of a blue/green configuration are open strings in
# the registry schema and are compared case-sensitively.
violation contains make_diag_full("pf-codedeploy-dg-blue-green-action-values", "ERROR", name,
	"Properties.BlueGreenDeploymentConfiguration.DeploymentReadyOption.ActionOnTimeout",
	sprintf("DeploymentReadyOption.ActionOnTimeout is '%v'; the deployment group create fails with \"Deployment ready option action can only be CONTINUE_DEPLOYMENT or STOP_DEPLOYMENT. You entered %v\"", [v, v]),
	"Write CONTINUE_DEPLOYMENT or STOP_DEPLOYMENT, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeploymentReadyOption.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	v := _pf_lit(name, "Properties.BlueGreenDeploymentConfiguration.DeploymentReadyOption.ActionOnTimeout")
	not v in {"CONTINUE_DEPLOYMENT", "STOP_DEPLOYMENT"}
}

violation contains make_diag_full("pf-codedeploy-dg-blue-green-action-values", "ERROR", name,
	"Properties.BlueGreenDeploymentConfiguration.TerminateBlueInstancesOnDeploymentSuccess.Action",
	sprintf("TerminateBlueInstancesOnDeploymentSuccess.Action is '%v'; the deployment group create fails with \"Target termination action can only be either KEEP_ALIVE or TERMINATE and not %v\"", [v, v]),
	"Write TERMINATE or KEEP_ALIVE, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_BlueInstanceTerminationOption.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	v := _pf_lit(name, "Properties.BlueGreenDeploymentConfiguration.TerminateBlueInstancesOnDeploymentSuccess.Action")
	not v in {"TERMINATE", "KEEP_ALIVE"}
}

violation contains make_diag_full("pf-codedeploy-dg-blue-green-action-values", "ERROR", name,
	"Properties.BlueGreenDeploymentConfiguration.GreenFleetProvisioningOption.Action",
	sprintf("GreenFleetProvisioningOption.Action is '%v'; the deployment group create rejects it as an unknown green fleet provisioning action", [v]),
	"Write DISCOVER_EXISTING or COPY_AUTO_SCALING_GROUP, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_GreenFleetProvisioningOption.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	v := _pf_lit(name, "Properties.BlueGreenDeploymentConfiguration.GreenFleetProvisioningOption.Action")
	not v in {"DISCOVER_EXISTING", "COPY_AUTO_SCALING_GROUP"}
}
