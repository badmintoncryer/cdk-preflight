package cdk_preflight

import rego.v1

# Both members of DeploymentStyle are open strings in the registry schema, are
# compared case-sensitively, and are both required once the object is written.
_pf_cdstyle(name) := s if {
	s := _pf_codedeploylib_obj(_pf_codedeploylib_props(name), "DeploymentStyle")
	not s.__conditional
	not s.__dynamic
}

violation contains make_diag_full("pf-codedeploy-dg-deployment-style-values", "ERROR", name,
	"Properties.DeploymentStyle.DeploymentType",
	sprintf("DeploymentStyle.DeploymentType is '%v'; the deployment group create fails with \"Deployment type can only be IN_PLACE or BLUE_GREEN\"", [v]),
	"Write IN_PLACE or BLUE_GREEN, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeploymentStyle.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	v := _pf_lit(name, "Properties.DeploymentStyle.DeploymentType")
	not v in {"IN_PLACE", "BLUE_GREEN"}
}

violation contains make_diag_full("pf-codedeploy-dg-deployment-style-values", "ERROR", name,
	"Properties.DeploymentStyle.DeploymentOption",
	sprintf("DeploymentStyle.DeploymentOption is '%v'; the deployment group create fails with \"Deployment option can only be WITH_TRAFFIC_CONTROL or WITHOUT_TRAFFIC_CONTROL\"", [v]),
	"Write WITH_TRAFFIC_CONTROL or WITHOUT_TRAFFIC_CONTROL, in upper case",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeploymentStyle.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	v := _pf_lit(name, "Properties.DeploymentStyle.DeploymentOption")
	not v in {"WITH_TRAFFIC_CONTROL", "WITHOUT_TRAFFIC_CONTROL"}
}

violation contains make_diag_full("pf-codedeploy-dg-deployment-style-values", "ERROR", name,
	"Properties.DeploymentStyle.DeploymentOption",
	"DeploymentStyle has no DeploymentOption; the deployment group create fails with \"Deployment type or deployment option cannot be null or empty\"",
	"Write both members: DeploymentType IN_PLACE with DeploymentOption WITHOUT_TRAFFIC_CONTROL is the in-place default, or leave DeploymentStyle out entirely",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeploymentStyle.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	s := _pf_cdstyle(name)
	not _pf_codedeploylib_has(s, "DeploymentOption")
}

violation contains make_diag_full("pf-codedeploy-dg-deployment-style-values", "ERROR", name,
	"Properties.DeploymentStyle.DeploymentType",
	"DeploymentStyle has no DeploymentType; the deployment group create fails with \"Deployment type or deployment option cannot be null or empty\"",
	"Write both members: DeploymentType IN_PLACE with DeploymentOption WITHOUT_TRAFFIC_CONTROL is the in-place default, or leave DeploymentStyle out entirely",
	"https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_DeploymentStyle.html") if {
	some name in resources_of_type("AWS::CodeDeploy::DeploymentGroup")
	s := _pf_cdstyle(name)
	_pf_codedeploylib_has(s, "DeploymentOption")
	not _pf_codedeploylib_has(s, "DeploymentType")
}
