package cdk_preflight

import rego.v1

# CustomerManagedRoleArn: "Required when PermissionModel is SELF_MANAGED. Don't specify this property when
# PermissionModel is SERVICE_MANAGED."
violation contains make_diag_full("pf-ssm-dhmc-service-managed-no-role", "ERROR", name,
	"Properties.CustomerManagedRoleArn",
	"PermissionModel is SERVICE_MANAGED but CustomerManagedRoleArn is set; Systems Manager creates and manages its own role in this mode",
	"Remove CustomerManagedRoleArn, or use PermissionModel SELF_MANAGED to register your own role",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-defaulthostmanagementconfiguration.html") if {
	some name in resources_of_type("AWS::SSM::DefaultHostManagementConfiguration")
	_pf_lit(name, "Properties.PermissionModel") == "SERVICE_MANAGED"
	props := input.resources[name].properties
	is_object(props)
	v := object.get(props, "CustomerManagedRoleArn", null)
	v != null
	not _pf_ll_conditional(v)
}
