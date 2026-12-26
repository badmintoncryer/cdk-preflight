package cdk_preflight

import rego.v1

# CustomerManagedRoleArn: "Required when PermissionModel is SELF_MANAGED. Don't specify this property when
# PermissionModel is SERVICE_MANAGED."
violation contains make_diag_full("pf-ssm-dhmc-self-managed-role-required", "ERROR", name,
	"Properties.CustomerManagedRoleArn",
	"PermissionModel is SELF_MANAGED but CustomerManagedRoleArn is not set; Systems Manager has no role to register",
	"Set CustomerManagedRoleArn to a role that trusts ssm.amazonaws.com and carries AmazonSSMManagedEC2InstanceDefaultPolicy, or use PermissionModel SERVICE_MANAGED to let Systems Manager create it",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-defaulthostmanagementconfiguration.html") if {
	some name in resources_of_type("AWS::SSM::DefaultHostManagementConfiguration")
	_pf_lit(name, "Properties.PermissionModel") == "SELF_MANAGED"
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "CustomerManagedRoleArn", "__pf_absent") == "__pf_absent"
}
