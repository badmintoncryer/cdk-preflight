package cdk_preflight

import rego.v1

# The security groups of a Lambda network connector must be in the subnets' VPC.
# Judged only when every subnet and the security group are defined in the same
# template with VpcId referencing a VPC there, and the subnets agree on one VPC.

violation contains make_diag_full("pf-lambda-network-connector-security-group-vpc", "ERROR", name,
	"Properties.Configuration.VpcEgressConfiguration.SecurityGroupIds",
	sprintf("security group '%s' is in VPC '%s' but the connector's subnets are in '%s'; the security groups must be in the subnets' VPC", [g, gv, sv]),
	"Create the security group in the subnets' VPC",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-networkconnector-vpcegressconfiguration.html") if {
	some name in resources_of_type("AWS::Lambda::NetworkConnector")
	vpcs := {v | some s in _pf_lnc_refs(name, "SubnetIds", "AWS::EC2::Subnet"); v := _pf_lnc_vpc(s)}
	count(vpcs) == 1
	some sv in vpcs
	some g in _pf_lnc_refs(name, "SecurityGroupIds", "AWS::EC2::SecurityGroup")
	gv := _pf_lnc_vpc(g)
	gv != sv
}
