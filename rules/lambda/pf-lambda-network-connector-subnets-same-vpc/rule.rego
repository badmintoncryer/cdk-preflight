package cdk_preflight

import rego.v1

# All subnets of a Lambda network connector must be in one VPC. Judged only on
# subnets defined in the same template whose VpcId references a VPC there.

violation contains make_diag_full("pf-lambda-network-connector-subnets-same-vpc", "ERROR", name,
	"Properties.Configuration.VpcEgressConfiguration.SubnetIds",
	sprintf("the connector's subnets are in different VPCs (%s); all subnets must be in the same VPC", [concat(", ", sort(vpcs))]),
	"Use subnets of a single VPC",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-networkconnector-vpcegressconfiguration.html") if {
	some name in resources_of_type("AWS::Lambda::NetworkConnector")
	vpcs := {v | some s in _pf_lnc_refs(name, "SubnetIds", "AWS::EC2::Subnet"); v := _pf_lnc_vpc(s)}
	count(vpcs) > 1
}
