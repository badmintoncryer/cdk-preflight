package cdk_preflight

import rego.v1

# Only decidable when both blocks are literals in the same template: the
# cluster's ServiceIpv4Cidr, and the CidrBlock of the AWS::EC2::VPC that the
# cluster's own subnets (Refs to AWS::EC2::Subnet in the template) sit in.
# An imported subnet or VPC leaves the rule silent. Only the VPC's primary
# block is read; a secondary AWS::EC2::VPCCidrBlock is not.
# flatten_list keeps the __ref of a Ref element but drops its __kind, so the
# logical id is read out of the element rather than resolved.
_pf_svcvpc_ref(v) := r if {
	r := object.get(v, "__ref", "__pf_absent")
	r != "__pf_absent"
}

_pf_svcvpc_vpc_cidrs(name) := {c |
	some s in flatten_list(name, "Properties.ResourcesVpcConfig.SubnetIds")
	sn := _pf_svcvpc_ref(s.value)
	sn in resources_of_type("AWS::EC2::Subnet")
	vpc := resolve(sn, "Properties.VpcId")
	vpc in resources_of_type("AWS::EC2::VPC")
	c := _pf_lit(vpc, "Properties.CidrBlock")
	is_string(c)
}

violation contains make_diag_full("pf-eks-cluster-service-ipv4-cidr-vpc-overlap", "ERROR", name,
	"Properties.KubernetesNetworkConfig.ServiceIpv4Cidr",
	sprintf("ServiceIpv4Cidr %v overlaps the cluster VPC's block %v (\"Invalid Cluster Service Ipv4 CIDR %v for the cluster ..., overlaps with VPC range %v\")", [svc, vpc, svc, vpc]),
	"Pick a ServiceIpv4Cidr outside the VPC's CIDR block, such as 172.16.0.0/12 when the VPC is in 10.0.0.0/8, or leave ServiceIpv4Cidr out so EKS picks 10.100.0.0/16 or 172.20.0.0/16 itself",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eks-cluster-kubernetesnetworkconfig.html") if {
	some name in resources_of_type("AWS::EKS::Cluster")
	svc := _pf_lit(name, "Properties.KubernetesNetworkConfig.ServiceIpv4Cidr")
	is_string(svc)
	_pf_ec2lib_cidr(svc)
	some vpc in _pf_svcvpc_vpc_cidrs(name)
	_pf_ec2lib_cidr_overlap(svc, vpc)
}
