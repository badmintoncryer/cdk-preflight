package cdk_preflight

import rego.v1

# Public defaults to true, so the public side has to be written false. The
# private side defaults to false (rules/_defaults.yaml, measured 2026-12-10):
# EndpointPublicAccess false with EndpointPrivateAccess left out is refused too.
violation contains make_diag_full("pf-eks-cluster-endpoint-both-disabled", "ERROR", name,
	"Properties.ResourcesVpcConfig",
	"EndpointPublicAccess and EndpointPrivateAccess are both false (\"Private and public endpoint access cannot be false\")",
	"Leave EndpointPrivateAccess true (the usual private-only cluster) or keep the public endpoint",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eks-cluster-resourcesvpcconfig.html") if {
	some name in resources_of_type("AWS::EKS::Cluster")
	vpc := _pf_ekslib_get(name, "ResourcesVpcConfig")
	_pf_ekslib_oget(vpc, "EndpointPublicAccess") == false
	object.get(vpc, "EndpointPrivateAccess", _pf_default("pf-eks-cluster-endpoint-both-disabled", "EndpointPrivateAccess")) == false
}
