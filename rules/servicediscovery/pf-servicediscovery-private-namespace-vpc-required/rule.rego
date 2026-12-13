package cdk_preflight

import rego.v1

# PrivateDnsNamespace の Vpc はレジストリスキーマでは必須でないが、ハンドラが作成前に拒否する
# （"Vpc is required for creating a PrivateDnsNamespace"、2026-12-13 実測）。省略の証明は生のプロパティで。
violation contains make_diag_full("pf-servicediscovery-private-namespace-vpc-required", "ERROR", name,
	"Properties.Vpc",
	"A private DNS namespace needs a Vpc: CloudFormation rejects a PrivateDnsNamespace without one (the registry schema does not mark it required)",
	"Set Vpc to the ID of the VPC the namespace's private hosted zone is associated with (in CDK, the vpc prop of servicediscovery.PrivateDnsNamespace); for a namespace without DNS use an HttpNamespace instead",
	"https://docs.aws.amazon.com/cloud-map/latest/api/API_CreatePrivateDnsNamespace.html") if {
	some name in resources_of_type("AWS::ServiceDiscovery::PrivateDnsNamespace")
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "Vpc", "__pf_absent") == "__pf_absent"
}

# 空文字の Vpc も拒否される（"VPC cannot be blank"、2026-12-13 実測）。
violation contains make_diag_full("pf-servicediscovery-private-namespace-vpc-required", "ERROR", name,
	"Properties.Vpc",
	"A private DNS namespace's Vpc is an empty string: CloudFormation rejects it (VPC cannot be blank)",
	"Set Vpc to the ID of the VPC the namespace's private hosted zone is associated with (in CDK, the vpc prop of servicediscovery.PrivateDnsNamespace); an empty string usually comes from an unset parameter or context value",
	"https://docs.aws.amazon.com/cloud-map/latest/api/API_CreatePrivateDnsNamespace.html") if {
	some name in resources_of_type("AWS::ServiceDiscovery::PrivateDnsNamespace")
	_pf_sd_str(name, "Vpc") == ""
}
