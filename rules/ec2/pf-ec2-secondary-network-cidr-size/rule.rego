package cdk_preflight

import rego.v1

# Ipv4CidrBlock: "The CIDR block size must be between /12 and /28." (registry schema prose; the
# schema types it as a plain string).
violation contains make_diag_full("pf-ec2-secondary-network-cidr-size", "ERROR", name,
	"Properties.Ipv4CidrBlock",
	sprintf("Ipv4CidrBlock %s has a /%d prefix; a secondary network's CIDR block must be between /12 and /28", [c, n]),
	"Use a CIDR block with a prefix length from /12 to /28",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-secondarynetwork.html") if {
	some name in resources_of_type("AWS::EC2::SecondaryNetwork")
	c := _pf_lit(name, "Properties.Ipv4CidrBlock")
	is_string(c)
	m := regex.find_all_string_submatch_n(`^[0-9.]+/([0-9]+)$`, c, 1)
	count(m) == 1
	n := _pf_tonum(m[0][1])
	_pf_ec2snc_out(n)
}

_pf_ec2snc_out(n) if n < 12

_pf_ec2snc_out(n) if n > 28
