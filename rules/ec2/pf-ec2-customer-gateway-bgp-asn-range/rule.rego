package cdk_preflight

import rego.v1

# Found by the emulator sweep (2026-12-13): the registry schema only describes the range of
# BgpAsn (1 to 2,147,483,647) without a minimum, and CreateCustomerGateway refuses 0 or less.
violation contains make_diag_full("pf-ec2-customer-gateway-bgp-asn-range", "ERROR", name,
	"Properties.BgpAsn",
	sprintf("BgpAsn is %v (\"Value (%v) for parameter bgpAsn is invalid. Invalid Format.\")", [n, n]),
	"Use an ASN from 1 to 2147483647 (65000 is the default); put a larger ASN in BgpAsnExtended",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-customergateway.html") if {
	some name in resources_of_type("AWS::EC2::CustomerGateway")
	n := _pf_lit(name, "Properties.BgpAsn")
	is_number(n)
	n < 1
}
