package cdk_preflight

import rego.v1

# Found by the emulator sweep (2026-12-13). CreateDhcpOptions refuses a server entry that is
# not an IP address ("Invalid DHCP option value"). Only literal strings that look like neither
# an IPv4 nor an IPv6 address are judged (IPv6 entries were accepted); AmazonProvidedDNS is the
# documented keyword of DomainNameServers and is accepted in any case.
_pf_ec2dsa_lists := ["NtpServers", "DomainNameServers", "NetbiosNameServers"]

_pf_ec2dsa_ok(v) if regex.match(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`, v)

_pf_ec2dsa_ok(v) if contains(v, ":")

_pf_ec2dsa_ok(v) if lower(v) == "amazonprovideddns"

violation contains make_diag_full("pf-ec2-dhcp-server-address", "ERROR", name,
	sprintf("Properties.%s.%d", [k, i]),
	sprintf("%s entry '%s' is not an IP address (\"Value (%s) for parameter value is invalid. Invalid DHCP option value.\")", [k, v, v]),
	"Write the servers as IP addresses (DomainNameServers also takes AmazonProvidedDNS); put host names in DomainName",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-dhcpoptions.html") if {
	some name in resources_of_type("AWS::EC2::DHCPOptions")
	some k in _pf_ec2dsa_lists
	_pf_static_list(name, sprintf("Properties.%s", [k]))
	some i, _ in flatten_list(name, sprintf("Properties.%s", [k]))
	v := _pf_lit(name, sprintf("Properties.%s.%d", [k, i]))
	is_string(v)
	not _pf_ec2dsa_ok(v)
}
