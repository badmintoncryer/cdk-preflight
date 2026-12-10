package cdk_preflight

import rego.v1

_pf_ec2ipv_url := "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html"

# IpProtocol は tcp / udp / icmp / icmpv6 / all（大文字小文字は問わない）、-1、0-255 の番号だけ。
# それ以外の名前（esp、gre、ah、sctp、ipv6-icmp、icmp6、ipip）、範囲外の番号（-2、256、300）、空白付き、
# 小数（1.0）は "Invalid value '<値>' for IP protocol. Unknown protocol."、空文字は
# "Invalid value 'null' for protocol. VPC security group rules must specify protocols explicitly."（2026-12-10 実測）。
# 先頭 0 の番号（006 など）は測っていないので判定しない。
_pf_ec2ipv_names := {"tcp", "udp", "icmp", "icmpv6", "all"}

_pf_ec2ipv_ok(p) if lower(p) in _pf_ec2ipv_names

_pf_ec2ipv_ok(p) if p == "-1"

# 0-255 の番号（256 と 300 は拒否、255 は受理）
_pf_ec2ipv_ok(p) if regex.match(`^([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$`, p)

_pf_ec2ipv_ok(p) if regex.match(`^0[0-9]+$`, p)

# 規則の在処: 埋め込み（リストの位置まで）と単体リソース
_pf_ec2ipv_at contains [name, sprintf("Properties.%s.%d.", [dir, item.index])] if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	some dir in {"SecurityGroupIngress", "SecurityGroupEgress"}
	some item in flatten_list(name, sprintf("Properties.%s", [dir]))
}

_pf_ec2ipv_at contains [name, "Properties."] if {
	some rtype in {"AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"}
	some name in resources_of_type(rtype)
}

_pf_ec2ipv_msg(p) := "IpProtocol is an empty string; EC2 rejects it with \"Invalid value 'null' for protocol. VPC security group rules must specify protocols explicitly.\"" if p == ""

_pf_ec2ipv_msg(p) := sprintf("IpProtocol '%s' is not a protocol EC2 knows (tcp, udp, icmp, icmpv6, -1 or a protocol number 0-255); EC2 rejects it with \"Invalid value '%s' for IP protocol. Unknown protocol.\"", [p, p]) if p != ""

violation contains make_diag_full("pf-ec2-sg-ip-protocol-valid", "ERROR", name,
	concat("", [prefix, "IpProtocol"]),
	_pf_ec2ipv_msg(p),
	"Use tcp, udp, icmp or icmpv6, -1 for every protocol, or the IANA protocol number as a string (\"50\" for ESP, \"47\" for GRE, \"132\" for SCTP): EC2 knows no other protocol names, and a number above 255 does not exist",
	_pf_ec2ipv_url) if {
	some [name, prefix] in _pf_ec2ipv_at
	p := _pf_lit(name, concat("", [prefix, "IpProtocol"]))
	is_string(p)
	not _pf_ec2ipv_ok(p)
}
