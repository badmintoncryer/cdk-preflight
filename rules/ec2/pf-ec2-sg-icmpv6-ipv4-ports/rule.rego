package cdk_preflight

import rego.v1

_pf_ec2i6p_url := "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html"

# ICMPv6（icmpv6 / 58）の規則に IPv4 の送り先・送り元（CidrIp）があると、ポート（型・コード）は書かないか
# 両方 -1 でなければならない: "When protocol is 58 and remote-ip-range is specified, port range must either not be
# specified or must be specified as from=-1 and to=-1."（2026-12-10 実測: 80/80、0/-1、"58" の 1/1 は拒否、
# -1/-1 と省略は受理。CidrIpv6 や送り元グループなら 128/0 も受理）。片方だけ書いた形は測っていないので判定しない。
_pf_ec2i6p_v6(p) if {
	is_string(p)
	lower(p) in {"icmpv6", "58"}
}

_pf_ec2i6p_v6(p) if p == 58

_pf_ec2i6p_at contains [name, sprintf("Properties.%s.%d.", [dir, item.index])] if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	some dir in {"SecurityGroupIngress", "SecurityGroupEgress"}
	some item in flatten_list(name, sprintf("Properties.%s", [dir]))
}

_pf_ec2i6p_at contains [name, "Properties."] if {
	some rtype in {"AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"}
	some name in resources_of_type(rtype)
}

violation contains make_diag_full("pf-ec2-sg-icmpv6-ipv4-ports", "ERROR", name,
	concat("", [prefix, "FromPort"]),
	sprintf("An ICMPv6 rule with an IPv4 CidrIp cannot name an ICMPv6 type/code (FromPort %v, ToPort %v); EC2 rejects it with \"When protocol is 58 and remote-ip-range is specified, port range must either not be specified or must be specified as from=-1 and to=-1.\"", [f, t]),
	"For ICMPv6 traffic, put the IPv6 range in CidrIpv6 instead of CidrIp and keep the type/code; if the rule really is for IPv4 peers, drop FromPort and ToPort (or set both to -1), or use IpProtocol icmp for IPv4 ICMP",
	_pf_ec2i6p_url) if {
	some [name, prefix] in _pf_ec2i6p_at
	_pf_ec2i6p_v6(_pf_lit(name, concat("", [prefix, "IpProtocol"])))
	resolve(name, concat("", [prefix, "CidrIp"]))
	f := _pf_num(name, concat("", [prefix, "FromPort"]))
	t := _pf_num(name, concat("", [prefix, "ToPort"]))
	not _pf_ec2i6p_all(f, t)
}

_pf_ec2i6p_all(f, t) if {
	f == -1
	t == -1
}
