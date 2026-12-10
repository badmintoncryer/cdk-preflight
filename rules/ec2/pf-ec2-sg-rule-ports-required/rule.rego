package cdk_preflight

import rego.v1

_pf_ec2spr_url := "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html"

# TCP / UDP / ICMP の規則は FromPort と ToPort の両方が要る（ICMP では型とコード）。
# EC2 は片方でも欠けると "Invalid value for portRange. Must specify both from and to ports with TCP/UDP."
# （ICMP は "... with ICMP."）で断る。-1（全トラフィック）と、ポートを持たないプロトコルは対象外。
# ICMPv6 は IPv4 の送り元ならポート省略を受け付ける（2026-12-10 実測）ので対象外。
_pf_ec2spr_kind(p) := "TCP/UDP" if {
	is_string(p)
	lower(p) in {"tcp", "udp", "6", "17"}
}

_pf_ec2spr_kind(p) := "TCP/UDP" if p in {6, 17}

_pf_ec2spr_kind(p) := "ICMP" if {
	is_string(p)
	lower(p) in {"icmp", "1"}
}

_pf_ec2spr_kind(p) := "ICMP" if p == 1

_pf_ec2spr_msg(kind, missing, proto) := sprintf(
	"IpProtocol %v needs both FromPort and ToPort, and %s is missing; EC2 rejects it with \"Invalid value for portRange. Must specify both from and to ports with %s.\"",
	[proto, missing, kind],
)

_pf_ec2spr_fix := "Set both FromPort and ToPort: the same number for a single port, or the first and last port of a range (for ICMP, the type and the code, -1 for all). To allow every protocol and port, use IpProtocol -1 instead"

# 生の文書で省略を確かめる（flatten_list / resolve では省略と読めない値の区別がつかない）
violation contains make_diag_full("pf-ec2-sg-rule-ports-required", "ERROR", name,
	sprintf("Properties.%s.%d.%s", [dir, i, missing]),
	_pf_ec2spr_msg(kind, missing, proto),
	_pf_ec2spr_fix, _pf_ec2spr_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	some dir in {"SecurityGroupIngress", "SecurityGroupEgress"}
	raw := input.resources[name].properties[dir]
	is_array(raw)
	some i, e in raw
	is_object(e)
	object.get(e, "__conditional", null) == null
	proto := _pf_lit(name, sprintf("Properties.%s.%d.IpProtocol", [dir, i]))
	kind := _pf_ec2spr_kind(proto)
	some missing in ["FromPort", "ToPort"]
	object.get(e, missing, "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-ec2-sg-rule-ports-required", "ERROR", name,
	sprintf("Properties.%s", [missing]),
	_pf_ec2spr_msg(kind, missing, proto),
	_pf_ec2spr_fix, _pf_ec2spr_url) if {
	some rtype in {"AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"}
	some name in resources_of_type(rtype)
	props := input.resources[name].properties
	is_object(props)
	proto := _pf_lit(name, "Properties.IpProtocol")
	kind := _pf_ec2spr_kind(proto)
	some missing in ["FromPort", "ToPort"]
	object.get(props, missing, "__pf_absent") == "__pf_absent"
}
