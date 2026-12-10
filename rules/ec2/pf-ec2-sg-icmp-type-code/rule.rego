package cdk_preflight

import rego.v1

_pf_ec2icmp_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-securitygroupingress.html"

# For ICMP, FromPort carries the type and ToPort the code; both run -1..255,
# which is far narrower than the 0..65535 the schema allows for ports.
# 下側は見ない: スキーマの minimum が -1 なので -2 以下は同梱エンジンが F3034 で
# 止める（原則 1）。上側 256 以上だけがエンジンを通り抜けて EC2 に拒否される。
# resources_of_type は配列を返すので集合演算ができない。2 節の部分集合で束ねる
_pf_ec2icmp_names contains n if some n in resources_of_type("AWS::EC2::SecurityGroupIngress")

_pf_ec2icmp_names contains n if some n in resources_of_type("AWS::EC2::SecurityGroupEgress")

_pf_ec2icmp_icmp(name) if lower(resolve(name, "Properties.IpProtocol")) in {"icmp", "icmpv6", "58"}

_pf_ec2icmp_icmp(name) if _pf_num(name, "Properties.IpProtocol") == 1

_pf_ec2icmp_bad(name, key) := v if {
	v := _pf_num(name, sprintf("Properties.%s", [key]))
	v > 255
}

violation contains make_diag_full("pf-ec2-sg-icmp-type-code", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("For ICMP, %s carries the %s and must be -1..255; %v is out of range (\"ICMP %s (%v) out of range\")", [key, part, v, part, v]),
	"Use an ICMP type/code in -1..255, or -1 for all",
	_pf_ec2icmp_url) if {
	some name in _pf_ec2icmp_names
	_pf_ec2icmp_icmp(name)
	some [key, part] in [["FromPort", "type"], ["ToPort", "code"]]
	v := _pf_ec2icmp_bad(name, key)
}

# 埋め込みの規則（ec2.SecurityGroup の既定の書き方）も同じ範囲で EC2 に届く（2026-12-10 実測）。
# 下側（-2 以下）は単体リソースと同じくエンジンの F3034 に任せる
_pf_ec2icmp_entry_icmp(p) if {
	is_string(p)
	lower(p) in {"icmp", "icmpv6", "1", "58"}
}

_pf_ec2icmp_entry_icmp(p) if p in {1, 58}

violation contains make_diag_full("pf-ec2-sg-icmp-type-code", "ERROR", name,
	sprintf("Properties.%s.%d.%s", [dir, item.index, key]),
	sprintf("For ICMP, %s carries the %s and must be -1..255; %v is out of range (\"ICMP %s (%v) out of range\")", [key, part, v, part, v]),
	"Use an ICMP type/code in -1..255, or -1 for all",
	_pf_ec2icmp_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	some dir in {"SecurityGroupIngress", "SecurityGroupEgress"}
	some item in flatten_list(name, sprintf("Properties.%s", [dir]))
	_pf_ec2icmp_entry_icmp(_pf_lit(name, sprintf("Properties.%s.%d.IpProtocol", [dir, item.index])))
	some [key, part] in [["FromPort", "type"], ["ToPort", "code"]]
	v := _pf_onum(item.value, key)
	v > 255
}

# 型が -1（全部）ならコードも -1 でなければならない（"Wildcard ICMP type MUST have wildcard ICMP code"、
# ICMPv6 は "Wildcard ICMPv6 type MUST have wildcard ICMPv6 code"、2026-12-10 実測）
_pf_ec2icmp_wkind(p) := "ICMP" if {
	is_string(p)
	lower(p) in {"icmp", "1"}
}

_pf_ec2icmp_wkind(p) := "ICMP" if p == 1

_pf_ec2icmp_wkind(p) := "ICMPv6" if {
	is_string(p)
	lower(p) in {"icmpv6", "58"}
}

_pf_ec2icmp_wkind(p) := "ICMPv6" if p == 58

_pf_ec2icmp_wild_msg(k, c) := sprintf("FromPort -1 means every %s type, and then ToPort (the code) must be -1 too, not %v (\"Wildcard %s type MUST have wildcard %s code\")", [k, c, k, k])

_pf_ec2icmp_wild_fix := "Set ToPort to -1 to allow every ICMP message, or set FromPort to the one type you mean (8 for echo request, 128 for ICMPv6 echo request) and keep the code"

violation contains make_diag_full("pf-ec2-sg-icmp-type-code", "ERROR", name,
	sprintf("Properties.%s.%d.ToPort", [dir, item.index]),
	_pf_ec2icmp_wild_msg(k, c), _pf_ec2icmp_wild_fix, _pf_ec2icmp_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	some dir in {"SecurityGroupIngress", "SecurityGroupEgress"}
	some item in flatten_list(name, sprintf("Properties.%s", [dir]))
	k := _pf_ec2icmp_wkind(_pf_lit(name, sprintf("Properties.%s.%d.IpProtocol", [dir, item.index])))
	_pf_onum(item.value, "FromPort") == -1
	c := _pf_onum(item.value, "ToPort")
	c != -1
}

violation contains make_diag_full("pf-ec2-sg-icmp-type-code", "ERROR", name,
	"Properties.ToPort",
	_pf_ec2icmp_wild_msg(k, c), _pf_ec2icmp_wild_fix, _pf_ec2icmp_url) if {
	some name in _pf_ec2icmp_names
	k := _pf_ec2icmp_wkind(_pf_lit(name, "Properties.IpProtocol"))
	_pf_num(name, "Properties.FromPort") == -1
	c := _pf_num(name, "Properties.ToPort")
	c != -1
}
