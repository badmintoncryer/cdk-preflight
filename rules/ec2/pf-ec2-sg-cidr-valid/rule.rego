package cdk_preflight

import rego.v1

_pf_ec2scv_url := "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html"

# 有効な形: 先頭 0 の無い 10 進 4 つ（各 0-255）と、/ の後の 10 進のプレフィックス（0-32。先頭 0 は
# EC2 が受け付ける: 10.0.0.0/08 と /007 は通った）。それ以外は "CIDR block <値> is malformed"
# （2026-12-10 実測: 空、abc、プレフィックス無しの 10.0.0.0、3 つの 1.2.3/32、5 つ、/32/1、前後の空白、
# 負の値、16 進、先頭 0 の 010.0.0.0/8 と 10.00.0.0/16、IPv6 の ::/0）。
_pf_ec2scv_shape := `^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})/[0-9]+$`

_pf_ec2scv_valid(c) if {
	regex.match(_pf_ec2scv_shape, c)
	_pf_tonum(split(c, "/")[1]) <= 32
	every o in split(split(c, "/")[0], ".") {
		_pf_tonum(o) <= 255
	}
}

_pf_ec2scv_malformed("CidrIp", c) if not _pf_ec2scv_valid(c)

# IPv6: 16 進 1-4 桁のグループを : で 8 つ（:: で省略するなら 7 つ以下）、/ の後に 10 進のプレフィックス 0-128。
# それ以外は同じ "CIDR block <値> is malformed"（2026-12-10 実測: 空、10.0.0.0/8、2001:db8::（プレフィックス無し）、
# 2001:db8::/129 と /0129、/-1、gggg::/16、2001:db8:::/48、02001:db8::/48（5 桁）、/48/1、末尾の空白、
# fe80::1%eth0/64、::ffff:10.0.0.0/104（IPv4 混じり）。受理: ::/0、2001:db8::1/32（ホスト部）、2001:DB8::/32、
# 2001:0db8:0000::/48）。
_pf_ec2scv_hex4 := `^[0-9a-fA-F]{1,4}$`

_pf_ec2scv_groups(s) := [] if s == ""

_pf_ec2scv_groups(s) := split(s, ":") if s != ""

_pf_ec2scv_v6addr(a) if {
	not contains(a, "::")
	g := split(a, ":")
	count(g) == 8
	every x in g {
		regex.match(_pf_ec2scv_hex4, x)
	}
}

_pf_ec2scv_v6addr(a) if {
	parts := split(a, "::")
	count(parts) == 2
	g := array.concat(_pf_ec2scv_groups(parts[0]), _pf_ec2scv_groups(parts[1]))
	count(g) <= 7
	every x in g {
		regex.match(_pf_ec2scv_hex4, x)
	}
}

_pf_ec2scv_v6valid(c) if {
	p := split(c, "/")
	count(p) == 2
	regex.match(`^[0-9]+$`, p[1])
	_pf_tonum(p[1]) <= 128
	_pf_ec2scv_v6addr(p[0])
}

_pf_ec2scv_malformed("CidrIpv6", c) if not _pf_ec2scv_v6valid(c)

_pf_ec2scv_shape_msg("CidrIp") := "four decimal octets 0-255 without leading zeros, then /0-32"

_pf_ec2scv_shape_msg("CidrIpv6") := "eight groups of 1-4 hex digits, or fewer with one ::, then /0-128"

_pf_ec2scv_fix := "Write CidrIp as a.b.c.d/n with plain decimal octets, for example 10.0.0.1/32 for one host (a bare address needs /32) or 0.0.0.0/0 for anywhere. Write CidrIpv6 as an IPv6 prefix such as 2001:db8::/32, or ::/0 for anywhere; an IPv4 range goes in CidrIp, not CidrIpv6, and the other way round"

violation contains make_diag_full("pf-ec2-sg-cidr-valid", "ERROR", name,
	sprintf("Properties.%s.%d.%s", [dir, item.index, key]),
	sprintf("%s '%s' is malformed (%s); EC2 rejects it with \"CIDR block %s is malformed\"", [key, c, _pf_ec2scv_shape_msg(key), c]),
	_pf_ec2scv_fix,
	_pf_ec2scv_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	some dir in {"SecurityGroupIngress", "SecurityGroupEgress"}
	some item in flatten_list(name, sprintf("Properties.%s", [dir]))
	some key in {"CidrIp", "CidrIpv6"}
	c := _pf_lit(name, sprintf("Properties.%s.%d.%s", [dir, item.index, key]))
	is_string(c)
	_pf_ec2scv_malformed(key, c)
}

violation contains make_diag_full("pf-ec2-sg-cidr-valid", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("%s '%s' is malformed (%s); EC2 rejects it with \"CIDR block %s is malformed\"", [key, c, _pf_ec2scv_shape_msg(key), c]),
	_pf_ec2scv_fix,
	_pf_ec2scv_url) if {
	some rtype in {"AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"}
	some name in resources_of_type(rtype)
	some key in {"CidrIp", "CidrIpv6"}
	c := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(c)
	_pf_ec2scv_malformed(key, c)
}
