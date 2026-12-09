package cdk_preflight

import rego.v1

# レコードの Name は、置き先のホストゾーンの名前そのもの（apex）かその下でなければならない。
# ゾーンの外の名前は ChangeResourceRecordSets が "RRSet with DNS name ... is not permitted in zone ..." で拒否する
# （2026-12-09 実測）。ゾーンは同じテンプレートの AWS::Route53::HostedZone を指す HostedZoneId（Ref / GetAtt）か、
# 文字列の HostedZoneName で決まる。名前はどちらも文字列リテラルのときだけ比べる（参照・組み込み関数は降りる）。

# ゾーン名の集合（HostedZoneId と HostedZoneName を同時に書くと CloudFormation が別に止めるが、集合なら
# 2 つあっても 1 つの値に潰れて落ちることはない）。
_pf_r53_nout_zones(p) := {_pf_r53lib_norm(zn) |
	z := _pf_r53lib_own_zone(p)
	zn := _pf_lit(z, "Properties.Name")
	is_string(zn)
} | {_pf_r53lib_norm(zn) |
	zn := _pf_r53lib_str(p, "HostedZoneName")
}

violation contains make_diag_full("pf-route53-record-name-outside-zone", "ERROR", name,
	"Properties.Name",
	sprintf("Record name '%s' is not within the hosted zone '%s'; Route 53 rejects it (\"is not permitted in zone\")", [rn, zn]),
	"Name the record after the zone (the apex) or a subdomain of it, or put it in the hosted zone that owns that name",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html") if {
	some name in resources_of_type("AWS::Route53::RecordSet")
	p := _pf_r53lib_props(name)
	some zn in _pf_r53_nout_zones(p)
	rn := _pf_r53lib_name(p)
	not _pf_r53lib_within(rn, zn)
}

violation contains make_diag_full("pf-route53-record-name-outside-zone", "ERROR", name,
	sprintf("Properties.RecordSets[%d].Name", [_pf_it.index]),
	sprintf("Record name '%s' is not within the hosted zone '%s'; Route 53 rejects it (\"is not permitted in zone\")", [rn, zn]),
	"Name the record after the zone (the apex) or a subdomain of it, or put it in the hosted zone that owns that name",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html") if {
	some name in resources_of_type("AWS::Route53::RecordSetGroup")
	p := _pf_r53lib_props(name)
	some zn in _pf_r53_nout_zones(p)
	some _pf_it in flatten_list(name, "Properties.RecordSets")
	rs := _pf_it.value
	is_object(rs)
	rn := _pf_r53lib_name(rs)
	not _pf_r53lib_within(rn, zn)
}
