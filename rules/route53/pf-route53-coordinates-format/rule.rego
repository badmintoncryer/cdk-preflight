package cdk_preflight

import rego.v1

# GeoProximityLocation.Coordinates の Latitude / Longitude は文字列で、Route 53 の API が XML スキーマの pattern で縛る
# （2026-12-09 実測の拒否文にそのまま出る）:
#   Latitude  [-+]?(90|[0-8]{0,1}[0-9](\.[0-9]{0,2})?)
#   Longitude [-+]?(180|(1[0-7][0-9]|[0-9]{1,2})(\.[0-9]{0,2})?)
# つまり小数は 2 桁まで、先頭の 0 埋め・指数表記・".5" は不可、境界の 90 / 180 は小数点なし。
# 範囲外の数（|lat| > 90、|lon| > 180）は pf-route53-coordinates-*-range が言うので、ここでは範囲内の値だけを見る。
# 正規表現はエンジン（Rust）で通る形に書き直したもの（先読みなし、ASCII の範囲だけ）。

_pf_r53_cfmt_lat := `^[-+]?(90|[0-8]?[0-9](\.[0-9]{0,2})?)$`

_pf_r53_cfmt_lon := `^[-+]?(180|(1[0-7][0-9]|[0-9]{1,2})(\.[0-9]{0,2})?)$`

_pf_r53_cfmt_bad(c, "Latitude") := v if {
	v := object.get(c, "Latitude", null)
	is_string(v)
	not regex.match(_pf_r53_cfmt_lat, v)
	not _pf_r53_cfmt_out_of_range(v, 90)
}

_pf_r53_cfmt_bad(c, "Longitude") := v if {
	v := object.get(c, "Longitude", null)
	is_string(v)
	not regex.match(_pf_r53_cfmt_lon, v)
	not _pf_r53_cfmt_out_of_range(v, 180)
}

_pf_r53_cfmt_out_of_range(v, limit) if abs(_pf_tonum(v)) > limit

_pf_r53_cfmt_coords(rs) := c if {
	g := _pf_r53lib_get(rs, "GeoProximityLocation")
	is_object(g)
	c := object.get(g, "Coordinates", null)
	is_object(c)
}

violation contains make_diag_full("pf-route53-coordinates-format", "ERROR", name,
	sprintf("Properties.GeoProximityLocation.Coordinates.%s", [k]),
	sprintf("%s '%s' is not in the form Route 53 accepts: a plain decimal with at most two fractional digits (no leading zeros or exponent; 90 and 180 without decimals)", [k, v]),
	"Round the coordinate to two decimal places and write it as a plain decimal such as \"47.61\" or \"-122.33\"",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_Coordinates.html") if {
	some name in resources_of_type("AWS::Route53::RecordSet")
	c := _pf_r53_cfmt_coords(_pf_r53lib_props(name))
	some k in ["Latitude", "Longitude"]
	v := _pf_r53_cfmt_bad(c, k)
}

violation contains make_diag_full("pf-route53-coordinates-format", "ERROR", name,
	sprintf("Properties.RecordSets[%d].GeoProximityLocation.Coordinates.%s", [_pf_it.index, k]),
	sprintf("%s '%s' is not in the form Route 53 accepts: a plain decimal with at most two fractional digits (no leading zeros or exponent; 90 and 180 without decimals)", [k, v]),
	"Round the coordinate to two decimal places and write it as a plain decimal such as \"47.61\" or \"-122.33\"",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_Coordinates.html") if {
	some name in resources_of_type("AWS::Route53::RecordSetGroup")
	some _pf_it in flatten_list(name, "Properties.RecordSets")
	rs := _pf_it.value
	is_object(rs)
	c := _pf_r53_cfmt_coords(rs)
	some k in ["Latitude", "Longitude"]
	v := _pf_r53_cfmt_bad(c, k)
}
