package cdk_preflight

import rego.v1

# OriginGroups は CloudFormation でも API と同じ { Quantity, Items } で書き、CloudFormation は Quantity をそのまま送る。
# FailoverCriteria.StatusCodes の Quantity が Items の数と違うとデプロイは InconsistentQuantities で落ちる
# （2026-12-10 実測）。Members.Quantity の食い違い（2 件に 3）は API 直叩きでは断られるが、CloudFormation では
# CREATE_COMPLETE になった（ハンドラーが数え直す。2026-12-10 実測）ので見ない。外側の OriginGroups.Quantity の
# 食い違いは API も受ける（1 件に 0 と 2 で作成された。実測）ので見ない。
_pf_cf_origin_group_quantity_match_fix := "Set StatusCodes.Quantity to the number of status codes in StatusCodes.Items (CloudFormation sends the number as written and does not count them)"

_pf_cf_origin_group_quantity_match_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-cloudfront-distribution-origingroup.html"

violation contains make_diag_full("pf-cloudfront-origin-group-quantity-match", "ERROR", name, sprintf("%s.FailoverCriteria.StatusCodes.Quantity", [g.path]),
	sprintf("StatusCodes.Quantity is %v but StatusCodes.Items has %d entries", [q, count(items)]),
	_pf_cf_origin_group_quantity_match_fix, _pf_cf_origin_group_quantity_match_url) if {
	some name in resources_of_type("AWS::CloudFront::Distribution")
	some g in _pf_cflib_origin_groups(name)
	is_object(g.value)
	fc := object.get(g.value, "FailoverCriteria", null)
	is_object(fc)
	sc := object.get(fc, "StatusCodes", null)
	is_object(sc)
	q := _pf_onum(sc, "Quantity")
	items := object.get(sc, "Items", null)
	_pf_countable_items(items)
	q != count(items)
}
