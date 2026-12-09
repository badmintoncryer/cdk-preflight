package cdk_preflight

import rego.v1

# MultiValueAnswer: false は「書かなかった」ことにはならない。CloudFormation は false もそのまま
# ChangeResourceRecordSets に送り、Route 53 は false が書かれたレコードを必ず拒否する（2026-12-09 実測）:
#   SetIdentifier だけ     -> "The MultiRecordAnswer boolean may not be false if present"
#   SetIdentifier なし     -> "Missing field 'SetIdentifier'"（pf-route53-set-identifier-pairing も鳴る）
#   ほかのポリシーと一緒   -> "Expected exactly one of [...] but found more than one"（pf-route53-routing-policy-exclusive も鳴る）
# このルールは false という値そのものを指す。

_pf_r53_mvf_false(rs) if _pf_r53lib_get(rs, "MultiValueAnswer") in {false, "false"}

violation contains make_diag_full("pf-route53-multivalue-false", "ERROR", name,
	"Properties.MultiValueAnswer",
	"MultiValueAnswer is false; CloudFormation sends the false to Route 53, which rejects it (\"The MultiRecordAnswer boolean may not be false if present\")",
	"Remove MultiValueAnswer instead of setting it to false; set it to true only for a multivalue answer record set",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_ResourceRecordSet.html") if {
	some name in resources_of_type("AWS::Route53::RecordSet")
	_pf_r53_mvf_false(_pf_r53lib_props(name))
}

violation contains make_diag_full("pf-route53-multivalue-false", "ERROR", name,
	sprintf("Properties.RecordSets[%d].MultiValueAnswer", [_pf_it.index]),
	"MultiValueAnswer is false; CloudFormation sends the false to Route 53, which rejects it (\"The MultiRecordAnswer boolean may not be false if present\")",
	"Remove MultiValueAnswer instead of setting it to false; set it to true only for a multivalue answer record set",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_ResourceRecordSet.html") if {
	some name in resources_of_type("AWS::Route53::RecordSetGroup")
	some _pf_it in flatten_list(name, "Properties.RecordSets")
	rs := _pf_it.value
	is_object(rs)
	_pf_r53_mvf_false(rs)
}
