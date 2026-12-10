package cdk_preflight

import rego.v1

_pf_ssmptg_url := "https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_Tag.html"

_pf_ssmptg_fix := "Shorten the tag: keys are at most 128 characters and values at most 256"

# AWS::SSM::Parameter.Tags is a { key: value } map; the registry schema bounds neither length.
_pf_ssmptg_tags(name) := t if {
	t := resolve(name, "Properties.Tags")
	is_object(t)
}

violation contains make_diag_full("pf-ssm-parameter-tags", "ERROR", name,
	"Properties.Tags",
	sprintf("tag key '%s' is %d characters; PutParameter fails with \"Member must have length less than or equal to 128\"", [k, count(k)]),
	_pf_ssmptg_fix, _pf_ssmptg_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	tags := _pf_ssmptg_tags(name)
	some k in object.keys(tags)
	count(k) > 128
}

# A Ref or GetAtt resolves to a logical id (at most 255 characters), so only a literal can exceed 256.
violation contains make_diag_full("pf-ssm-parameter-tags", "ERROR", name,
	"Properties.Tags",
	sprintf("the value of tag '%s' is %d characters; PutParameter fails with \"Member must have length less than or equal to 256\"", [k, count(v)]),
	_pf_ssmptg_fix, _pf_ssmptg_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	tags := _pf_ssmptg_tags(name)
	some k in object.keys(tags)
	v := tags[k]
	is_string(v)
	count(v) > 256
}
