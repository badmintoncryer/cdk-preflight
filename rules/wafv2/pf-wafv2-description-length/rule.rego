package cdk_preflight

import rego.v1

_pf_wafdesc_url := "https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateWebACL.html"

_pf_wafdesc_types := ["AWS::WAFv2::WebACL", "AWS::WAFv2::RuleGroup", "AWS::WAFv2::IPSet", "AWS::WAFv2::RegexPatternSet"]

# The registry schema's Description pattern ends in [...]{1,256} after an unbounded [...]+,
# so it caps nothing; the service caps the string at 256 characters.
violation contains make_diag_full("pf-wafv2-description-length", "ERROR", name, "Properties.Description",
	sprintf("Description is %d characters; AWS WAF allows at most 256 and the create call fails with \"Member must have length less than or equal to 256\"", [count(d)]),
	"Shorten Description to 256 characters or fewer", _pf_wafdesc_url) if {
	some t in _pf_wafdesc_types
	some name in resources_of_type(t)
	d := _pf_lit(name, "Properties.Description")
	is_string(d)
	count(d) > 256
}
