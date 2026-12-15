package cdk_preflight

import rego.v1

_pf_wafenum_url := "https://docs.aws.amazon.com/waf/latest/APIReference/API_TextTransformation.html"

_pf_wafenum_types := ["AWS::WAFv2::WebACL", "AWS::WAFv2::RuleGroup", "AWS::WAFv2::IPSet", "AWS::WAFv2::RegexPatternSet"]

# TextTransformationType enum of the WAFv2 API model (client-wafv2 3.1189.0, 2026-12-14); test/list-refresh.test.ts keeps it in step.
_pf_wafenum_tt := {
	"BASE64_DECODE",
	"BASE64_DECODE_EXT",
	"CMD_LINE",
	"CMD_LINE_UNIX",
	"CMD_LINE_WIN",
	"COMPRESS_WHITE_SPACE",
	"CSS_DECODE",
	"ESCAPE_SEQ_DECODE",
	"HEX_DECODE",
	"HTML_ENTITY_DECODE",
	"JS_DECODE",
	"JS_DECODE_EXT",
	"LOWERCASE",
	"MD5",
	"NONE",
	"NORMALIZE_PATH",
	"NORMALIZE_PATH_WIN",
	"REMOVE_COMMENTS_CHAR",
	"REMOVE_NULLS",
	"REMOVE_WHITESPACE",
	"REPLACE_COMMENTS",
	"REPLACE_NULLS",
	"SHA256",
	"SQL_HEX_DECODE",
	"TRIM",
	"TRIM_LEFT",
	"TRIM_RIGHT",
	"UPPERCASE",
	"URL_DECODE",
	"URL_DECODE_UNI",
	"UTF8_TO_UNICODE",
}

# The registry schema closes Scope with an enum, but CloudFormation does not stop the stack on it:
# the handler sends the value and the service answers with its enum error (measured 2026-12-14).
violation contains make_diag_full("pf-wafv2-enum", "ERROR", name, "Properties.Scope",
	sprintf("Scope '%s' is not CLOUDFRONT or REGIONAL (the value is case-sensitive); the create call fails with \"Member must satisfy enum value set: [CLOUDFRONT, REGIONAL]\"", [s]),
	"Write Scope as REGIONAL or CLOUDFRONT, in upper case", "https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateWebACL.html") if {
	some t in _pf_wafenum_types
	some name in resources_of_type(t)
	s := _pf_lit(name, "Properties.Scope")
	is_string(s)
	not s in {"CLOUDFRONT", "REGIONAL"}
}

violation contains make_diag_full("pf-wafv2-enum", "ERROR", name, sprintf("%s.%s.TextTransformations[%d].Type", [_pf_waflib_path(i, p), kind, k]),
	sprintf("text transformation type '%s' is not one AWS WAF knows (the value is case-sensitive); the CloudFormation handler fails with \"No enum constant software.amazon.awssdk.services.wafv2.model.TextTransformationType.%s\"", [ty, ty]),
	"Use an upper-case TextTransformationType such as NONE, LOWERCASE or URL_DECODE", _pf_wafenum_url) if {
	some [name, i, p, kind, body] in _pf_waflib_leaves
	some k
	ty := body.TextTransformations[k].Type
	is_string(ty)
	not _pf_wafenum_tt[ty]
}
