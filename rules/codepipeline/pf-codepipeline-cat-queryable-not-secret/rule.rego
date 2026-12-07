package cdk_preflight

import rego.v1

# A queryable configuration property is polled by the job worker, so it must be
# required and must not be a secret. One service check covers both halves.
violation contains make_diag_full("pf-codepipeline-cat-queryable-not-secret", "ERROR", name,
	sprintf("Properties.ConfigurationProperties.%v", [i]),
	sprintf("configuration property '%v' is Queryable with Secret %v and Required %v; CreateCustomActionType fails with \"Invalid queryable property '%v'. Queryable configuration properties must be required and non-secret.\"", [pn, secret, required, pn]),
	"Set Secret to false and Required to true on the queryable property",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ActionConfigurationProperty.html") if {
	some name in resources_of_type("AWS::CodePipeline::CustomActionType")
	some i, p in object.get(_pf_cplib_props(name), "ConfigurationProperties", [])
	_pf_cplib_plain(p)
	_pf_oval(p, "Queryable") == true
	secret := _pf_oval(p, "Secret")
	required := _pf_oval(p, "Required")
	not _pf_cpcqns_maybe_ok(secret, required)
	pn := _pf_oval(p, "Name")
}

# Valid only with Secret false and Required true. A value known only at deploy time (a parameter
# without a default) may be the valid one, so the rule fires only when a known value is already wrong.
_pf_cpcqns_maybe_ok(secret, required) if {
	_pf_cpcqns_is_or_unknown(secret, false)
	_pf_cpcqns_is_or_unknown(required, true)
}

_pf_cpcqns_is_or_unknown(v, want) if v == want

_pf_cpcqns_is_or_unknown(v, _) if _pf_marker(v)
