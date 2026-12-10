package cdk_preflight

import rego.v1

# SnapStart で版を発行する関数には Provisioned Concurrency を付けられない（PutProvisionedConcurrencyConfig が
# ResourceConflictException で断る）。版とエイリアスのどちらの ProvisionedConcurrencyConfig も同じ API に行く。
_pf_lsnp_fix := "Drop ProvisionedConcurrencyConfig, or set SnapStart.ApplyOn to None"

_pf_lsnp_url := "https://docs.aws.amazon.com/lambda/latest/dg/snapstart.html"

violation contains make_diag_full("pf-lambda-snapstart-no-provisioned-concurrency", "ERROR", id,
	"Properties.ProvisionedConcurrencyConfig",
	"provisioned concurrency on a SnapStart function; Lambda rejects it with \"Provisioned Concurrency is not supported for SnapStart enabled functions\"",
	_pf_lsnp_fix, _pf_lsnp_url) if {
	some fname in _pf_lam_fn
	_pf_lit(fname, "Properties.SnapStart.ApplyOn") == "PublishedVersions"
	some [id, fnref, _] in _pf_lam_pc
	_pf_lam_ref(fnref) == fname
}
