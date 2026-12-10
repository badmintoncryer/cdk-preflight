package cdk_preflight

import rego.v1

# ProvisionedConcurrentExecutions は 1 以上（API の最小値。CloudFormation のスキーマには最小値が無い）。
_pf_lpcm_fix := "Set ProvisionedConcurrentExecutions to 1 or more, or drop ProvisionedConcurrencyConfig"

_pf_lpcm_url := "https://docs.aws.amazon.com/lambda/latest/api/API_PutProvisionedConcurrencyConfig.html"

violation contains make_diag_full("pf-lambda-provisioned-concurrency-min", "ERROR", id,
	"Properties.ProvisionedConcurrencyConfig.ProvisionedConcurrentExecutions",
	sprintf("ProvisionedConcurrentExecutions %v is below the minimum of 1", [n]),
	_pf_lpcm_fix, _pf_lpcm_url) if {
	some [id, _, n] in _pf_lam_pc
	n < 1
}
