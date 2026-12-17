package cdk_preflight

import rego.v1

_pf_cfgrma_err := "the remediation create fails: PutRemediationConfigurations takes 1 to 25 automatic attempts"

violation contains make_diag_full("pf-config-remediation-max-attempts-range", "ERROR", name,
	"Properties.MaximumAutomaticAttempts",
	sprintf("MaximumAutomaticAttempts is %v; %s", [n, _pf_cfgrma_err]),
	"Set MaximumAutomaticAttempts between 1 and 25; for more retries, lengthen RetryAttemptSeconds instead (the window holds at most 25 attempts)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_RemediationConfiguration.html") if {
	some name in resources_of_type("AWS::Config::RemediationConfiguration")
	n := _pf_tonum(_pf_lit(name, "Properties.MaximumAutomaticAttempts"))
	not _pf_cfgrma_ok(n)
}

_pf_cfgrma_ok(n) if {
	n >= 1
	n <= 25
}
