package cdk_preflight

import rego.v1

_pf_cfgrrs_err := "the remediation create fails: PutRemediationConfigurations takes 1 to 2678000 retry seconds (31 days)"

violation contains make_diag_full("pf-config-remediation-retry-seconds-range", "ERROR", name,
	"Properties.RetryAttemptSeconds",
	sprintf("RetryAttemptSeconds is %v; %s", [n, _pf_cfgrrs_err]),
	"Set RetryAttemptSeconds between 1 and 2678000 (31 days)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_RemediationConfiguration.html") if {
	some name in resources_of_type("AWS::Config::RemediationConfiguration")
	n := _pf_tonum(_pf_lit(name, "Properties.RetryAttemptSeconds"))
	not _pf_cfgrrs_ok(n)
}

_pf_cfgrrs_ok(n) if {
	n >= 1
	n <= 2678000
}
