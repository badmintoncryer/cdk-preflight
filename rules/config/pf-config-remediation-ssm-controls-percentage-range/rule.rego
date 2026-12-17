package cdk_preflight

import rego.v1

_pf_cfgrsp_err := "the remediation create fails: PutRemediationConfigurations takes SSM control percentages from 1 to 100"

violation contains make_diag_full("pf-config-remediation-ssm-controls-percentage-range", "ERROR", name,
	sprintf("Properties.ExecutionControls.SsmControls.%s", [k]),
	sprintf("ExecutionControls.SsmControls.%s is %v; %s", [k, n, _pf_cfgrsp_err]),
	"Set ConcurrentExecutionRatePercentage and ErrorPercentage between 1 and 100; leave a key out to take the default (10)",
	"https://docs.aws.amazon.com/config/latest/APIReference/API_SsmControls.html") if {
	some name in resources_of_type("AWS::Config::RemediationConfiguration")
	some k in ["ConcurrentExecutionRatePercentage", "ErrorPercentage"]
	n := _pf_tonum(_pf_lit(name, sprintf("Properties.ExecutionControls.SsmControls.%s", [k])))
	not _pf_cfgrsp_ok(n)
}

_pf_cfgrsp_ok(n) if {
	n >= 1
	n <= 100
}
