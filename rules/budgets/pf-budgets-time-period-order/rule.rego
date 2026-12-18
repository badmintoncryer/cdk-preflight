package cdk_preflight

import rego.v1

_pf_budtp_iso(v) if regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`, v)

# Both ends in the same readable form: ISO 8601 UTC to the second (compared as text) or epoch seconds.
_pf_budtp_not_after(s, e) if {
	_pf_budtp_iso(s)
	_pf_budtp_iso(e)
	e <= s
}

_pf_budtp_not_after(s, e) if {
	regex.match(`^[0-9]+$`, s)
	regex.match(`^[0-9]+$`, e)
	_pf_tonum(e) <= _pf_tonum(s)
}

violation contains make_diag_full("pf-budgets-time-period-order", "ERROR", name,
	"Properties.Budget.TimePeriod.End",
	sprintf("TimePeriod.End '%s' is not after TimePeriod.Start '%s'; CreateBudget fails with \"end time has to be after start time\"", [e, s]),
	"Set TimePeriod.End to a time after TimePeriod.Start",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_TimePeriod.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	s := _pf_lit(name, "Properties.Budget.TimePeriod.Start")
	e := _pf_lit(name, "Properties.Budget.TimePeriod.End")
	is_string(s)
	is_string(e)
	_pf_budtp_not_after(s, e)
}
