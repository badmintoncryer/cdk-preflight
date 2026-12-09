package cdk_preflight

import rego.v1

# An alarm with EvaluationWindow.WallClockWindow evaluates on calendar
# boundaries, so its period must be 1 minute, 5 minutes, 1 hour, 1 day or 1
# week; PutMetricAlarm rejects any other ("Wall Clock evaluation period must be
# 1 minute, 5 minutes, 1 hour, 1 day or 1 week."), whether the period is the
# alarm's Period or a MetricStat's Period.
_pf_cwwallclock_periods := {60, 300, 3600, 86400, 604800}

_pf_cwwallclock_on(name) if {
	w := resolve(name, "Properties.EvaluationWindow.WallClockWindow")
	is_object(w)
}

_pf_cwwallclock_fix := "Use a Period of 60, 300, 3600, 86400 or 604800 seconds, or drop the WallClockWindow"

_pf_cwwallclock_url := "https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html"

violation contains make_diag_full("pf-cloudwatch-alarm-wall-clock-period", "ERROR", name, "Properties.Period",
	sprintf("Period %v with a WallClockWindow is not 1 minute, 5 minutes, 1 hour, 1 day or 1 week; PutMetricAlarm rejects it", [p]),
	_pf_cwwallclock_fix, _pf_cwwallclock_url) if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	_pf_cwwallclock_on(name)
	p := _pf_tonum(_pf_lit(name, "Properties.Period"))
	not p in _pf_cwwallclock_periods
}

violation contains make_diag_full("pf-cloudwatch-alarm-wall-clock-period", "ERROR", name, path,
	sprintf("Metrics[%d].MetricStat.Period %v with a WallClockWindow is not 1 minute, 5 minutes, 1 hour, 1 day or 1 week; PutMetricAlarm rejects it", [it.index, p]),
	_pf_cwwallclock_fix, _pf_cwwallclock_url) if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	_pf_cwwallclock_on(name)
	some it in flatten_list(name, "Properties.Metrics")
	path := sprintf("Properties.Metrics.%d.MetricStat.Period", [it.index])
	p := _pf_tonum(_pf_lit(name, path))
	not p in _pf_cwwallclock_periods
}
