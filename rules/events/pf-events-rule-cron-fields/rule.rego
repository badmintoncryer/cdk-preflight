package cdk_preflight

import rego.v1

# The engine's E3027 already covers rate() and the cron() basics for
# AWS::Events::Rule, but two holes were measured on 2026-09-07 via
# events:PutRule in us-east-1 and confirmed to pass the bare engine: a '#'
# outside day-of-week, and a numeric field outside its range. Both give
# "Parameter ScheduleExpression is not valid." The year field is NOT checked
# here: cron(0 20 * * ? 2500) deploys, so the documented 1970-2199 range is
# not enforced (BROKEN-EXPECTATION).
_pf_evcron_url := "https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-rule-schedule.html"

_pf_evcron_fields(name) := f if {
	e := resolve(name, "Properties.ScheduleExpression")
	is_string(e)
	startswith(lower(e), "cron(")
	endswith(e, ")")
	f := split(substring(e, 5, count(e) - 6), " ")
	count(f) == 6
	every x in f {
		count(x) > 0
	}
}

_pf_evcron_ranges := {0: [0, 59], 1: [0, 23], 2: [1, 31], 3: [1, 12], 4: [1, 7]}

_pf_evcron_in_range(v, r) if {
	v >= r[0]
	v <= r[1]
}

violation contains make_diag_full("pf-events-rule-cron-fields", "ERROR", name,
	"Properties.ScheduleExpression",
	sprintf("'#' selects the nth weekday and only belongs in the day-of-week field, but it appears in field %d ('%s'); PutRule fails with \"Parameter ScheduleExpression is not valid\"", [i + 1, f[i]]),
	"Move the # expression into the day-of-week field",
	_pf_evcron_url) if {
	some name in resources_of_type("AWS::Events::Rule")
	f := _pf_evcron_fields(name)
	some i in [0, 1, 2, 3, 5]
	contains(f[i], "#")
}

violation contains make_diag_full("pf-events-rule-cron-fields", "ERROR", name,
	"Properties.ScheduleExpression",
	sprintf("cron() field %d is '%s', outside the allowed %d-%d; PutRule fails with \"Parameter ScheduleExpression is not valid\"", [i + 1, f[i], r[0], r[1]]),
	"Use a value inside the field's range",
	_pf_evcron_url) if {
	some name in resources_of_type("AWS::Events::Rule")
	f := _pf_evcron_fields(name)
	some i, r in _pf_evcron_ranges
	v := _pf_tonum(f[i])
	not _pf_evcron_in_range(v, r)
}

# Day-of-month and day-of-week cannot both be '?': one of them must say which
# days. Measured 2026-12-09, events:PutRule, us-east-1: cron(0 20 ? * ? *) ->
# "Parameter ScheduleExpression is not valid." (one '?' with the other '*' is
# the normal form and deploys).
violation contains make_diag_full("pf-events-rule-cron-fields", "ERROR", name,
	"Properties.ScheduleExpression",
	"cron() has '?' in both day-of-month and day-of-week; one of them must name the days, and PutRule fails with \"Parameter ScheduleExpression is not valid\"",
	"Put '*' (or the days) in one of the two day fields and keep '?' in the other",
	_pf_evcron_url) if {
	some name in resources_of_type("AWS::Events::Rule")
	f := _pf_evcron_fields(name)
	f[2] == "?"
	f[4] == "?"
}

# The '#' in day-of-week picks the nth weekday of the month, and a month has at
# most five of each. Measured 2026-12-09, events:PutRule, us-east-1:
# cron(0 0 ? * 2#6 *) -> "Parameter ScheduleExpression is not valid.", while
# 2#5 deploys. (The weekday before the '#' is not range-checked by the service:
# 8#1 is accepted, so it is not reported.)
violation contains make_diag_full("pf-events-rule-cron-fields", "ERROR", name,
	"Properties.ScheduleExpression",
	sprintf("cron() day-of-week '%s' asks for occurrence %d of a weekday, but a month has at most 5; PutRule fails with \"Parameter ScheduleExpression is not valid\"", [f[4], n]),
	"Use an occurrence from 1 to 5 after the '#', or L for the last one",
	_pf_evcron_url) if {
	some name in resources_of_type("AWS::Events::Rule")
	f := _pf_evcron_fields(name)
	parts := split(f[4], "#")
	count(parts) == 2
	n := _pf_tonum(parts[1])
	not _pf_evcron_in_range(n, [1, 5])
}
