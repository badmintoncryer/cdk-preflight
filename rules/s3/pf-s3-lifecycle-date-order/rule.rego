package cdk_preflight

import rego.v1

# The date-form analogue of the ExpirationInDays <= TransitionInDays branch of
# pf-s3-lifecycle-days-order: S3 wants ExpirationDate strictly later than every
# TransitionDate of the same rule (singular Transition and Transitions[]). Noncurrent
# actions have no date form (NoncurrentDays only), so they are out of scope.
#
# This engine has no time.parse_rfc3339_ns. S3 accepts lifecycle dates only at midnight
# UTC (pf-s3-lifecycle-date-midnight-utc), so the rule reads only values in the two
# midnight shapes that rule accepts and compares their YYYY-MM-DD prefix as strings.
# Any other shape, a reference or an intrinsic is not a string of that shape and skips.

_pf_s3ldo_fix := "Set ExpirationDate to a day after every TransitionDate in the rule"

_pf_s3ldo_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-rule.html"

# YYYY-MM-DD of a midnight-UTC lifecycle date; undefined for anything else.
_pf_s3ldo_day(v) := substring(v, 0, 10) if {
	is_string(v)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00(\.000)?Z$`, v)
}

# Every [StorageClass, TransitionDate] of the rule, from Transitions[] and from the
# singular Transition.
_pf_s3ldo_tlist(rv) := tl if {
	tl := _pf_oval(rv, "Transitions")
	is_array(tl)
} else := []

_pf_s3ldo_tone(rv) := [t] if {
	t := _pf_oval(rv, "Transition")
} else := []

_pf_s3ldo_tdates(rv) := {[sc, d] |
	some t in array.concat(_pf_s3ldo_tlist(rv), _pf_s3ldo_tone(rv))
	is_object(t)
	d := _pf_oval(t, "TransitionDate")
	sc := _pf_s3ldo_sc(t)
}

_pf_s3ldo_sc(t) := t.StorageClass if is_string(t.StorageClass)

else := "(unknown)"

violation contains make_diag_full("pf-s3-lifecycle-date-order", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ExpirationDate", [r.index]),
	sprintf("ExpirationDate (%v) must be later than the TransitionDate (%v) of the transition to %v; S3 rejects lifecycle rules that expire objects on or before the day they transition", [e, d, td[0]]),
	_pf_s3ldo_fix, _pf_s3ldo_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_static_list(name, "Properties.LifecycleConfiguration.Rules")
	some r in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(r.value)
	e := _pf_oval(r.value, "ExpirationDate")
	ed := _pf_s3ldo_day(e)
	some td in _pf_s3ldo_tdates(r.value)
	d := td[1]
	dd := _pf_s3ldo_day(d)
	ed <= dd
}
