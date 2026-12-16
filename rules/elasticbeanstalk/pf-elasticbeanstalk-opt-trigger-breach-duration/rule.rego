package cdk_preflight

import rego.v1

# Elastic Beanstalk は aws:autoscaling:trigger の BreachDuration を EvaluationPeriods x Period（分）で作り直し、
# 600 を超えると拒否する（書いた BreachDuration は使われない）。既定は Period 5、EvaluationPeriods 1
# （DescribeConfigurationOptions、2026-12-16 us-east-1 Node.js 22 AL2023 6.12.7）。Period（1-600）と
# EvaluationPeriods の下限は pf-elasticbeanstalk-opt-trigger-range が見るので、ここは Period が範囲内で EvaluationPeriods が 1 以上のときだけ。
# EvaluationPeriods 601 以上は Period 1 でも積が 600 を超えるのでここで鳴る（AWS は EvaluationPeriods の上限 600 として拒否する、同日実測）。

_pf_eb_opt_trigger_breach_duration_url := "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html"

_pf_eb_opt_trigger_breach_duration_period(rn) := n if {
	vs := _pf_eblib_vals(rn, "aws:autoscaling:trigger|Period")
	count(vs) == 1
	n := _pf_eblib_num(vs[0])
}

_pf_eb_opt_trigger_breach_duration_period(rn) := 5 if {
	count(_pf_eblib_vals(rn, "aws:autoscaling:trigger|Period")) == 0
	_pf_eblib_clean(rn)
	_pf_eblib_standalone(rn)
}

violation contains make_diag_full("pf-elasticbeanstalk-opt-trigger-breach-duration", "ERROR", o.rn,
	sprintf("Properties.OptionSettings.%d.Value", [o.i]),
	sprintf("EvaluationPeriods %v x Period %v gives a breach duration of %v minutes (Period defaults to 5 when not set); Elastic Beanstalk derives BreachDuration from the two and rejects anything above 600", [ev, p, ev * p]),
	"Lower EvaluationPeriods or Period so that their product is 600 or less; setting BreachDuration itself does not help, because Elastic Beanstalk recomputes it", _pf_eb_opt_trigger_breach_duration_url) if {
	o := _pf_eblib_opt[_]
	o.k == "aws:autoscaling:trigger|EvaluationPeriods"
	count(_pf_eblib_vals(o.rn, o.k)) == 1
	ev := _pf_eblib_num(o.s)
	p := _pf_eb_opt_trigger_breach_duration_period(o.rn)
	ev >= 1
	p >= 1
	p <= 600
	ev * p > 600
}
