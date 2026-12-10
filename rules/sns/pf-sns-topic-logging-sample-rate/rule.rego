package cdk_preflight

import rego.v1

# DeliveryStatusLogging SuccessFeedbackSampleRate becomes the topic attribute
# <Protocol>SuccessFeedbackSampleRate, which SNS accepts only as an integer from 0 to
# 100 ("value provided is not an integer between 0-100"). Measured 2026-12-09 with
# CreateTopic: 101, -1 and 50.5 are rejected, 100 is accepted.
_pf_snsls_bad(v) if {
	is_string(v)
	not regex.match(`^[0-9]+$`, v)
}

_pf_snsls_bad(v) if {
	is_string(v)
	regex.match(`^[0-9]+$`, v)
	_pf_tonum(v) > 100
}

_pf_snsls_bad(v) if {
	is_number(v)
	not v == floor(v)
}

_pf_snsls_bad(v) if {
	is_number(v)
	not v >= 0
}

_pf_snsls_bad(v) if {
	is_number(v)
	v > 100
}

violation contains make_diag_full("pf-sns-topic-logging-sample-rate", "ERROR", name,
	sprintf("Properties.DeliveryStatusLogging.%d.SuccessFeedbackSampleRate", [it.index]),
	sprintf("SuccessFeedbackSampleRate '%v' is not an integer from 0 to 100; CreateTopic fails with \"Invalid parameter: Attributes Reason: <Protocol>SuccessFeedbackSampleRate: %v value provided is not an integer between 0-100\"", [v, v]),
	"Set SuccessFeedbackSampleRate to a whole percentage from 0 to 100",
	"https://docs.aws.amazon.com/sns/latest/dg/sns-topic-attributes.html") if {
	some name in resources_of_type("AWS::SNS::Topic")
	some it in flatten_list(name, "Properties.DeliveryStatusLogging")
	v := _pf_lit(name, sprintf("Properties.DeliveryStatusLogging.%d.SuccessFeedbackSampleRate", [it.index]))
	_pf_snsls_bad(v)
}
