package cdk_preflight

import rego.v1

_pf_mc_q_reserved_needs_plan_url := "https://docs.aws.amazon.com/mediaconvert/latest/apireference/queues.html"

# RESERVED のキューは CreateQueue に ReservationPlanSettings が要るが、AWS::MediaConvert::Queue にはその項目が無い。
violation contains make_diag_full("pf-mediaconvert-q-reserved-needs-plan", "ERROR", rn, "Properties.PricingPlan",
	"Queue PricingPlan is RESERVED; a reserved queue needs reservation plan settings, which AWS::MediaConvert::Queue cannot pass",
	"Use PricingPlan ON_DEMAND (or leave it out). A reserved queue is a 12-month commitment that you buy in the MediaConvert console or with the CreateQueue API and its ReservationPlanSettings; CloudFormation cannot create one",
	_pf_mc_q_reserved_needs_plan_url) if {
	some rn in resources_of_type("AWS::MediaConvert::Queue")
	_pf_lit(rn, "Properties.PricingPlan") == "RESERVED"
}
