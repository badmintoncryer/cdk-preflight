package cdk_preflight

import rego.v1

# PutScheduledAction documents ScheduledActionName as 1-256 characters, but the
# service stores the action under "<account id>-<uuid>-<name>-<uuid>" and checks
# that internal name against 300 characters (the error quotes it: "Value
# '502761806921-4c94d3aa-...-<name>-61803c1a-...' at 'name' failed to satisfy
# constraint: Member must have length less than or equal to 300"). The account id
# is always 12 digits and each uuid 36 characters, so the frame is a fixed 87 and
# the name itself may be at most 213 characters (measured 2026-12-13: 213
# accepted, 214 rejected). Not a quota; nothing raises it.
_pf_aassanl_max := 213

violation contains make_diag_full("pf-appautoscaling-scheduled-action-name-length", "ERROR", name,
	sprintf("Properties.ScheduledActions.%d.ScheduledActionName", [item.index]),
	sprintf("ScheduledActionName is %d characters; Application Auto Scaling stores it inside an internal name capped at 300 characters, which leaves %d for the name (not the documented 256), so PutScheduledAction fails with \"Member must have length less than or equal to 300\"", [count(n), _pf_aassanl_max]),
	"Shorten the scheduled action name to 213 characters or fewer; the 87-character frame the service adds (account id and two UUIDs) cannot be changed",
	"https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScheduledAction.html") if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalableTarget")
	some item in flatten_list(name, "Properties.ScheduledActions")
	sched := item.value
	is_object(sched)
	n := object.get(sched, "ScheduledActionName", null)
	is_string(n)
	count(n) > _pf_aassanl_max
}
