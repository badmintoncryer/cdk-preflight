package cdk_preflight

import rego.v1

# ThresholdType の省略は PERCENTAGE（2026-12-18 us-east-1 実測: 省略と PERCENTAGE は重複扱い、ABSOLUTE_VALUE とは別）
_pf_budnd_tt(name, i) := t if {
	t := _pf_lit(name, sprintf("Properties.NotificationsWithSubscribers.%d.Notification.ThresholdType", [i]))
} else := "PERCENTAGE" if {
	not _pf_raw_present(name, sprintf("Properties.NotificationsWithSubscribers.%d.Notification.ThresholdType", [i]))
}

_pf_budnd_key(name, i) := [nt, op, thr, tt] if {
	p := sprintf("Properties.NotificationsWithSubscribers.%d.Notification", [i])
	nt := _pf_lit(name, sprintf("%s.NotificationType", [p]))
	op := _pf_lit(name, sprintf("%s.ComparisonOperator", [p]))
	thr := _pf_tonum(_pf_lit(name, sprintf("%s.Threshold", [p])))
	tt := _pf_budnd_tt(name, i)
}

violation contains make_diag_full("pf-budgets-notification-duplicate", "ERROR", name,
	sprintf("Properties.NotificationsWithSubscribers.%d.Notification", [j]),
	sprintf("Notifications %d and %d are both %s %s %v (%s); CreateBudget fails with \"the notification already exists\"", [i, j, k[0], k[1], k[2], k[3]]),
	"Remove the second notification, or give it another threshold, operator or type; put all its subscribers on the first",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Notification.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, _ in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	some j, _ in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	i < j
	k := _pf_budnd_key(name, i)
	k == _pf_budnd_key(name, j)
}
