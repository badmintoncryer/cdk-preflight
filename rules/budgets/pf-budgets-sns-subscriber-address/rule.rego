package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-budgets-sns-subscriber-address", "ERROR", name,
	path,
	sprintf("The SNS subscriber address '%s' is not an SNS topic ARN; CreateBudget fails with \"SNS address is invalid\"", [a]),
	"Point the subscriber at a topic ARN (arn:aws:sns:<region>:<account>:<topic>), for example with Ref to an AWS::SNS::Topic",
	"https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_budgets_Subscriber.html") if {
	some name in resources_of_type("AWS::Budgets::Budget")
	some i, n in object.get(input.resources[name].properties, "NotificationsWithSubscribers", [])
	some j, _ in object.get(n, "Subscribers", [])
	_pf_lit(name, sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.SubscriptionType", [i, j])) == "SNS"
	path := sprintf("Properties.NotificationsWithSubscribers.%d.Subscribers.%d.Address", [i, j])
	a := _pf_lit(name, path)
	is_string(a)
	not regex.match(`^arn:aws(-[a-z]+)*:sns:`, a)
}
