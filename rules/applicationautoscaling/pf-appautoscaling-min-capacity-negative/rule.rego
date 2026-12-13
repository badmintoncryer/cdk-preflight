package cdk_preflight

import rego.v1

# A capacity is a count of tasks, replicas or capacity units; no namespace takes
# a negative one. The registry schema types MinCapacity as a plain integer and
# the bundled engine passes -1 clean, while RegisterScalableTarget and
# PutScheduledAction reject it: "Minimum capacity cannot be less than 0" on the
# namespaces that scale to zero (ECS, measured), "... less than 1" on the rest
# (pf-appautoscaling-min-capacity-zero-namespace reports those as well).
violation contains make_diag_full("pf-appautoscaling-min-capacity-negative", "ERROR", name,
	"Properties.MinCapacity",
	sprintf("MinCapacity %v is negative; RegisterScalableTarget fails with \"Minimum capacity cannot be less than 0\"", [mn]),
	"Set MinCapacity to 0 or more (1 or more for cassandra, comprehend, dynamodb, elasticache, kafka and neptune)",
	"https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html") if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalableTarget")
	mn := _pf_num(name, "Properties.MinCapacity")
	mn < 0
}

violation contains make_diag_full("pf-appautoscaling-min-capacity-negative", "ERROR", name,
	sprintf("Properties.ScheduledActions.%d.ScalableTargetAction.MinCapacity", [item.index]),
	sprintf("ScalableTargetAction.MinCapacity %v is negative; PutScheduledAction fails with \"Minimum capacity cannot be less than 0\"", [mn]),
	"Set the scheduled MinCapacity to 0 or more (1 or more for cassandra, comprehend, dynamodb, elasticache, kafka and neptune)",
	"https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScheduledAction.html") if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalableTarget")
	some item in flatten_list(name, "Properties.ScheduledActions")
	mn := _pf_num(name, sprintf("Properties.ScheduledActions.%d.ScalableTargetAction.MinCapacity", [item.index]))
	mn < 0
}
