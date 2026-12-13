package cdk_preflight

import rego.v1

# ServiceNamespace and ScalableDimension are closed, case-sensitive enums in the
# Application Auto Scaling API model. The registry schema types both as plain
# strings and the bundled engine passes "DynamoDB" and
# "dynamodb:table:readCapacityUnits" clean, while RegisterScalableTarget rejects
# them with "Member must satisfy enum value set". The sets track the API model
# (test/list-refresh.test.ts).
_pf_aasten_namespaces := {
	"appstream", "cassandra", "comprehend", "custom-resource", "dynamodb",
	"ec2", "ecs", "elasticache", "elasticmapreduce", "kafka", "lambda",
	"neptune", "rds", "sagemaker", "workspaces",
}

_pf_aasten_dimensions := {
	"appstream:fleet:DesiredCapacity",
	"cassandra:table:ReadCapacityUnits",
	"cassandra:table:WriteCapacityUnits",
	"comprehend:document-classifier-endpoint:DesiredInferenceUnits",
	"comprehend:entity-recognizer-endpoint:DesiredInferenceUnits",
	"custom-resource:ResourceType:Property",
	"dynamodb:index:ReadCapacityUnits",
	"dynamodb:index:WriteCapacityUnits",
	"dynamodb:table:ReadCapacityUnits",
	"dynamodb:table:WriteCapacityUnits",
	"ec2:spot-fleet-request:TargetCapacity",
	"ecs:service:DesiredCount",
	"elasticache:cache-cluster:Nodes",
	"elasticache:replication-group:NodeGroups",
	"elasticache:replication-group:Replicas",
	"elasticmapreduce:instancegroup:InstanceCount",
	"kafka:broker-storage:VolumeSize",
	"lambda:function:ProvisionedConcurrency",
	"neptune:cluster:ReadReplicaCount",
	"rds:cluster:ReadReplicaCount",
	"sagemaker:inference-component:DesiredCopyCount",
	"sagemaker:variant:DesiredInstanceCount",
	"sagemaker:variant:DesiredProvisionedConcurrency",
	"workspaces:workspacespool:DesiredUserSessions",
}

_pf_aasten_url := "https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html"

violation contains make_diag_full("pf-appautoscaling-target-enum", "ERROR", name, "Properties.ServiceNamespace",
	sprintf("ServiceNamespace '%s' is not a namespace Application Auto Scaling knows (the enum is lower-case and case-sensitive); RegisterScalableTarget fails with \"Member must satisfy enum value set\"", [v]),
	"Use the lower-case namespace: ecs, dynamodb, lambda, elasticache, rds, sagemaker, custom-resource, ...",
	_pf_aasten_url) if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalableTarget")
	v := _pf_lit(name, "Properties.ServiceNamespace")
	is_string(v)
	v != ""
	not v in _pf_aasten_namespaces
}

violation contains make_diag_full("pf-appautoscaling-target-enum", "ERROR", name, "Properties.ScalableDimension",
	sprintf("ScalableDimension '%s' is not a dimension Application Auto Scaling knows (the enum is case-sensitive); RegisterScalableTarget fails with \"Member must satisfy enum value set\"", [v]),
	"Use the exact spelling from the RegisterScalableTarget reference, for example dynamodb:table:ReadCapacityUnits or ecs:service:DesiredCount",
	_pf_aasten_url) if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalableTarget")
	v := _pf_lit(name, "Properties.ScalableDimension")
	is_string(v)
	v != ""
	not v in _pf_aasten_dimensions
}
