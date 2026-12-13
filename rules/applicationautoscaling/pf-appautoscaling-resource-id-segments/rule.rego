package cdk_preflight

import rego.v1

# The ResourceId has a fixed number of segments for each resource type, and a
# ResourceId that starts right but has too few or too many segments is rejected
# with the same "Unsupported service namespace, resource type or scalable
# dimension" as a wrong prefix (pf-appautoscaling-resource-id-shape covers the
# prefix). Measured on RegisterScalableTarget 2026-12-13: a DynamoDB table
# dimension takes table/<table> only (a trailing '/' or '/index/<index>' is
# refused), an index dimension takes table/<table>/index/<index> (the bare table,
# an empty index name and a segment other than 'index' are refused), an ECS
# service needs service/<cluster>/<service> (service/<x> is refused), a Lambda
# target needs function:<name>:<qualifier> (no qualifier, or a third ':' part,
# is refused), and an ElastiCache replication group is replication-group/<id>
# (a further '/<x>' is refused). Dimensions without a measured pattern are left
# alone.
_pf_aasris2_pattern := {
	"dynamodb:table:ReadCapacityUnits": `^table/[^/]+$`,
	"dynamodb:table:WriteCapacityUnits": `^table/[^/]+$`,
	"dynamodb:index:ReadCapacityUnits": `^table/[^/]+/index/[^/]+$`,
	"dynamodb:index:WriteCapacityUnits": `^table/[^/]+/index/[^/]+$`,
	"ecs:service:DesiredCount": `^service/[^/]+/.+$`,
	"lambda:function:ProvisionedConcurrency": `^function:[^:]+:[^:]+$`,
	"elasticache:replication-group:NodeGroups": `^replication-group/[^/]+$`,
	"elasticache:replication-group:Replicas": `^replication-group/[^/]+$`,
}

_pf_aasris2_example := {
	"dynamodb:table:ReadCapacityUnits": "table/my-table",
	"dynamodb:table:WriteCapacityUnits": "table/my-table",
	"dynamodb:index:ReadCapacityUnits": "table/my-table/index/my-index",
	"dynamodb:index:WriteCapacityUnits": "table/my-table/index/my-index",
	"ecs:service:DesiredCount": "service/my-cluster/my-service",
	"lambda:function:ProvisionedConcurrency": "function:my-function:my-alias",
	"elasticache:replication-group:NodeGroups": "replication-group/my-group",
	"elasticache:replication-group:Replicas": "replication-group/my-group",
}

_pf_aasris2_prefix(dim) := split(_pf_aasris2_example[dim], "/")[0] if not startswith(dim, "lambda:")

_pf_aasris2_prefix(dim) := "function" if startswith(dim, "lambda:")

violation contains make_diag_full("pf-appautoscaling-resource-id-segments", "ERROR", name,
	"Properties.ResourceId",
	sprintf("ResourceId '%s' does not have the segments ScalableDimension '%s' needs (%s); RegisterScalableTarget fails with \"Unsupported service namespace, resource type or scalable dimension\"", [rid, dim, _pf_aasris2_example[dim]]),
	sprintf("Write the ResourceId as %s; an index dimension needs /index/<index name>, a Lambda target needs the alias or version after a second ':'", [_pf_aasris2_example[dim]]),
	"https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html") if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalableTarget")
	dim := _pf_lit(name, "Properties.ScalableDimension")
	pattern := _pf_aasris2_pattern[dim]
	rid := _pf_lit(name, "Properties.ResourceId")
	is_string(rid)
	# a wrong prefix is pf-appautoscaling-resource-id-shape's finding
	startswith(rid, _pf_aasris2_prefix(dim))
	not regex.match(pattern, rid)
}
