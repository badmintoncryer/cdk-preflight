package cdk_preflight

import rego.v1

# PolicyType, the step scaling AdjustmentType and MetricAggregationType, the
# target tracking PredefinedMetricType and the customized metric Statistic are
# closed, case-sensitive enums in the Application Auto Scaling API model. The
# registry schema types them as plain strings and the bundled engine passes a
# misspelling clean, while PutScalingPolicy rejects it with "Member must satisfy
# enum value set" before it looks at anything else (measured 2026-12-13: the enum
# error comes back even on a DynamoDB target, which takes neither step scaling
# nor customized metrics). The sets track the API model
# (test/list-refresh.test.ts). pf-appautoscaling-predefined-metric-dimension
# judges a known metric type on the wrong dimension; this rule judges a type the
# API does not know at all.
# RightSizing is not in the SDK model but is in the enum the service quotes back
# ("[PredictiveScaling, RightSizing, StepScaling, TargetTrackingScaling]", measured
# 2026-12-13), so it stays allowed.
_pf_aaspen_policy_types := {"PredictiveScaling", "RightSizing", "StepScaling", "TargetTrackingScaling"}

_pf_aaspen_adjustment_types := {"ChangeInCapacity", "ExactCapacity", "PercentChangeInCapacity"}

_pf_aaspen_aggregation_types := {"Average", "Maximum", "Minimum"}

_pf_aaspen_statistics := {"Average", "Maximum", "Minimum", "SampleCount", "Sum"}

_pf_aaspen_metric_types := {
	"ALBRequestCountPerTarget",
	"AppStreamAverageCapacityUtilization",
	"CassandraReadCapacityUtilization",
	"CassandraWriteCapacityUtilization",
	"ComprehendInferenceUtilization",
	"DynamoDBReadCapacityUtilization",
	"DynamoDBWriteCapacityUtilization",
	"EC2SpotFleetRequestAverageCPUUtilization",
	"EC2SpotFleetRequestAverageNetworkIn",
	"EC2SpotFleetRequestAverageNetworkOut",
	"ECSServiceAverageCPUUtilization",
	"ECSServiceAverageCPUUtilizationHighResolution",
	"ECSServiceAverageMemoryUtilization",
	"ECSServiceAverageMemoryUtilizationHighResolution",
	"ElastiCacheDatabaseCapacityUsageCountedForEvictPercentage",
	"ElastiCacheDatabaseMemoryUsageCountedForEvictPercentage",
	"ElastiCacheDatabaseMemoryUsagePercentage",
	"ElastiCacheEngineCPUUtilization",
	"ElastiCachePrimaryEngineCPUUtilization",
	"ElastiCacheReplicaEngineCPUUtilization",
	"KafkaBrokerStorageUtilization",
	"LambdaProvisionedConcurrencyUtilization",
	"NeptuneReaderAverageCPUUtilization",
	"RDSReaderAverageCPUUtilization",
	"RDSReaderAverageDatabaseConnections",
	"SageMakerInferenceComponentConcurrentRequestsPerCopyHighResolution",
	"SageMakerInferenceComponentInvocationsPerCopy",
	"SageMakerVariantConcurrentRequestsPerModelHighResolution",
	"SageMakerVariantInvocationsPerInstance",
	"SageMakerVariantProvisionedConcurrencyUtilization",
	"WorkSpacesAverageUserSessionsCapacityUtilization",
}

_pf_aaspen_url := "https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScalingPolicy.html"

_pf_aaspen_bad(name, path, allowed) := v if {
	v := _pf_lit(name, path)
	is_string(v)
	v != ""
	not v in allowed
}

violation contains make_diag_full("pf-appautoscaling-policy-enum", "ERROR", name, "Properties.PolicyType",
	sprintf("PolicyType '%s' is not a policy type Application Auto Scaling knows (case-sensitive); PutScalingPolicy fails with \"Member must satisfy enum value set\"", [v]),
	"Use TargetTrackingScaling, StepScaling or PredictiveScaling (exact case)",
	_pf_aaspen_url) if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalingPolicy")
	v := _pf_aaspen_bad(name, "Properties.PolicyType", _pf_aaspen_policy_types)
}

violation contains make_diag_full("pf-appautoscaling-policy-enum", "ERROR", name, "Properties.StepScalingPolicyConfiguration.AdjustmentType",
	sprintf("AdjustmentType '%s' is not an adjustment type Application Auto Scaling knows (case-sensitive); PutScalingPolicy fails with \"Member must satisfy enum value set\"", [v]),
	"Use ChangeInCapacity, PercentChangeInCapacity or ExactCapacity (exact case)",
	_pf_aaspen_url) if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalingPolicy")
	v := _pf_aaspen_bad(name, "Properties.StepScalingPolicyConfiguration.AdjustmentType", _pf_aaspen_adjustment_types)
}

violation contains make_diag_full("pf-appautoscaling-policy-enum", "ERROR", name, "Properties.StepScalingPolicyConfiguration.MetricAggregationType",
	sprintf("MetricAggregationType '%s' is not an aggregation Application Auto Scaling knows (case-sensitive); PutScalingPolicy fails with \"Member must satisfy enum value set\"", [v]),
	"Use Average, Minimum or Maximum (exact case), or leave it out for Average",
	_pf_aaspen_url) if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalingPolicy")
	v := _pf_aaspen_bad(name, "Properties.StepScalingPolicyConfiguration.MetricAggregationType", _pf_aaspen_aggregation_types)
}

violation contains make_diag_full("pf-appautoscaling-policy-enum", "ERROR", name, "Properties.TargetTrackingScalingPolicyConfiguration.PredefinedMetricSpecification.PredefinedMetricType",
	sprintf("PredefinedMetricType '%s' is not a target tracking metric type Application Auto Scaling knows (case-sensitive; the predictive scaling metric names such as ECSServiceCPUUtilization are a different set); PutScalingPolicy fails with \"Member must satisfy enum value set\"", [v]),
	"Use a target tracking metric type from the PredefinedMetricSpecification reference, for example ECSServiceAverageCPUUtilization or DynamoDBReadCapacityUtilization",
	"https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PredefinedMetricSpecification.html") if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalingPolicy")
	v := _pf_aaspen_bad(name, "Properties.TargetTrackingScalingPolicyConfiguration.PredefinedMetricSpecification.PredefinedMetricType", _pf_aaspen_metric_types)
}

violation contains make_diag_full("pf-appautoscaling-policy-enum", "ERROR", name, "Properties.TargetTrackingScalingPolicyConfiguration.CustomizedMetricSpecification.Statistic",
	sprintf("Statistic '%s' is not one Application Auto Scaling takes for a customized metric (percentiles are not accepted here); PutScalingPolicy fails with \"Member must satisfy enum value set\"", [v]),
	"Use Average, Minimum, Maximum, SampleCount or Sum; for a percentile, use Metrics with a MetricStat whose Stat is the percentile",
	"https://docs.aws.amazon.com/autoscaling/application/APIReference/API_CustomizedMetricSpecification.html") if {
	some name in resources_of_type("AWS::ApplicationAutoScaling::ScalingPolicy")
	v := _pf_aaspen_bad(name, "Properties.TargetTrackingScalingPolicyConfiguration.CustomizedMetricSpecification.Statistic", _pf_aaspen_statistics)
}
