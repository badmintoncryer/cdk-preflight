package cdk_preflight

import rego.v1

# EventCategories は SourceType の下の分類なので、SourceType 無しでは CreateEventSubscription が拒否する
# （2026-12-10 us-east-1）。SourceIds の同じ制約は pf-rds-event-subscription-source-ids-require-type。
violation contains make_diag_full("pf-rds-event-subscription-categories-require-type", "ERROR", name,
	"Properties.EventCategories",
	"EventCategories is set without SourceType (\"If SourceType is null, Categories must also be null.\")",
	"Set SourceType to the kind of resource the categories belong to (db-instance, db-cluster, ...), or drop EventCategories to receive every event of every source type.",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-rds-eventsubscription.html") if {
	some name in resources_of_type("AWS::RDS::EventSubscription")
	_pf_rds_has(name, "EventCategories")
	not _pf_rds_has(name, "SourceType")
}
