package cdk_preflight

import rego.v1

# Event mode reads its queue from an S3 target or from a Data Catalog target:
# CatalogTarget carries EventQueueArn too, and the Glue guide sets up event
# crawling "for a Data Catalog table" with it. The bench measured S3 targets
# only, so a queue on either kind counts (#461).
_pf_gluecmq_queued(name) if {
	some kind in ["S3Targets", "CatalogTargets"]
	some item in flatten_list(name, sprintf("Properties.Targets.%s", [kind]))
	is_object(item.value)
	object.get(item.value, "EventQueueArn", "__pf_absent") != "__pf_absent"
}

violation contains make_diag_full("pf-glue-crawler-event-mode-requires-event-queue", "ERROR", name,
	"Properties.Targets.S3Targets",
	"RecrawlBehavior is CRAWL_EVENT_MODE but no S3 or catalog target carries EventQueueArn; CreateCrawler fails with \"Event queue ARN is required when event crawler is selected.\"",
	"Set EventQueueArn on the S3 (or catalog) target to the SQS queue receiving the Amazon S3 event notifications",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateCrawler.html") if {
	some name in resources_of_type("AWS::Glue::Crawler")
	_pf_gluelib_recrawl(name) == "CRAWL_EVENT_MODE"
	not _pf_gluecmq_queued(name)
}
