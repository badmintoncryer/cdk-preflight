package cdk_preflight

import rego.v1

# PutBucketWebsite rejects more than 50 routing rules: "51 routing rules provided, the number
# of routing rules in a website configuration is limited to 50." (measured 2026-12-09
# us-east-1; 50 deploys). A hard limit: the error is InvalidRequest, and Service Quotas
# lists no S3 quota for routing rules.

violation contains make_diag_full("pf-s3-website-routing-rules-max-50", "ERROR", name,
	"Properties.WebsiteConfiguration.RoutingRules",
	sprintf("the website configuration declares %d routing rules; S3 allows at most 50", [n]),
	"Keep at most 50 routing rules, or move the redirects to CloudFront Functions",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-websiteconfiguration.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_countable_list(name, "Properties.WebsiteConfiguration.RoutingRules")
	n := count(flatten_list(name, "Properties.WebsiteConfiguration.RoutingRules"))
	n > 50
}
