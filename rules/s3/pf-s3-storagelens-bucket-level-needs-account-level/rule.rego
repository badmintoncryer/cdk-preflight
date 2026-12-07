package cdk_preflight

import rego.v1

_pf_s3sla_fix := "Enable the same metric under AccountLevel as well as under AccountLevel.BucketLevel"

_pf_s3sla_url := "https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage_lens_basics_metrics_recommendations.html"

_pf_s3sla_account(name, m) if {
	al := resolve(name, sprintf("Properties.StorageLensConfiguration.AccountLevel.%v", [m]))
	is_object(al)
	_pf_oval(al, "IsEnabled") == true
}

violation contains make_diag_full("pf-s3-storagelens-bucket-level-needs-account-level", "ERROR", name,
	sprintf("Properties.StorageLensConfiguration.AccountLevel.BucketLevel.%v", [m]),
	sprintf("%v is enabled for buckets but not at the account level; Storage Lens requires the account-level metric first", [m]),
	_pf_s3sla_fix, _pf_s3sla_url) if {
	some name in resources_of_type("AWS::S3::StorageLens")
	some m in ["AdvancedCostOptimizationMetrics", "AdvancedDataProtectionMetrics", "DetailedStatusCodesMetrics"]
	bl := resolve(name, sprintf("Properties.StorageLensConfiguration.AccountLevel.BucketLevel.%v", [m]))
	is_object(bl)
	_pf_oval(bl, "IsEnabled") == true
	not _pf_s3sla_account(name, m)
	not _pf_s3sla_unknown(name, m)
}

# The account-level flag known only at deploy time (a parameter without a default) may be true.
_pf_s3sla_unknown(name, m) if _pf_unknown(name, sprintf("Properties.StorageLensConfiguration.AccountLevel.%v.IsEnabled", [m]))

_pf_s3sla_unknown(name, m) if _pf_unknown(name, sprintf("Properties.StorageLensConfiguration.AccountLevel.%v", [m]))
