package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-docdbelastic-backup-retention-range", "ERROR", name,
	"Properties.BackupRetentionPeriod",
	sprintf("BackupRetentionPeriod is %v; CreateCluster fails with \"Invalid Input - '%v'. BackupRetentionPeriod should be between 1 and 35.\"", [v, v]),
	"Set BackupRetentionPeriod to 1-35 days; for longer retention take manual snapshots (AWS::DocDBElastic::ClusterSnapshot) or use AWS Backup",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-backupretentionperiod") if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	v := _pf_num(name, "Properties.BackupRetentionPeriod")
	not v in numbers.range(1, 35)
}
