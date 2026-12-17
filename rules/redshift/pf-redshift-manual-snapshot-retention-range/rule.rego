package cdk_preflight

import rego.v1

# The upper end (3653), 0, and anything below -1 (indefinite) are judged; -1 and 1..3653 pass.
violation contains make_diag_full("pf-redshift-manual-snapshot-retention-range", "ERROR", name,
	"Properties.ManualSnapshotRetentionPeriod",
	sprintf("ManualSnapshotRetentionPeriod %v exceeds 3653 days; CreateCluster rejects it (\"Retention period cannot exceed 3653 days.\")", [n]),
	"Use a manual snapshot retention period of 3653 days or less, or -1 to retain indefinitely",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	n := _pf_redshiftlib_num(name, "ManualSnapshotRetentionPeriod")
	n > 3653
}

violation contains make_diag_full("pf-redshift-manual-snapshot-retention-range", "ERROR", name,
	"Properties.ManualSnapshotRetentionPeriod",
	"ManualSnapshotRetentionPeriod 0 keeps no manual snapshot; CreateCluster rejects it (\"Retention period cannot be 0 or less than -1.\")",
	"Use 1 to 3653 days, or -1 to retain manual snapshots indefinitely",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	n := _pf_redshiftlib_num(name, "ManualSnapshotRetentionPeriod")
	n == 0
}

violation contains make_diag_full("pf-redshift-manual-snapshot-retention-range", "ERROR", name,
	"Properties.ManualSnapshotRetentionPeriod",
	sprintf("ManualSnapshotRetentionPeriod %v is below -1; CreateCluster rejects it (\"Retention period cannot be 0 or less than -1.\")", [n]),
	"Use 1 to 3653 days, or -1 to retain manual snapshots indefinitely",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	n := _pf_redshiftlib_num(name, "ManualSnapshotRetentionPeriod")
	n < -1
}
