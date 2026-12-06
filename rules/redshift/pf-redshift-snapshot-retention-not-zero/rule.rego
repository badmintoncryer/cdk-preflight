package cdk_preflight

import rego.v1

# CreateClusterSnapshot ManualSnapshotRetentionPeriod: "The value must be either -1 or an integer
# between 1 and 3653." The schema's minimum -1 / maximum 3653 leave 0 through.
violation contains make_diag_full("pf-redshift-snapshot-retention-not-zero", "ERROR", name,
	"Properties.ManualSnapshotRetentionPeriod",
	"ManualSnapshotRetentionPeriod is 0; a manual snapshot is kept -1 (indefinitely) or 1 to 3653 days",
	"Set ManualSnapshotRetentionPeriod to -1 or to 1-3653 days",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateClusterSnapshot.html") if {
	some name in resources_of_type("AWS::Redshift::Snapshot")
	_pf_tonum(_pf_lit(name, "Properties.ManualSnapshotRetentionPeriod")) == 0
}
