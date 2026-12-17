package cdk_preflight

import rego.v1

# A point-in-time restore needs a time: RestoreToTime or UseLatestRestorableTime.
violation contains make_diag_full("pf-docdb-restore-time-required", "ERROR", name,
	"Properties.SourceDBClusterIdentifier",
	"SourceDBClusterIdentifier is set without RestoreToTime or UseLatestRestorableTime; DocumentDB needs one of them to restore (\"You must specify RestoreToTime or UseLatestRestorableTime\")",
	"Add UseLatestRestorableTime: true to restore the latest data, or RestoreToTime with a UTC timestamp inside the source cluster's backup retention period",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_RestoreDBClusterToPointInTime.html") if {
	some name in _pf_docdb_clusters
	_pf_docdb_has(name, "SourceDBClusterIdentifier")
	not _pf_docdb_has(name, "RestoreToTime")
	not _pf_docdb_has(name, "UseLatestRestorableTime")
}
