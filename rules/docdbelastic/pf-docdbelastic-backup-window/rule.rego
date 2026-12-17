package cdk_preflight

import rego.v1

_pf_dbebw_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-preferredbackupwindow"

_pf_dbebw_fix := "Write PreferredBackupWindow as hh24:mi-hh24:mi in UTC (no day), 30 minutes to 8 hours long, e.g. 03:00-03:30"

_pf_dbebw_digit := {"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8, "9": 9}

# "h", "hh", "m" or "mm" -> number.
_pf_dbebw_int(s) := _pf_dbebw_digit[s] if count(s) == 1

_pf_dbebw_int(s) := (_pf_dbebw_digit[substring(s, 0, 1)] * 10) + _pf_dbebw_digit[substring(s, 1, 1)] if count(s) == 2

# Measured: a one-digit hour is accepted (3:00-4:00).
_pf_dbebw_re := `^([01]?[0-9]|2[0-3]):[0-5]?[0-9]-([01]?[0-9]|2[0-3]):[0-5]?[0-9]$`

# "hh:mi-hh:mi" -> length in minutes, wrapping around midnight.
_pf_dbebw_minutes(w) := n if {
	regex.match(_pf_dbebw_re, w)
	parts := split(w, "-")
	a := split(parts[0], ":")
	b := split(parts[1], ":")
	start := (_pf_dbebw_int(a[0]) * 60) + _pf_dbebw_int(a[1])
	end := (_pf_dbebw_int(b[0]) * 60) + _pf_dbebw_int(b[1])
	n := ((end - start) + 1440) % 1440
}

violation contains make_diag_full("pf-docdbelastic-backup-window", "ERROR", name,
	"Properties.PreferredBackupWindow",
	sprintf("the backup window '%s' is %d minutes long; CreateCluster fails with \"Backup window must be at least 30 minutes long.\"", [w, n]),
	_pf_dbebw_fix, _pf_dbebw_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	w := _pf_lit(name, "Properties.PreferredBackupWindow")
	is_string(w)
	n := _pf_dbebw_minutes(w)
	n > 0
	n < 30
}

violation contains make_diag_full("pf-docdbelastic-backup-window", "ERROR", name,
	"Properties.PreferredBackupWindow",
	sprintf("the backup window '%s' is %d minutes long; CreateCluster fails with \"Backup window must be at most 8 hours long.\"", [w, n]),
	_pf_dbebw_fix, _pf_dbebw_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	w := _pf_lit(name, "Properties.PreferredBackupWindow")
	is_string(w)
	n := _pf_dbebw_minutes(w)
	n > 480
}

violation contains make_diag_full("pf-docdbelastic-backup-window", "ERROR", name,
	"Properties.PreferredBackupWindow",
	sprintf("PreferredBackupWindow '%s' is not hh24:mi-hh24:mi; CreateCluster fails with \"Invalid backup window time ... Should be specified as a time hh24:mi (24H Clock UTC).\"", [w]),
	_pf_dbebw_fix, _pf_dbebw_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	w := _pf_lit(name, "Properties.PreferredBackupWindow")
	is_string(w)
	not regex.match(_pf_dbebw_re, w)
}
