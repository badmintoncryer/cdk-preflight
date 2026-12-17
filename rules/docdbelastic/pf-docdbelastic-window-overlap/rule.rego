package cdk_preflight

import rego.v1

_pf_dbeov_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-preferredbackupwindow"

_pf_dbeov_digit := {"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8, "9": 9}

_pf_dbeov_days := {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

_pf_dbeov_int(s) := _pf_dbeov_digit[s] if count(s) == 1

_pf_dbeov_int(s) := (_pf_dbeov_digit[substring(s, 0, 1)] * 10) + _pf_dbeov_digit[substring(s, 1, 1)] if count(s) == 2

# "h:mi" (no day) -> minute of day
_pf_dbeov_tod(h, m) := t if {
	hh := _pf_dbeov_int(h)
	mm := _pf_dbeov_int(m)
	hh < 24
	mm < 60
	t := (hh * 60) + mm
}

# backup "hh:mi-hh:mi" -> [start minute of day, length]
_pf_dbeov_backup(w) := [s, ((e - s) + 1440) % 1440] if {
	regex.match(`^[0-9]{1,2}:[0-9]{1,2}-[0-9]{1,2}:[0-9]{1,2}$`, w)
	p := split(w, "-")
	a := split(p[0], ":")
	b := split(p[1], ":")
	s := _pf_dbeov_tod(a[0], a[1])
	e := _pf_dbeov_tod(b[0], b[1])
}

# maintenance "ddd:hh:mi-ddd:hh:mi" -> [start minute of week, length]
_pf_dbeov_maint(w) := [s, ((e - s) + 10080) % 10080] if {
	regex.match(`^[A-Za-z]{3}:[0-9]{1,2}:[0-9]{1,2}-[A-Za-z]{3}:[0-9]{1,2}:[0-9]{1,2}$`, w)
	p := split(lower(w), "-")
	a := split(p[0], ":")
	b := split(p[1], ":")
	s := (_pf_dbeov_days[a[0]] * 1440) + _pf_dbeov_tod(a[1], a[2])
	e := (_pf_dbeov_days[b[0]] * 1440) + _pf_dbeov_tod(b[1], b[2])
}

# Half-open intervals: windows that only touch do not overlap (measured).
_pf_dbeov_overlaps(b, m) if {
	some d in numbers.range(0, 7)
	some k in [-10080, 0, 10080]
	bs := (d * 1440) + b[0]
	ms := m[0] + k
	bs < ms + m[1]
	ms < bs + b[1]
}

violation contains make_diag_full("pf-docdbelastic-window-overlap", "ERROR", name,
	"Properties.PreferredBackupWindow",
	sprintf("the daily backup window '%s' overlaps the maintenance window '%s'; CreateCluster fails with \"The backup window and maintenance window must not overlap.\"", [bw, mw]),
	"Move PreferredBackupWindow (daily) or PreferredMaintenanceWindow (weekly) so they do not share any minute; windows that only touch (05:00-05:30 and sun:05:30-sun:06:00) are accepted",
	_pf_dbeov_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	bw := _pf_lit(name, "Properties.PreferredBackupWindow")
	mw := _pf_lit(name, "Properties.PreferredMaintenanceWindow")
	is_string(bw)
	is_string(mw)
	b := _pf_dbeov_backup(bw)
	m := _pf_dbeov_maint(mw)
	# only windows that pass their own checks (30 minutes to 8 hours); others fail on those first
	b[1] >= 30
	b[1] <= 480
	m[1] >= 30
	m[1] <= 480
	_pf_dbeov_overlaps(b, m)
}
