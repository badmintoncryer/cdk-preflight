package cdk_preflight

import rego.v1

# Two dimensions of one metric may not share a name: PutMetricAlarm rejects the
# alarm with "Dimension names must be unique (duplicate: <name>)", for the
# alarm's own Dimensions and for a MetricStat's Metric.Dimensions alike.
# Only literal names in a list without Fn::If elements are compared.
_pf_cwdimuniq_dups(name, path) := {n |
	_pf_countable_list(name, path)
	some it in flatten_list(name, path)
	n := _pf_lit(name, sprintf("%s.%d.Name", [path, it.index]))
	is_string(n)
	count([1 |
		some jt in flatten_list(name, path)
		_pf_lit(name, sprintf("%s.%d.Name", [path, jt.index])) == n
	]) > 1
}

_pf_cwdimuniq_fix := "Give each dimension of the metric a different Name"

_pf_cwdimuniq_url := "https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutMetricAlarm.html"

violation contains make_diag_full("pf-cloudwatch-alarm-dimension-names-unique", "ERROR", name, "Properties.Dimensions",
	sprintf("Dimension name %v appears more than once; PutMetricAlarm rejects it (Dimension names must be unique)", [n]),
	_pf_cwdimuniq_fix, _pf_cwdimuniq_url) if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	some n in _pf_cwdimuniq_dups(name, "Properties.Dimensions")
}

violation contains make_diag_full("pf-cloudwatch-alarm-dimension-names-unique", "ERROR", name, path,
	sprintf("Metrics[%d] dimension name %v appears more than once; PutMetricAlarm rejects it (Dimension names must be unique)", [it.index, n]),
	_pf_cwdimuniq_fix, _pf_cwdimuniq_url) if {
	some name in resources_of_type("AWS::CloudWatch::Alarm")
	some it in flatten_list(name, "Properties.Metrics")
	path := sprintf("Properties.Metrics.%d.MetricStat.Metric.Dimensions", [it.index])
	some n in _pf_cwdimuniq_dups(name, path)
}
