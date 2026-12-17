package cdk_preflight

import rego.v1

# Only queries that all write ReturnData as a literal boolean are judged; an
# omitted ReturnData has no measured meaning here.
_pf_cwadr_flags(name) := fs if {
	_pf_countable_list(name, "Properties.MetricMathAnomalyDetector.MetricDataQueries")
	qs := [it.value | some it in flatten_list(name, "Properties.MetricMathAnomalyDetector.MetricDataQueries")]
	fs := [f | some q in qs; is_object(q); f := object.get(q, "ReturnData", null); is_boolean(f)]
	count(fs) == count(qs)
	count(qs) >= 2
}

violation contains make_diag_full("pf-cloudwatch-anomaly-detector-math-returndata", "ERROR", name,
	"Properties.MetricMathAnomalyDetector.MetricDataQueries",
	sprintf("%d of the math detector's queries set ReturnData to true; PutAnomalyDetector fails with \"MetricDataQueries requires exactly one element with returnData set to true\"", [n]),
	"Set ReturnData: true on the one expression the detector models and ReturnData: false on every other query",
	"https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_PutAnomalyDetector.html") if {
	some name in resources_of_type("AWS::CloudWatch::AnomalyDetector")
	fs := _pf_cwadr_flags(name)
	n := count([f | some f in fs; f == true])
	n != 1
}
