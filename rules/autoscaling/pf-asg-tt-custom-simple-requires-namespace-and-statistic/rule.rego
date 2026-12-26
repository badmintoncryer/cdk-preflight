package cdk_preflight

import rego.v1

_pf_asgttcs_url := "https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_PutScalingPolicy.html"

_pf_asgttcs_required := ["Namespace", "Statistic"]

violation contains make_diag_full("pf-asg-tt-custom-simple-requires-namespace-and-statistic", "ERROR", name,
	sprintf("Properties.TargetTrackingConfiguration.CustomizedMetricSpecification.%s", [k]),
	sprintf("CustomizedMetricSpecification uses the single-metric form but has no %s; the policy create fails with \"Value null at 'targetTrackingConfiguration.customizedMetricSpecification.%s' failed to satisfy constraint: Member must not be null\"", [k, lower(k)]),
	sprintf("Set %s, or switch to the Metrics (metric math) form", [k]), _pf_asgttcs_url) if {
	some name in resources_of_type("AWS::AutoScaling::ScalingPolicy")
	_pf_aslib_obj(name, ["TargetTrackingConfiguration", "CustomizedMetricSpecification"])
	# An empty block beside PredefinedMetricSpecification counts as absent (#573).
	not _pf_asgttcs_unused(name)
	_pf_asgttcs_simple(name)
	some k in _pf_asgttcs_required
	_pf_aslib_absent_at(name, ["TargetTrackingConfiguration", "CustomizedMetricSpecification", k])
}

_pf_asgttcs_unused(name) if {
	ttc := input.resources[name].properties.TargetTrackingConfiguration
	ttc.CustomizedMetricSpecification == {}
	object.get(ttc, "PredefinedMetricSpecification", "__pf_absent") != "__pf_absent"
}

# An empty Metrics list is still the single-metric form.
_pf_asgttcs_simple(name) if _pf_aslib_absent_at(name, ["TargetTrackingConfiguration", "CustomizedMetricSpecification", "Metrics"])

_pf_asgttcs_simple(name) if input.resources[name].properties.TargetTrackingConfiguration.CustomizedMetricSpecification.Metrics == []
