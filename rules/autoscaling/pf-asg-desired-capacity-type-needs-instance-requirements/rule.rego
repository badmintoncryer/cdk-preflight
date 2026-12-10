package cdk_preflight

import rego.v1

# vcpu and memory-mib measure capacity in instance attributes, so the group must choose its
# instance types by InstanceRequirements in a MixedInstancesPolicy override. A group with a
# plain LaunchTemplate (or only InstanceType overrides) is refused.

_pf_asgdctir_url := "https://docs.aws.amazon.com/autoscaling/ec2/userguide/create-mixed-instances-group-attribute-based-instance-type-selection.html"

_pf_asgdctir_has_ir(name) if {
	some o in _pf_aslib_overrides(name)
	is_object(o)
	o.InstanceRequirements
}

# An override list that is not a literal list (Fn::If, Ref) cannot be read: stay silent.
_pf_asgdctir_unreadable(name) if {
	_pf_aslib_raw(name, ["MixedInstancesPolicy", "LaunchTemplate", "Overrides"])
	not _pf_aslib_overrides(name)
}

violation contains make_diag_full("pf-asg-desired-capacity-type-needs-instance-requirements", "ERROR", name,
	"Properties.DesiredCapacityType",
	sprintf("DesiredCapacityType '%s' needs a MixedInstancesPolicy whose overrides use InstanceRequirements; the group create fails with \"The DesiredCapacityType %s is only allowed in mixed instances groups containing InstanceRequirements\"", [v, v]),
	"Use DesiredCapacityType units, or select instance types with MixedInstancesPolicy.LaunchTemplate.Overrides[].InstanceRequirements", _pf_asgdctir_url) if {
	some name in resources_of_type("AWS::AutoScaling::AutoScalingGroup")
	v := _pf_lit(name, "Properties.DesiredCapacityType")
	v in {"vcpu", "memory-mib"}
	not _pf_asgdctir_has_ir(name)
	not _pf_asgdctir_unreadable(name)
	not _pf_unknown(name, "Properties.MixedInstancesPolicy")
	not _pf_unknown(name, "Properties.MixedInstancesPolicy.LaunchTemplate")
}
