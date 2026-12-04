package cdk_preflight

import rego.v1

# PointInTimeConfiguration.StartingPoint is "Required when PointType is TIMESTAMP"
# (schema prose only). Judged only with StartingPosition POINT_IN_TIME, the variant
# measured (with LATEST the point-in-time settings may never be read).

# The raw properties object, when it is a literal object (not an intrinsic marker).
_pf_evpit_raw(name, path) := o if {
	o := object.get(input.resources[name], array.concat(["properties"], path), null)
	is_object(o)
	not _pf_ll_marker(o)
}

_pf_evpit_absent(o, k) if object.get(o, k, "__pf_absent") == "__pf_absent"

_pf_evpit_present(o, k) if {
	v := object.get(o, k, null)
	v != null
	not _pf_ll_conditional(v)
}

violation contains make_diag_full("pf-eventsv2-subscriber-pit-timestamp-starting-point", "ERROR", name,
	"Properties.PointInTimeConfiguration.StartingPoint",
	"PointInTimeConfiguration.PointType is TIMESTAMP but StartingPoint is not set; a TIMESTAMP start needs the time to start from",
	"Set StartingPoint (seconds since the Unix epoch), or use PointType HORIZON",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eventsv2-subscriber-pointintimeconfiguration.html") if {
	some name in resources_of_type("AWS::EventsV2::Subscriber")
	_pf_lit(name, "Properties.StartingPosition") == "POINT_IN_TIME"
	_pf_lit(name, "Properties.PointInTimeConfiguration.PointType") == "TIMESTAMP"
	o := _pf_evpit_raw(name, ["PointInTimeConfiguration"])
	_pf_evpit_absent(o, "StartingPoint")
}
