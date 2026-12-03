package cdk_preflight

import rego.v1

# The engine flattens every Fn::ImportValue into a marker string: a resolvable
# argument becomes "cross-stack import: <name>", an unresolvable one loses the
# name. A parameter with no default is unresolvable too and is perfectly legal,
# so the nameless marker alone is not enough. The engine's outgoingRefs still
# record where each Ref/GetAtt was written (sourcePath). A reference belongs to
# the import when the property it was written in, cut at the first intrinsic
# ("Properties.DisplayName.Fn::Join.1.0" -> DisplayName), holds the import
# marker. A Ref inside some other Fn::Join/Fn::Sub of the same resource also
# disappears into a marker, so "the resource refers to X and X's marker is
# missing" is not proof: it fired on a rule whose ImportValue took a parameter
# and whose target Arn was a Fn::Join over a resource (aws-cloudformation-templates,
# CodeBuildAndCodePipeline).
_pf_cfnivref_seg(s) := n if {
	regex.match(`^[0-9]+$`, s)
	n := _pf_tonum(s)
}

_pf_cfnivref_seg(s) := s if not regex.match(`^[0-9]+$`, s)

# sourcePath -> the property path (array, without "Properties") up to the first Fn:: segment.
_pf_cfnivref_loc(sp) := loc if {
	segs := split(sp, ".")
	segs[0] == "Properties"
	fn := [i | some i, s in segs; startswith(s, "Fn::")]
	cut := _pf_cfnivref_first(fn, count(segs))
	cut > 1
	loc := [_pf_cfnivref_seg(s) | some i, s in segs; i > 0; i < cut]
}

_pf_cfnivref_first(fn, _) := min(fn) if count(fn) > 0

_pf_cfnivref_first(fn, n) := n if count(fn) == 0

_pf_cfnivref_bad contains [name, target] if {
	some name, res in input.resources
	props := object.get(res, "properties", {})
	is_object(props)
	some ref in object.get(res, "outgoingRefs", [])
	target := ref.target
	input.resources[target]
	loc := _pf_cfnivref_loc(ref.sourcePath)
	m := object.get(props, loc, null)
	is_object(m)
	m.__dynamic == "cross-stack import"
}

violation contains make_diag_full("pf-cfn-importvalue-resource-ref", "ERROR", name,
	"Properties",
	sprintf("An Fn::ImportValue on this resource takes its export name from resource %s; CreateStack rejects the template with \"the attribute in Fn::ImportValue must not depend on any resources, imported values, or Fn::GetAZs\"", [target]),
	"Pass Fn::ImportValue a literal, a parameter or a pseudo parameter - never a Ref/GetAtt on a resource",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/intrinsic-function-reference-importvalue.html") if {
	some [name, target] in _pf_cfnivref_bad
}
