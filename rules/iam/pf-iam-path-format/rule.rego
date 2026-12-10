package cdk_preflight

import rego.v1

# An IAM path begins and ends with "/" and has at least one character between two
# slashes; only printable ASCII (! to ~) is allowed. The bundled engine already
# rejects a path that does not start with "/", one longer than 512 characters,
# and every bad AWS::IAM::ManagedPolicy path (F3031 / F3033); this rule covers the
# rest for roles, users, groups and instance profiles. The character set a role
# accepts is narrower than printable ASCII (measured: "/!a~/" is rejected), but
# that narrower set is not documented, so only characters every type rejects
# (space, control, non-ASCII) are judged here.
_pf_iampf_types := {"AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::InstanceProfile"}

_pf_iampf_bad(v) if not endswith(v, "/")

_pf_iampf_bad(v) if v == "//"

_pf_iampf_bad(v) if regex.match(`[^\x21-\x7E]`, v)

violation contains make_diag_full("pf-iam-path-format", "ERROR", name,
	"Properties.Path",
	sprintf("Path '%s' is rejected: an IAM path begins and ends with / and holds only printable ASCII without spaces (\"/\" alone, or \"/division/team/\")", [v]),
	"End the path with a slash and drop spaces and non-ASCII characters (\"/a\" -> \"/a/\", \"/my team/\" -> \"/my-team/\"); for roles keep to letters, digits and = , . @ - between the slashes. Omit Path to get \"/\"",
	"https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-friendly-names") if {
	some t in _pf_iampf_types
	some name in resources_of_type(t)
	v := _pf_lit(name, "Properties.Path")
	is_string(v)
	startswith(v, "/")
	count(v) <= 512
	_pf_iampf_bad(v)
}
