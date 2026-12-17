package cdk_preflight

import rego.v1

# Neptune は説明の ASCII 以外の文字を「制御文字」として拒否する（RDS と同じ。2026-12-17 に実測）。
_pf_nepdescprint_paths := {
	"AWS::Neptune::DBSubnetGroup": "Properties.DBSubnetGroupDescription",
	"AWS::Neptune::DBClusterParameterGroup": "Properties.Description",
	"AWS::Neptune::DBParameterGroup": "Properties.Description",
}

violation contains make_diag_full("pf-neptune-description-printable", "ERROR", name,
	path,
	sprintf("%s '%s' is rejected: Neptune treats any non-ASCII character as a non-printable control character", [trim_prefix(path, "Properties."), v]),
	"Write the description in printable ASCII (characters 0x20-0x7E); keep non-English text in a tag value instead",
	"https://docs.aws.amazon.com/neptune/latest/apiref/API_CreateDBSubnetGroup.html") if {
	some type, path in _pf_nepdescprint_paths
	some name in resources_of_type(type)
	v := _pf_lit(name, path)
	is_string(v)
	not regex.match(`^[\x20-\x7e]*$`, v)
}
