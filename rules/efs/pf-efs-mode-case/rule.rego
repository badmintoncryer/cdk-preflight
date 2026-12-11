package cdk_preflight

import rego.v1

_pf_efsmc_url := "https://docs.aws.amazon.com/efs/latest/APIReference/API_CreateFileSystem.html"

# The registry schema leaves both properties open strings, so a value spelled in
# the wrong case reaches CreateFileSystem, whose enum check is case-sensitive.
# Only spellings of a known value are judged (case, "_" and "-" ignored): a value
# the service may add later is not ours to reject.
_pf_efsmc_known := {
	"PerformanceMode": {"generalpurpose": "generalPurpose", "maxio": "maxIO"},
	"ThroughputMode": {"bursting": "bursting", "provisioned": "provisioned", "elastic": "elastic"},
}

_pf_efsmc_allowed := {
	"PerformanceMode": "generalPurpose, maxIO",
	"ThroughputMode": "bursting, provisioned, elastic",
}

violation contains make_diag_full("pf-efs-mode-case", "ERROR", name,
	sprintf("Properties.%s", [key]),
	sprintf("%s '%s' is not spelled as the API expects ('%s'); the value is case-sensitive and CreateFileSystem fails with \"failed to satisfy constraint: Member must be a valid enum value\"", [key, v, want]),
	sprintf("Write %s: %s exactly (allowed: %s)", [key, want, _pf_efsmc_allowed[key]]),
	_pf_efsmc_url) if {
	some name in resources_of_type("AWS::EFS::FileSystem")
	some key, spellings in _pf_efsmc_known
	v := _pf_lit(name, sprintf("Properties.%s", [key]))
	is_string(v)
	want := spellings[lower(replace(replace(v, "_", ""), "-", ""))]
	v != want
}
