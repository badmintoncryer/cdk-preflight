package cdk_preflight

import rego.v1

# CreateChannel names (api-probe 2026-12-17): ChannelName and each output's ManifestName and SourceGroup
# accept only letters, digits, "_" and "-" (".", ":", "+", "=", "@" and "%" are rejected, although the
# message lists them as valid: "The resource name isn't valid. Valid characters: A-Z, a-z, 0-9, and . : + = @
# _ % - (hyphen)."; ChannelName with ":" fails in automatic tagging instead), and at most 50 characters
# ("The specified resource name isn't valid. The length cannot exceed 50"). An empty ManifestName or SourceGroup
# -> "The channel isn't valid. Every output must have a ManifestName attribute." (or SourceGroup).
_pf_mtcnf_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediatailor-channel.html"

_pf_mtcnf_names(name) := array.concat(
	[{"path": "Properties.ChannelName", "v": v} | v := _pf_lit(name, "Properties.ChannelName"); is_string(v)],
	[{"path": p, "v": v} |
		some o in _pf_mediatailorlib_outputs(name)
		some k in ["ManifestName", "SourceGroup"]
		p := concat(".", [o.path, k])
		v := _pf_lit(name, p)
		is_string(v)
	],
)

violation contains make_diag_full("pf-mediatailor-channel-name-format", "ERROR", name, n.path,
	sprintf("'%s' has characters other than letters, digits, _ and -; MediaTailor rejects the channel", [n.v]),
	"Use only A-Z, a-z, 0-9, _ and - (MediaTailor rejects . : + = @ % here although its message lists them); a manifest named index.m3u8 is written index",
	_pf_mtcnf_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some n in _pf_mtcnf_names(name)
	regex.match(`[^A-Za-z0-9_-]`, n.v)
}

violation contains make_diag_full("pf-mediatailor-channel-name-format", "ERROR", name, n.path,
	sprintf("'%s' is %d characters; MediaTailor accepts at most 50", [n.v, count(n.v)]),
	"Shorten the name to 50 characters or fewer",
	_pf_mtcnf_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some n in _pf_mtcnf_names(name)
	count(n.v) > 50
}

violation contains make_diag_full("pf-mediatailor-channel-name-format", "ERROR", name, n.path,
	sprintf("%s is empty; MediaTailor rejects the channel", [n.path]),
	"Give every output a non-empty ManifestName and SourceGroup",
	_pf_mtcnf_url) if {
	some name in resources_of_type("AWS::MediaTailor::Channel")
	some n in _pf_mtcnf_names(name)
	n.v == ""
}
