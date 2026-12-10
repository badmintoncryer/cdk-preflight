package cdk_preflight

import rego.v1

# CreateTargetGroup rejects a HealthCheckPath that does not start with "/" or that
# holds a space or a character outside printable ASCII ("Health check path '...' must
# begin with a '/' character and can only contain printable ASCII characters, without
# spaces").

_pf_elbthpf_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateTargetGroup.html"

_pf_elbthpf_bad(p) if not startswith(p, "/")

_pf_elbthpf_bad(p) if regex.match(`[^!-~]`, p)

violation contains make_diag_full("pf-elbv2-tg-hc-path-format", "ERROR", name,
	"Properties.HealthCheckPath",
	sprintf("HealthCheckPath '%s' must begin with '/' and contain only printable ASCII characters without spaces", [p]),
	"Write the path with a leading slash (\"/health\", not \"health\") and percent-encode spaces and non-ASCII characters (%20)",
	_pf_elbthpf_url) if {
	some name in _pf_elb_tgs
	p := _pf_elb_str(name, "HealthCheckPath")
	_pf_elbthpf_bad(p)
}
