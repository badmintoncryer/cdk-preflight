package cdk_preflight

import rego.v1

_pf_lekse_fix := "Keep either ScalingConfig (on-demand) or ProvisionedPollerConfig (provisioned mode)"

_pf_lekse_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-eventsourcemapping.html"

# The service rejects maximum concurrency, not the ScalingConfig object: an empty one deploys (#572).
violation contains make_diag_full("pf-lambda-esm-scaling-provisioned-mutually-exclusive", "ERROR", name,
	"Properties.ProvisionedPollerConfig",
	"the mapping sets both ScalingConfig.MaximumConcurrency and ProvisionedPollerConfig; on-demand scaling and provisioned mode are alternatives, not a combination",
	_pf_lekse_fix, _pf_lekse_url) if {
	some name in _pf_lam_esm
	_pf_lam_has_key(_pf_lam_obj(_pf_lam_props(name), "ScalingConfig"), "MaximumConcurrency")
	_pf_lam_has(name, "ProvisionedPollerConfig")
}
