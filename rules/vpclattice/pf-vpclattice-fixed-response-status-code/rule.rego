package cdk_preflight

import rego.v1

# A VPC Lattice fixed response answers only 404 or 500. The schema allows any
# StatusCode from 100 to 599, and CreateListener / CreateRule reject every other
# code ("Provided status code is not supported."). A TLS_PASSTHROUGH listener
# takes no fixed response at all (pf-vpclattice-listener-tls-fixed-response).
_pf_vpcl_fixed_codes := {404, 500}

violation contains make_diag_full("pf-vpclattice-fixed-response-status-code", "ERROR", name,
	"Properties.DefaultAction.FixedResponse.StatusCode",
	sprintf("A listener FixedResponse StatusCode of %v is not supported; CreateListener fails with \"Provided status code is not supported.\" (only 404 and 500 are)", [n]),
	"Use StatusCode 404 or 500, or forward to a target group that returns the code you need",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_FixedResponseAction.html") if {
	some name in resources_of_type("AWS::VpcLattice::Listener")
	not _pf_lit(name, "Properties.Protocol") == "TLS_PASSTHROUGH"
	n := _pf_tonum(_pf_lit(name, "Properties.DefaultAction.FixedResponse.StatusCode"))
	not n in _pf_vpcl_fixed_codes
}

violation contains make_diag_full("pf-vpclattice-fixed-response-status-code", "ERROR", name,
	"Properties.Action.FixedResponse.StatusCode",
	sprintf("A rule FixedResponse StatusCode of %v is not supported; CreateRule fails with \"Provided status code is not supported.\" (only 404 and 500 are)", [n]),
	"Use StatusCode 404 or 500, or forward to a target group that returns the code you need",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_FixedResponseAction.html") if {
	some name in resources_of_type("AWS::VpcLattice::Rule")
	n := _pf_tonum(_pf_lit(name, "Properties.Action.FixedResponse.StatusCode"))
	not n in _pf_vpcl_fixed_codes
}
