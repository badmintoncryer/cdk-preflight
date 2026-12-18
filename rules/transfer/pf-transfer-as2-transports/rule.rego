package cdk_preflight

import rego.v1

# CreateServer refuses an AS2 server without ProtocolDetails.As2Transports ("As2Transport must be
# specified to enable AS2 protocol"); the registry schema leaves it optional and nothing fills it in.
violation contains make_diag_full("pf-transfer-as2-transports", "ERROR", name,
	"Properties.ProtocolDetails.As2Transports",
	"Protocols includes AS2 but ProtocolDetails.As2Transports is not set; CreateServer fails with \"As2Transport must be specified to enable AS2 protocol\"",
	"Add ProtocolDetails.As2Transports: [\"HTTP\"] (HTTP is the only transport AS2 servers support)",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	"AS2" in _pf_transferlib_protocols(name)
	props := _pf_transferlib_props(name)
	pd := object.get(props, "ProtocolDetails", {})
	is_object(pd)
	not _pf_marker(pd)
	not pd.__conditional
	object.get(pd, "As2Transports", "__pf_absent") == "__pf_absent"
}
