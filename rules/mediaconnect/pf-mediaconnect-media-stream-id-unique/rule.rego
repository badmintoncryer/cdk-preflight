package cdk_preflight

import rego.v1

# AddFlowMediaStreams: "Media stream IDs must be unique for a flow". The reference calls the value unique
# without naming the scope; it is the flow, wherever its streams are written.
violation contains make_diag_full("pf-mediaconnect-media-stream-id-unique", "ERROR", b.name,
	sprintf("%s.MediaStreamId", [b.at]),
	msg,
	"Give each stream of the flow its own MediaStreamId; the other flows of the account do not matter",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-flowmediastream.html") if {
	some p in _pf_mclib_pairs
	a := p[0]
	b := p[1]
	v := _pf_mclib_key(a.o, "MediaStreamId")
	v == _pf_mclib_key(b.o, "MediaStreamId")
	msg := sprintf("MediaStreamId %v is also used by %s (%s) on the same flow", [v, a.name, a.at])
}
