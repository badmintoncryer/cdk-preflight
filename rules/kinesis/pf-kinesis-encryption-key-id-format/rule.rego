package cdk_preflight

import rego.v1

# StartStreamEncryption takes a key ARN, an alias ARN, an alias name with the
# alias/ prefix or a bare key id. The resource doc's "the alias aws/kinesis"
# reads like a bare alias works; it does not ("Invalid keyId 'aws/kinesis'").
violation contains make_diag_full("pf-kinesis-encryption-key-id-format", "ERROR", name,
	"Properties.StreamEncryption.KeyId",
	sprintf("StreamEncryption.KeyId '%v' is not a key ARN, alias ARN, alias/ name or key id; the stack fails with \"Invalid keyId '%v'\"", [k, k]),
	"Prefix an alias name with alias/ (alias/aws/kinesis for the AWS managed key), or use the key ARN or key id",
	"https://docs.aws.amazon.com/kinesis/latest/APIReference/API_StartStreamEncryption.html") if {
	some name in resources_of_type("AWS::Kinesis::Stream")
	k := _pf_lit(name, "Properties.StreamEncryption.KeyId")
	is_string(k)
	k != ""
	not _pf_kinkif_ok(k)
}

_pf_kinkif_ok(k) if startswith(k, "arn:")

_pf_kinkif_ok(k) if startswith(k, "alias/")

_pf_kinkif_ok(k) if regex.match(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`, k)

_pf_kinkif_ok(k) if regex.match(`^mrk-[0-9a-fA-F]{32}$`, k)
