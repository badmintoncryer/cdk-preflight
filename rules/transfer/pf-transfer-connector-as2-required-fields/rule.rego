package cdk_preflight

import rego.v1

# The registry schema leaves every As2Config field optional, but CreateConnector refuses an AS2
# connector without Compression, EncryptionAlgorithm or SigningAlgorithm
# ("Compression is required in As2Config"; measured for each of the three).
violation contains make_diag_full("pf-transfer-connector-as2-required-fields", "ERROR", name,
	sprintf("Properties.As2Config.%s", [k]),
	sprintf("As2Config has no %s; CreateConnector fails with \"%s is required in As2Config\"", [k, k]),
	sprintf("Set As2Config.%s explicitly: Compression ZLIB or DISABLED, EncryptionAlgorithm AES128_CBC / AES192_CBC / AES256_CBC (or NONE only for an HTTPS partner URL), SigningAlgorithm SHA256 / SHA384 / SHA512 (or NONE); CreateConnector has no default for them", [k]),
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_As2ConnectorConfig.html") if {
	some name in resources_of_type("AWS::Transfer::Connector")
	cfg := input.resources[name].properties.As2Config
	is_object(cfg)
	not _pf_marker(cfg)
	not cfg.__conditional
	some k in ["Compression", "EncryptionAlgorithm", "SigningAlgorithm"]
	object.get(cfg, k, "__pf_absent") == "__pf_absent"
}
