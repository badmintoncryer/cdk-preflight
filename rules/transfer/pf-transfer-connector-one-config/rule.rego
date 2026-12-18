package cdk_preflight

import rego.v1

# CreateConnector takes exactly one of As2Config and SftpConfig: with neither it fails
# ("One of As2Config or SftpConfig must be specified"), with both ("Only one of As2Config
# or SftpConfig must be specified"). The registry schema makes both optional.
violation contains make_diag_full("pf-transfer-connector-one-config", "ERROR", name,
	"Properties",
	"The connector has neither As2Config nor SftpConfig; CreateConnector fails with \"One of As2Config or SftpConfig must be specified\"",
	"Add SftpConfig (UserSecretId and TrustedHostKeys) for an SFTP partner, or As2Config (the local and partner profiles, Compression, EncryptionAlgorithm, SigningAlgorithm) for an AS2 partner",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateConnector.html") if {
	some name in resources_of_type("AWS::Transfer::Connector")
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "As2Config", "__pf_absent") == "__pf_absent"
	object.get(props, "SftpConfig", "__pf_absent") == "__pf_absent"
}

violation contains make_diag_full("pf-transfer-connector-one-config", "ERROR", name,
	"Properties.As2Config",
	"The connector has both As2Config and SftpConfig; CreateConnector fails with \"Only one of As2Config or SftpConfig must be specified\"",
	"Keep the config of the partner's protocol and drop the other; a partner reached over both AS2 and SFTP needs two connectors",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateConnector.html") if {
	some name in resources_of_type("AWS::Transfer::Connector")
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "As2Config", "__pf_absent") != "__pf_absent"
	object.get(props, "SftpConfig", "__pf_absent") != "__pf_absent"
	not props.As2Config.__conditional
	not props.SftpConfig.__conditional
}
