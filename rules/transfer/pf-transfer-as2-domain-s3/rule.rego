package cdk_preflight

import rego.v1

# CreateServer refuses AS2 on an EFS server ("AS2 protocol unsupported for Domain EFS").
violation contains make_diag_full("pf-transfer-as2-domain-s3", "ERROR", name,
	"Properties.Domain",
	"Protocols includes AS2 with Domain EFS; CreateServer fails with \"AS2 protocol unsupported for Domain EFS\"",
	"Use Domain S3 (the default) for the AS2 server, and keep EFS users on a separate SFTP, FTPS or FTP server; Domain cannot be changed after the server is created",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	"AS2" in _pf_transferlib_protocols(name)
	_pf_lit(name, "Properties.Domain") == "EFS"
}
