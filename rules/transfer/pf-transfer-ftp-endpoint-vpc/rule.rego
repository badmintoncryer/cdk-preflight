package cdk_preflight

import rego.v1

# CreateServer refuses FTP and FTPS on a public endpoint, which is also the default when
# EndpointType is omitted ("FTP and FTPS protocols unsupported for EndpointType PUBLIC").
violation contains make_diag_full("pf-transfer-ftp-endpoint-vpc", "ERROR", name,
	"Properties.EndpointType",
	sprintf("Protocols %v with EndpointType PUBLIC%s; CreateServer fails with \"FTP and FTPS protocols unsupported for EndpointType PUBLIC\"", [sort(ftp), how]),
	"Set EndpointType to VPC with EndpointDetails (VpcId and SubnetIds; add AddressAllocationIds for FTPS clients on the internet, which FTP cannot use), or serve internet clients over SFTP on a separate PUBLIC server",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_CreateServer.html") if {
	some name in resources_of_type("AWS::Transfer::Server")
	ftp := _pf_transferlib_protocols(name) & {"FTP", "FTPS"}
	count(ftp) > 0
	_pf_transferlib_endpoint(name) == "PUBLIC"
	how := _pf_transferftpep_how(name)
}

_pf_transferftpep_how(name) := " (the default, EndpointType is omitted)" if _pf_transferlib_absent(name, "EndpointType")

_pf_transferftpep_how(name) := "" if not _pf_transferlib_absent(name, "EndpointType")
