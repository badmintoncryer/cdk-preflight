package cdk_preflight

import rego.v1

# 私的 DNS 名前空間の Name は Cloud Map の書式（^(?!arn:)[!-~]{1,253}$）を通っても、ホストゾーンを作る
# Route 53 が各ラベルを 1〜63 文字に制限する（2026-12-13 実測: 64 文字のラベルは DomainLabelTooLong、
# "a..b" は DomainLabelEmpty で、どちらも操作が FAIL して CREATE_FAILED）。末尾の 1 つのドットは
# 完全修飾名の書き方なので空ラベルとして数えない（測っていない形は判定しない）。

_pf_sd_pnlabel_labels(n) := split(trim_suffix(n, "."), ".")

violation contains make_diag_full("pf-servicediscovery-private-namespace-name-label", "ERROR", name,
	"Properties.Name",
	sprintf("Each label of a private DNS namespace name is limited to 63 characters, but \"%s\" has %d", [l, count(l)]),
	"Split the long label with dots or shorten it to 63 characters or fewer; Route 53 creates the namespace's hosted zone under this name and rejects longer labels",
	"https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DomainNameFormat.html") if {
	some name in resources_of_type("AWS::ServiceDiscovery::PrivateDnsNamespace")
	n := _pf_sd_str(name, "Name")
	_pf_sd_printable_ascii(n)
	some l in _pf_sd_pnlabel_labels(n)
	count(l) > 63
}

violation contains make_diag_full("pf-servicediscovery-private-namespace-name-label", "ERROR", name,
	"Properties.Name",
	sprintf("Private DNS namespace name \"%s\" has an empty label (two dots in a row, or a leading dot)", [n]),
	"Remove the doubled or leading dot; Route 53 creates the namespace's hosted zone under this name and rejects empty labels",
	"https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DomainNameFormat.html") if {
	some name in resources_of_type("AWS::ServiceDiscovery::PrivateDnsNamespace")
	n := _pf_sd_str(name, "Name")
	_pf_sd_printable_ascii(n)
	some l in _pf_sd_pnlabel_labels(n)
	l == ""
}
