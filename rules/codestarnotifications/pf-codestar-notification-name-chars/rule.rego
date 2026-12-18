package cdk_preflight

import rego.v1

# CreateNotificationRule matches the whole Name against [A-Za-z0-9\-_ ]+$ ("n.1" and "x ルール" are
# rejected, api-probe 2026-12-18). The registry schema has the same pattern without a leading ^, so a
# validator that searches the pattern accepts any name that ends in an allowed character.
violation contains make_diag_full("pf-codestar-notification-name-chars", "ERROR", name,
	"Properties.Name",
	sprintf("Name '%s' has a character other than letters, digits, spaces, - and _; CreateNotificationRule rejects it (\"Member must satisfy regular expression pattern: [A-Za-z0-9\\-_ ]+$\")", [n]),
	"Use only ASCII letters, digits, spaces, hyphens and underscores in the notification rule's Name (replace dots, slashes, colons and the like with -)",
	"https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html") if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	n != ""
	not regex.match(`^[A-Za-z0-9\-_ ]+$`, n)
}
