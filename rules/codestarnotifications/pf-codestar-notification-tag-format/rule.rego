package cdk_preflight

import rego.v1

# CreateNotificationRule: "Map keys must satisfy constraint: [Member must have length less than or
# equal to 128, ..., Member must satisfy regular expression pattern: ^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$]"
# and the same for map values with 256. The registry schema types Tags as a map of strings with no
# bounds.
_pf_csntf_doc := "https://docs.aws.amazon.com/codestar-notifications/latest/APIReference/API_CreateNotificationRule.html"

_pf_csntf_tags(name) := tags if {
	props := input.resources[name].properties
	is_object(props)
	tags := object.get(props, "Tags", null)
	is_object(tags)
}

_pf_csntf_chars(s) if regex.match(`^[\p{L}\p{Z}\p{N}_.:/=+\-@]*$`, s)

violation contains make_diag_full("pf-codestar-notification-tag-format", "ERROR", name,
	"Properties.Tags",
	sprintf("The value of tag '%s' is %d characters; CodeStar Notifications accepts at most 256 (\"Map value must satisfy constraint: [Member must have length less than or equal to 256\")", [k, count(v)]),
	"Shorten the tag value to 256 characters or fewer",
	_pf_csntf_doc) if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some k, v in _pf_csntf_tags(name)
	_pf_is_lit(v)
	is_string(v)
	count(v) > 256
}

violation contains make_diag_full("pf-codestar-notification-tag-format", "ERROR", name,
	"Properties.Tags",
	sprintf("Tag key '%s' is %d characters; CodeStar Notifications accepts at most 128 (\"Map keys must satisfy constraint: [Member must have length less than or equal to 128\")", [k, count(k)]),
	"Shorten the tag key to 128 characters or fewer",
	_pf_csntf_doc) if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some k, _ in _pf_csntf_tags(name)
	count(k) > 128
}

violation contains make_diag_full("pf-codestar-notification-tag-format", "ERROR", name,
	"Properties.Tags",
	sprintf("Tag '%s' = '%s' has a character outside letters, digits, spaces and _ . : / = + - @; CodeStar Notifications rejects it (\"Member must satisfy regular expression pattern: ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$\")", [k, v]),
	"Remove or replace the other characters (for example # * , ; & or quotes) in the tag key and value",
	_pf_csntf_doc) if {
	some name in resources_of_type("AWS::CodeStarNotifications::NotificationRule")
	some k, v in _pf_csntf_tags(name)
	_pf_csntf_bad(k, v)
}

_pf_csntf_bad(k, _) if not _pf_csntf_chars(k)

_pf_csntf_bad(_, v) if {
	_pf_is_lit(v)
	is_string(v)
	not _pf_csntf_chars(v)
}
