package compliance_framework.cloudrun_deny_public_invoker_test

import data.compliance_framework.cloudrun_deny_public_invoker
import rego.v1

service(public_members, invoker_iam_disabled, labels) := {
	"service": {"name": "api"},
	"service_context": {
		"current": {"is_public": public_members != [], "invoker_iam_disabled": invoker_iam_disabled},
		"iam": {"public_members": public_members},
		"labels": labels,
	},
}

# A service with only named callers and the invoker check on passes.
test_no_violation_when_not_public if {
	violations := cloudrun_deny_public_invoker.violation with input as service([], false, {})
		with data.require_non_public_invoker as true
		with data.public_invoker_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

# Each public member is reported on its own.
test_violation_when_public_iam_member if {
	violations := cloudrun_deny_public_invoker.violation with input as service(["allAuthenticatedUsers", "allUsers"], false, {})
		with data.require_non_public_invoker as true
		with data.public_invoker_exempt_service_label_keys as ["public-endpoint"]
	count(violations) == 2
	violations[{"id": "public_iam_member", "member": "allAuthenticatedUsers"}]
	violations[{"id": "public_iam_member", "member": "allUsers"}]
}

# Turning the IAM invoker check off makes the service public without any binding.
test_violation_when_invoker_iam_disabled if {
	violations := cloudrun_deny_public_invoker.violation with input as service([], true, {})
		with data.require_non_public_invoker as true
		with data.public_invoker_exempt_service_label_keys as ["public-endpoint"]
	count(violations) == 1
	violations[{"id": "invoker_iam_disabled"}]
}

# Missing IAM data and flags read as not public.
test_no_violation_when_iam_absent if {
	violations := cloudrun_deny_public_invoker.violation with input as {"service": {"name": "api"}, "service_context": {"current": {}}}
		with data.require_non_public_invoker as true
		with data.public_invoker_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

# A service with an exemption label key passes.
test_no_violation_when_exempt_label_present if {
	violations := cloudrun_deny_public_invoker.violation with input as service(["allUsers"], true, {"public-endpoint": "true"})
		with data.require_non_public_invoker as true
		with data.public_invoker_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

# The check can be switched off through policy data.
test_no_violation_when_check_disabled if {
	violations := cloudrun_deny_public_invoker.violation with input as service(["allUsers"], true, {})
		with data.require_non_public_invoker as false
		with data.public_invoker_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

test_policy_result_metadata_present if {
	cloudrun_deny_public_invoker.title != ""
	cloudrun_deny_public_invoker.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_deny_public_invoker.risk_templates[0]
	template.violation_ids == ["public_iam_member", "invoker_iam_disabled"]
}
