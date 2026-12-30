package compliance_framework.cloudrun_deny_default_service_account

import rego.v1

# A service with a dedicated service account.
compliant_current := {"service_account": "orders@example.iam.gserviceaccount.com"}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

test_no_violation_when_service_account_is_dedicated if {
	violation == {} with input as service({}, {})
	not skip_reason with input as service({}, {})
}

test_violation_when_service_account_is_a_default_one if {
	every account in ["123456789-compute@developer.gserviceaccount.com", "example@appspot.gserviceaccount.com"] {
		violations := violation with input as service({"service_account": account}, {})
		count(violations) == 1
		violations[{"id": "default_service_account", "service_account": account}]
	}
}

test_violation_when_service_account_is_unset if {
	violations := violation with input as service({"service_account": ""}, {})
	count(violations) == 1
	violations[{"id": "default_service_account", "service_account": "project-default"}]
}

test_violation_when_service_account_field_is_absent if {
	violations := violation with input as service_without("service_account", {})
	count(violations) == 1
	violations[{"id": "default_service_account", "service_account": "project-default"}]
	not skip_reason with input as service_without("service_account", {})
}

test_violation_when_account_matches_several_patterns if {
	violations := violation with input as service({}, {})
		with data.default_service_account_patterns as ["^orders@", "gserviceaccount"]
	count(violations) == 1
	violations[{"id": "default_service_account", "service_account": "orders@example.iam.gserviceaccount.com"}]
}

test_no_violation_when_account_matches_no_configured_pattern if {
	violation == {} with input as service({"service_account": "1-compute@developer.gserviceaccount.com"}, {})
		with data.default_service_account_patterns as ["^shared-"]
}

test_violation_when_unset_and_there_are_no_patterns if {
	violations := violation with input as service({"service_account": ""}, {})
		with data.default_service_account_patterns as []
	count(violations) == 1
}

test_no_violation_when_check_is_disabled if {
	violation == {} with input as service({"service_account": ""}, {})
		with data.require_dedicated_service_account as false
	skip_reason == "Default service account check is disabled" with input as service({"service_account": ""}, {})
		with data.require_dedicated_service_account as false
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service({"service_account": ""}, {})
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
