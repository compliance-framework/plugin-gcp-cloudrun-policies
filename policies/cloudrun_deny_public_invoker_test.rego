package compliance_framework.cloudrun_deny_public_invoker

import rego.v1

# A service only a named service account can invoke.
compliant_current := {
	"iam_bindings": [{
		"role": "roles/run.invoker",
		"members": ["serviceAccount:caller@example.iam.gserviceaccount.com"],
	}],
	"invoker_iam_disabled": false,
}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

public_binding(member) := {"iam_bindings": [{"role": "roles/run.invoker", "members": [member]}]}

test_no_violation_when_only_named_principals_can_invoke if {
	violation == {} with input as service({}, {})
	not skip_reason with input as service({}, {})
}

test_no_violation_when_there_are_no_bindings if {
	violation == {} with input as service({"iam_bindings": []}, {})
}

test_violation_when_member_is_public if {
	every member in ["allUsers", "allAuthenticatedUsers"] {
		violations := violation with input as service(public_binding(member), {})
		count(violations) == 1
		violations[{"id": "public_iam_member", "member": member, "role": "roles/run.invoker"}]
	}
}

test_violation_when_role_is_not_invoker if {
	bindings := [{"role": "roles/run.viewer", "members": ["allUsers"], "condition": "request.time < timestamp('2030-01-01T00:00:00Z')"}]
	violations := violation with input as service({"iam_bindings": bindings}, {})
	count(violations) == 1
	violations[{"id": "public_iam_member", "member": "allUsers", "role": "roles/run.viewer"}]
}

test_violation_when_several_bindings_are_public if {
	bindings := [
		{"role": "roles/run.invoker", "members": ["allUsers", "allAuthenticatedUsers", "user:a@example.com"]},
		{"role": "roles/run.viewer", "members": ["allUsers"]},
	]
	violations := violation with input as service({"iam_bindings": bindings}, {})
	count(violations) == 3
	violations[{"id": "public_iam_member", "member": "allUsers", "role": "roles/run.invoker"}]
	violations[{"id": "public_iam_member", "member": "allAuthenticatedUsers", "role": "roles/run.invoker"}]
	violations[{"id": "public_iam_member", "member": "allUsers", "role": "roles/run.viewer"}]
}

test_violation_when_invoker_iam_check_is_off if {
	violations := violation with input as service({"invoker_iam_disabled": true}, {})
	count(violations) == 1
	violations[{"id": "invoker_iam_disabled"}]
}

# The mapping fails neither field when unset, so absence is not a finding or a skip.
test_no_violation_when_field_is_absent if {
	every field in ["iam_bindings", "invoker_iam_disabled"] {
		violation == {} with input as service_without(field, {})
		not skip_reason with input as service_without(field, {})
	}
}

test_no_violation_when_check_is_disabled if {
	public_service := service(object.union(public_binding("allUsers"), {"invoker_iam_disabled": true}), {})
	violation == {} with input as public_service with data.require_non_public_invoker as false
	skip_reason == "Public invoker check is disabled" with input as public_service
		with data.require_non_public_invoker as false
}

test_no_violation_when_service_is_exempt if {
	exempt_service := service(object.union(public_binding("allUsers"), {"invoker_iam_disabled": true}), {"public-endpoint": ""})
	violation == {} with input as exempt_service
	skip_reason == "Service is exempt from the public invoker check by label" with input as exempt_service
}

test_no_violation_when_service_is_exempt_and_check_is_disabled if {
	exempt_service := service(public_binding("allUsers"), {"public-endpoint": "true"})
	violation == {} with input as exempt_service with data.require_non_public_invoker as false
	skip_reason == "Public invoker check is disabled" with input as exempt_service
		with data.require_non_public_invoker as false
}

test_violation_when_label_is_not_an_exemption if {
	labelled := service(public_binding("allUsers"), {"public-endpoint": "true"})
	violations := violation with input as labelled with data.public_invoker_exempt_service_label_keys as []
	count(violations) == 1
	not skip_reason with input as labelled with data.public_invoker_exempt_service_label_keys as []
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service(object.union(public_binding("allUsers"), {"invoker_iam_disabled": true}), {})
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
