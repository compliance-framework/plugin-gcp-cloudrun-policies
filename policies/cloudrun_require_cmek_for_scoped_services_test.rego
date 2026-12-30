package compliance_framework.cloudrun_require_cmek_for_scoped_services

import rego.v1

# A service encrypted with a customer-managed key.
compliant_current := {"encryption_key": "projects/example/locations/europe-west1/keyRings/run/cryptoKeys/run"}

service(fields, labels) := {"service_context": {
	"current": object.union(compliant_current, fields),
	"labels": labels,
}}

# The same service with one field missing from the summary.
service_without(field, labels) := {"service_context": {
	"current": object.remove(compliant_current, [field]),
	"labels": labels,
}}

test_no_violation_when_scoped_service_has_a_key if {
	violation == {} with input as service({}, {"confidential": "true"})
	not skip_reason with input as service({}, {"confidential": "true"})
}

test_violation_when_scoped_service_has_no_key if {
	every key in ["confidential", "privacy"] {
		violations := violation with input as service({"encryption_key": ""}, {key: ""})
		count(violations) == 1
		violations[{"id": "service_cmek_required"}]
		not skip_reason with input as service({"encryption_key": ""}, {key: ""})
	}
}

test_violation_when_encryption_key_field_is_absent if {
	violations := violation with input as service_without("encryption_key", {"confidential": "true"})
	count(violations) == 1
	violations[{"id": "service_cmek_required"}]
	not skip_reason with input as service_without("encryption_key", {"confidential": "true"})
}

test_no_violation_when_service_is_out_of_scope if {
	unlabelled := service({"encryption_key": ""}, {"team": "orders"})
	violation == {} with input as unlabelled
	skip_reason == "Service is not in scope for CMEK" with input as unlabelled
}

test_violation_when_required_for_all if {
	unlabelled := service({"encryption_key": ""}, {})
	violations := violation with input as unlabelled
		with data.require_cmek_for_all as true
		with data.cmek_required_service_label_keys as []
	count(violations) == 1
	violations[{"id": "service_cmek_required"}]
	not skip_reason with input as unlabelled
		with data.require_cmek_for_all as true
		with data.cmek_required_service_label_keys as []
}

test_violation_when_label_key_is_configured if {
	violations := violation with input as service({"encryption_key": ""}, {"team": "orders"})
		with data.cmek_required_service_label_keys as ["team"]
	count(violations) == 1
}

# This check has no enable switch: with no scope configured it is off.
test_no_violation_when_check_is_disabled if {
	labelled := service({"encryption_key": ""}, {"confidential": "true"})
	violation == {} with input as labelled
		with data.require_cmek_for_all as false
		with data.cmek_required_service_label_keys as []
	skip_reason == "Service is not in scope for CMEK" with input as labelled
		with data.require_cmek_for_all as false
		with data.cmek_required_service_label_keys as []
}

test_policy_result_metadata_present if {
	title != ""
	description != ""
}

test_risk_template_maps_to_violation if {
	produced := {v.id | some v, _ in violation} with input as service({"encryption_key": ""}, {"confidential": "true"})
	mapped := {id |
		some template in risk_templates
		some id in template.violation_ids
	}
	produced == mapped
}
