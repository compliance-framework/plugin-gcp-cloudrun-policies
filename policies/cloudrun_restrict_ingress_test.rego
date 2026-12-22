package compliance_framework.cloudrun_restrict_ingress_test

import data.compliance_framework.cloudrun_restrict_ingress
import rego.v1

allowed := ["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "INGRESS_TRAFFIC_NONE"]

service(ingress, labels) := {
	"service": {"name": "api"},
	"service_context": {"current": {"ingress": ingress}, "labels": labels},
}

# An internal-only service passes.
test_no_violation_when_ingress_internal if {
	violations := cloudrun_restrict_ingress.violation with input as service("INGRESS_TRAFFIC_INTERNAL_ONLY", {})
		with data.require_restricted_ingress as true
		with data.allowed_ingress_settings as allowed
		with data.ingress_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

# A service open to all traffic is reported with its setting.
test_violation_when_ingress_all if {
	violations := cloudrun_restrict_ingress.violation with input as service("INGRESS_TRAFFIC_ALL", {})
		with data.require_restricted_ingress as true
		with data.allowed_ingress_settings as allowed
		with data.ingress_exempt_service_label_keys as ["public-endpoint"]
	count(violations) == 1
	violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_ALL"}]
}

# Unset ingress serves all traffic, so it fails as INGRESS_TRAFFIC_ALL.
test_violation_when_ingress_absent if {
	violations := cloudrun_restrict_ingress.violation with input as {"service": {"name": "api"}, "service_context": {"current": {}}}
		with data.require_restricted_ingress as true
		with data.allowed_ingress_settings as allowed
		with data.ingress_exempt_service_label_keys as ["public-endpoint"]
	count(violations) == 1
	violations[{"id": "ingress_not_restricted", "ingress": "INGRESS_TRAFFIC_ALL"}]
}

# Boundary: the allowed list decides. A value on the list passes; the same
# value fails once it is taken off.
test_allowed_list_is_respected if {
	on_list := cloudrun_restrict_ingress.violation with input as service("INGRESS_TRAFFIC_ALL", {})
		with data.require_restricted_ingress as true
		with data.allowed_ingress_settings as ["INGRESS_TRAFFIC_ALL"]
		with data.ingress_exempt_service_label_keys as []
	on_list == {}
	off_list := cloudrun_restrict_ingress.violation with input as service("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", {})
		with data.require_restricted_ingress as true
		with data.allowed_ingress_settings as ["INGRESS_TRAFFIC_INTERNAL_ONLY"]
		with data.ingress_exempt_service_label_keys as []
	count(off_list) == 1
}

# A service with an exemption label key passes, even with an empty value.
test_no_violation_when_exempt_label_present if {
	violations := cloudrun_restrict_ingress.violation with input as service("INGRESS_TRAFFIC_ALL", {"public-endpoint": ""})
		with data.require_restricted_ingress as true
		with data.allowed_ingress_settings as allowed
		with data.ingress_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

# The check can be switched off through policy data.
test_no_violation_when_check_disabled if {
	violations := cloudrun_restrict_ingress.violation with input as service("INGRESS_TRAFFIC_ALL", {})
		with data.require_restricted_ingress as false
		with data.allowed_ingress_settings as allowed
		with data.ingress_exempt_service_label_keys as ["public-endpoint"]
	violations == {}
}

test_policy_result_metadata_present if {
	cloudrun_restrict_ingress.title != ""
	cloudrun_restrict_ingress.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_restrict_ingress.risk_templates[0]
	template.violation_ids == ["ingress_not_restricted"]
}
