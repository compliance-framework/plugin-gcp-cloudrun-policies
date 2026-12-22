package compliance_framework.cloudrun_restrict_vpc_egress_test

import data.compliance_framework.cloudrun_restrict_vpc_egress
import rego.v1

service(configured, egress) := {
	"service": {"name": "api"},
	"service_context": {"current": {"vpc_access_configured": configured, "vpc_egress": egress}},
}

# A VPC-attached service sending all traffic through the VPC passes.
test_no_violation_when_all_traffic if {
	violations := cloudrun_restrict_vpc_egress.violation with input as service(true, "ALL_TRAFFIC")
		with data.require_restricted_vpc_egress as true
		with data.allowed_vpc_egress_settings as ["ALL_TRAFFIC"]
	violations == {}
}

# A VPC-attached service routing only private ranges is reported.
test_violation_when_private_ranges_only if {
	violations := cloudrun_restrict_vpc_egress.violation with input as service(true, "PRIVATE_RANGES_ONLY")
		with data.require_restricted_vpc_egress as true
		with data.allowed_vpc_egress_settings as ["ALL_TRAFFIC"]
	count(violations) == 1
	violations[{"id": "vpc_egress_not_allowed", "egress": "PRIVATE_RANGES_ONLY"}]
}

# An unset egress on a VPC-attached service reads as PRIVATE_RANGES_ONLY.
test_violation_when_egress_absent if {
	violations := cloudrun_restrict_vpc_egress.violation with input as {"service": {"name": "api"}, "service_context": {"current": {"vpc_access_configured": true}}}
		with data.require_restricted_vpc_egress as true
		with data.allowed_vpc_egress_settings as ["ALL_TRAFFIC"]
	count(violations) == 1
	violations[{"id": "vpc_egress_not_allowed", "egress": "PRIVATE_RANGES_ONLY"}]
}

# A service with no VPC access is out of scope for this check.
test_no_violation_when_no_vpc_access if {
	violations := cloudrun_restrict_vpc_egress.violation with input as service(false, "")
		with data.require_restricted_vpc_egress as true
		with data.allowed_vpc_egress_settings as ["ALL_TRAFFIC"]
	violations == {}
}

# Boundary: the allowed list decides.
test_allowed_list_is_respected if {
	violations := cloudrun_restrict_vpc_egress.violation with input as service(true, "PRIVATE_RANGES_ONLY")
		with data.require_restricted_vpc_egress as true
		with data.allowed_vpc_egress_settings as ["ALL_TRAFFIC", "PRIVATE_RANGES_ONLY"]
	violations == {}
}

# The check can be switched off through policy data.
test_no_violation_when_check_disabled if {
	violations := cloudrun_restrict_vpc_egress.violation with input as service(true, "PRIVATE_RANGES_ONLY")
		with data.require_restricted_vpc_egress as false
		with data.allowed_vpc_egress_settings as ["ALL_TRAFFIC"]
	violations == {}
}

test_policy_result_metadata_present if {
	cloudrun_restrict_vpc_egress.title != ""
	cloudrun_restrict_vpc_egress.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_restrict_vpc_egress.risk_templates[0]
	template.violation_ids == ["vpc_egress_not_allowed"]
}
