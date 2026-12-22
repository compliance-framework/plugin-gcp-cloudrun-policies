package compliance_framework.cloudrun_deny_default_service_account_test

import data.compliance_framework.cloudrun_deny_default_service_account
import rego.v1

patterns := ["-compute@developer\\.gserviceaccount\\.com$", "@appspot\\.gserviceaccount\\.com$"]

service(service_account) := {
	"service": {"name": "api"},
	"service_context": {"current": {"service_account": service_account}},
}

# A dedicated service account passes.
test_no_violation_when_dedicated_service_account if {
	violations := cloudrun_deny_default_service_account.violation with input as service("api@project-a.iam.gserviceaccount.com")
		with data.require_dedicated_service_account as true
		with data.default_service_account_patterns as patterns
	violations == {}
}

# An empty service account means the project default.
test_violation_when_service_account_empty if {
	violations := cloudrun_deny_default_service_account.violation with input as service("")
		with data.require_dedicated_service_account as true
		with data.default_service_account_patterns as patterns
	count(violations) == 1
	violations[{"id": "default_service_account", "service_account": "project-default"}]
}

# An absent service account field also means the project default.
test_violation_when_service_account_absent if {
	violations := cloudrun_deny_default_service_account.violation with input as {"service": {"name": "api"}, "service_context": {"current": {}}}
		with data.require_dedicated_service_account as true
		with data.default_service_account_patterns as patterns
	count(violations) == 1
}

# The Compute Engine default service account, named explicitly, is reported.
test_violation_when_compute_default_service_account if {
	sa := "123456789-compute@developer.gserviceaccount.com"
	violations := cloudrun_deny_default_service_account.violation with input as service(sa)
		with data.require_dedicated_service_account as true
		with data.default_service_account_patterns as patterns
	count(violations) == 1
	violations[{"id": "default_service_account", "service_account": sa}]
}

# Boundary: the pattern is anchored, so a dedicated account whose name merely
# contains "compute" is not reported, and the patterns come from data.
test_patterns_come_from_data if {
	not_default := cloudrun_deny_default_service_account.violation with input as service("compute-jobs@project-a.iam.gserviceaccount.com")
		with data.require_dedicated_service_account as true
		with data.default_service_account_patterns as patterns
	not_default == {}
	custom := cloudrun_deny_default_service_account.violation with input as service("shared@project-a.iam.gserviceaccount.com")
		with data.require_dedicated_service_account as true
		with data.default_service_account_patterns as ["^shared@"]
	count(custom) == 1
}

# The check can be switched off through policy data.
test_no_violation_when_check_disabled if {
	violations := cloudrun_deny_default_service_account.violation with input as service("")
		with data.require_dedicated_service_account as false
		with data.default_service_account_patterns as patterns
	violations == {}
}

test_policy_result_metadata_present if {
	cloudrun_deny_default_service_account.title != ""
	cloudrun_deny_default_service_account.description != ""
}

test_risk_template_maps_to_violation if {
	template := cloudrun_deny_default_service_account.risk_templates[0]
	template.violation_ids == ["default_service_account"]
}
