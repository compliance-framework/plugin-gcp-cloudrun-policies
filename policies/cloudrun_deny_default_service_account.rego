# METADATA
# title: Cloud Run service should run as a dedicated service account
# description: Cloud Run services should run as a dedicated, least-privilege service account, not the project's default Compute Engine or App Engine service account. An unset service account means the project default and fails.
# custom:
#   controls:
#     - cis-controls-v8-4.7
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_deny_default_service_account

import rego.v1

title := "Cloud Run service should run as a dedicated service account"

description := "Cloud Run services should run as a dedicated, least-privilege service account, not the project's default Compute Engine or App Engine service account. An unset service account means the project default and fails."

risk_templates := [{
	"name": "Cloud Run service uses default service account",
	"title": "Cloud Run service excessive privilege risk",
	"statement": "The service runs as a default service account, which is shared across workloads and often holds broad project roles, so a compromise of the service reaches far more than it needs.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["default_service_account"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-250",
		"title": "Execution with Unnecessary Privileges",
		"url": "https://cwe.mitre.org/data/definitions/250.html",
	}],
	"remediation": {
		"title": "Give the service its own service account",
		"description": "Create a service account for the service, grant it only the roles the service needs, and deploy the service with it.",
		"tasks": [
			{"title": "Create a dedicated service account for the service"},
			{"title": "Grant it only the roles the service needs"},
			{"title": "Redeploy the service with the new service account"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(object.get(input, "service_context", {}), "current", {})

service_account := object.get(current, "service_account", "")

# No service account set: the revision runs as the project default.
violation[{"id": "default_service_account", "service_account": "project-default"}] if {
	data.require_dedicated_service_account == true # regal ignore:unresolved-reference
	service_account == ""
}

violation[{"id": "default_service_account", "service_account": service_account}] if {
	data.require_dedicated_service_account == true # regal ignore:unresolved-reference
	service_account != ""
	some pattern in data.default_service_account_patterns # regal ignore:unresolved-reference
	regex.match(pattern, service_account)
}
