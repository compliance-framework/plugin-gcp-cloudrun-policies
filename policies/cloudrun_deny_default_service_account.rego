# METADATA
# title: Cloud Run service should run as a dedicated service account
# description: Cloud Run services should run as a dedicated service account instead of a project default one, which is shared between workloads and often has broad roles. An unset service account counts as the project default, because Cloud Run then uses the Compute Engine default service account.
# custom:
#   controls:
#     - "4.7"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_deny_default_service_account

import rego.v1

title := "Cloud Run service should run as a dedicated service account"

description := "Cloud Run services should run as a dedicated service account instead of a project default one, which is shared between workloads and often has broad roles. An unset service account counts as the project default, because Cloud Run then uses the Compute Engine default service account."

risk_templates := [{
	"name": "Cloud Run service uses a default service account",
	"title": "Cloud Run service excessive privilege risk",
	"statement": "The service runs as a project default service account, which other workloads share and which often holds broad project roles, so a compromised container can reach far more than the service needs.",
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
		"title": "Run the service as a dedicated service account",
		"description": "Create a user-managed service account for the service, grant it only the roles the service needs, and deploy a new revision that runs as it.",
		"tasks": [
			{"title": "List the Google Cloud APIs and resources the service uses"},
			{"title": "Create a service account for the service and grant it only the roles it needs"},
			{"title": "Set it as the service's service account and deploy a new revision"},
			{"title": "Re-run policy evaluation to confirm the service account"},
		],
	},
}]

current := object.get(input, ["service_context", "current"], {})

configured_service_account := object.get(current, "service_account", "")

default_service_account := "project-default" if configured_service_account == ""

default_service_account := configured_service_account if {
	configured_service_account != ""
	some pattern in data.default_service_account_patterns # regal ignore:unresolved-reference
	regex.match(pattern, configured_service_account)
}

skip_reason := "Default service account check is disabled" if data.require_dedicated_service_account == false # regal ignore:unresolved-reference

violation[{"id": "default_service_account", "service_account": default_service_account}] if {
	data.require_dedicated_service_account # regal ignore:unresolved-reference
}
