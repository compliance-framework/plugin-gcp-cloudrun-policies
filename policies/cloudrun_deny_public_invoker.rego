# METADATA
# title: Cloud Run service should not be invocable by allUsers or allAuthenticatedUsers
# description: Cloud Run services should not grant any role to allUsers or allAuthenticatedUsers, and should keep the IAM invoker check on, so only named principals can call them, unless the service carries an exemption label.
# custom:
#   controls:
#     - cis-controls-v8-3.3
#     - cis-controls-v8-6.8
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_deny_public_invoker

import rego.v1

title := "Cloud Run service should not be invocable by allUsers or allAuthenticatedUsers"

description := "Cloud Run services should not grant any role to allUsers or allAuthenticatedUsers, and should keep the IAM invoker check on, so only named principals can call them, unless the service carries an exemption label."

risk_templates := [{
	"name": "Cloud Run service publicly invocable",
	"title": "Cloud Run service unauthenticated access risk",
	"statement": "Anyone on the internet, or any Google account, can invoke the service, so its data and side effects are exposed to unintended callers.",
	"likelihood_hint": "high",
	"impact_hint": "high",
	"violation_ids": ["public_iam_member", "invoker_iam_disabled"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-306",
		"title": "Missing Authentication for Critical Function",
		"url": "https://cwe.mitre.org/data/definitions/306.html",
	}],
	"remediation": {
		"title": "Require authenticated, named callers",
		"description": "Remove allUsers and allAuthenticatedUsers from the service's IAM policy, turn the IAM invoker check back on, and grant roles/run.invoker only to the principals that need it. If the service is meant to be public, add the exemption label.",
		"tasks": [
			{"title": "Remove allUsers and allAuthenticatedUsers bindings from the service IAM policy"},
			{"title": "Re-enable the IAM invoker check on the service"},
			{"title": "Grant roles/run.invoker to named service accounts or groups"},
			{"title": "For an intentionally public service, add an exemption label key from public_invoker_exempt_service_label_keys"},
			{"title": "Re-run policy evaluation to confirm the service is no longer public"},
		],
	},
}]

service_context := object.get(input, "service_context", {})

current := object.get(service_context, "current", {})

labels := object.get(service_context, "labels", {})

exempt if {
	some key in data.public_invoker_exempt_service_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, null) != null
}

violation[{"id": "public_iam_member", "member": member}] if {
	data.require_non_public_invoker == true # regal ignore:unresolved-reference
	not exempt
	some member in object.get(object.get(service_context, "iam", {}), "public_members", [])
}

violation[{"id": "invoker_iam_disabled"}] if {
	data.require_non_public_invoker == true # regal ignore:unresolved-reference
	not exempt
	current.invoker_iam_disabled == true
}
