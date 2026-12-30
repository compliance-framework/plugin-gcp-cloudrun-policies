# METADATA
# title: Cloud Run service should not be invokable by the public
# description: Cloud Run services should not grant any role to allUsers or allAuthenticatedUsers, and should keep the IAM invoker check on, so that only named principals can call them. Services with a public invoker exemption label are skipped.
# custom:
#   controls:
#     - "3.3"
#     - "6.8"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_deny_public_invoker

import rego.v1

title := "Cloud Run service should not be invokable by the public"

description := "Cloud Run services should not grant any role to allUsers or allAuthenticatedUsers, and should keep the IAM invoker check on, so that only named principals can call them. Services with a public invoker exemption label are skipped."

risk_templates := [
	{
		"name": "Cloud Run IAM policy grants public access",
		"title": "Cloud Run service public access risk",
		"statement": "The service's IAM policy grants a role to allUsers or allAuthenticatedUsers, so anyone on the internet or with any Google account can use that role on the service.",
		"likelihood_hint": "high",
		"impact_hint": "high",
		"violation_ids": ["public_iam_member"],
		"threat_refs": [{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-732",
			"title": "Incorrect Permission Assignment for Critical Resource",
			"url": "https://cwe.mitre.org/data/definitions/732.html",
		}],
		"remediation": {
			"title": "Remove public members from the service's IAM policy",
			"description": "Remove the allUsers and allAuthenticatedUsers members from every binding on the service and grant the role to named principals instead.",
			"tasks": [
				{"title": "Identify the users and service accounts that need to call the service"},
				{"title": "Grant them the Cloud Run Invoker role on the service"},
				{"title": "Remove allUsers and allAuthenticatedUsers from the service's IAM bindings"},
				{"title": "If the service is approved to be public, record the approval and add a public invoker exemption label to it"},
				{"title": "Re-run policy evaluation to confirm no public member remains"},
			],
		},
	},
	{
		"name": "Cloud Run IAM invoker check disabled",
		"title": "Cloud Run service unauthenticated invocation risk",
		"statement": "The IAM invoker check is turned off, so Cloud Run accepts every request that reaches the service whatever its IAM policy says.",
		"likelihood_hint": "high",
		"impact_hint": "high",
		"violation_ids": ["invoker_iam_disabled"],
		"threat_refs": [{
			"system": "https://cwe.mitre.org",
			"external_id": "CWE-306",
			"title": "Missing Authentication for Critical Function",
			"url": "https://cwe.mitre.org/data/definitions/306.html",
		}],
		"remediation": {
			"title": "Turn the IAM invoker check back on",
			"description": "Re-enable the Cloud Run Invoker IAM check on the service so that callers need the invoker role.",
			"tasks": [
				{"title": "Grant the Cloud Run Invoker role to the principals that call the service"},
				{"title": "Re-enable the invoker IAM check on the service"},
				{"title": "If the service is approved to be public, record the approval and add a public invoker exemption label to it"},
				{"title": "Re-run policy evaluation to confirm the check is on"},
			],
		},
	},
]

current := object.get(input, ["service_context", "current"], {})

labels := object.get(input, ["service_context", "labels"], {})

public_members := {"allUsers", "allAuthenticatedUsers"}

exempt if {
	some key in data.public_invoker_exempt_service_label_keys # regal ignore:unresolved-reference
	key in object.keys(labels)
}

skip_reason := "Public invoker check is disabled" if data.require_non_public_invoker == false # regal ignore:unresolved-reference

skip_reason := "Service is exempt from the public invoker check by label" if {
	data.require_non_public_invoker # regal ignore:unresolved-reference
	exempt
}

violation[{"id": "public_iam_member", "member": member, "role": role}] if {
	data.require_non_public_invoker # regal ignore:unresolved-reference
	not exempt
	some binding in object.get(current, "iam_bindings", [])
	some member in object.get(binding, "members", [])
	member in public_members
	role := object.get(binding, "role", "")
}

violation[{"id": "invoker_iam_disabled"}] if {
	data.require_non_public_invoker # regal ignore:unresolved-reference
	not exempt
	object.get(current, "invoker_iam_disabled", false) != false
}
