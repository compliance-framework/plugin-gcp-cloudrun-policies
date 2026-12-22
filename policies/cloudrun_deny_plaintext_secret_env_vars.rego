# METADATA
# title: Cloud Run secret environment variables should come from Secret Manager
# description: Environment variables whose names look like secrets should reference Secret Manager instead of holding a literal value in the Cloud Run service configuration, where anyone who can read the service can see it.
# custom:
#   controls:
#     - cis-controls-v8-3.11
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_deny_plaintext_secret_env_vars

import rego.v1

title := "Cloud Run secret environment variables should come from Secret Manager"

description := "Environment variables whose names look like secrets should reference Secret Manager instead of holding a literal value in the Cloud Run service configuration, where anyone who can read the service can see it."

risk_templates := [{
	"name": "Cloud Run secret stored as plain environment variable",
	"title": "Cloud Run secret exposure risk",
	"statement": "A secret is stored as a literal environment variable in the service configuration, so anyone with read access to the service, or to its deployment history, can read it, and it cannot be rotated or audited centrally.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["plaintext_secret_env_var"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-312",
		"title": "Cleartext Storage of Sensitive Information",
		"url": "https://cwe.mitre.org/data/definitions/312.html",
	}],
	"remediation": {
		"title": "Move the secret to Secret Manager",
		"description": "Store the value in Secret Manager, grant the service's service account access to it, and reference the secret from the environment variable instead of a literal value. Rotate the exposed value.",
		"tasks": [
			{"title": "Create a Secret Manager secret holding the value"},
			{"title": "Grant the service account roles/secretmanager.secretAccessor on the secret"},
			{"title": "Change the environment variable to reference the secret"},
			{"title": "Rotate the value that was stored in plain text"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(object.get(input, "service_context", {}), "current", {})

violation[{"container": object.get(env, "container", ""), "id": "plaintext_secret_env_var", "name": env.name}] if {
	data.require_secret_manager_for_secret_env_vars == true # regal ignore:unresolved-reference
	some env in object.get(current, "plaintext_env_vars", [])
	some pattern in data.secret_env_var_name_patterns # regal ignore:unresolved-reference
	regex.match(pattern, env.name)
}
