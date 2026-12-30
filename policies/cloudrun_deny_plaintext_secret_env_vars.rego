# METADATA
# title: Cloud Run secret environment variables should come from Secret Manager
# description: Cloud Run environment variables whose names look like secrets should reference Secret Manager instead of holding a literal value, which anyone who can view the service configuration can read. The value itself is never collected or reported.
# custom:
#   controls:
#     - "3.11"
#   schedule: "0 */6 * * *"
package compliance_framework.cloudrun_deny_plaintext_secret_env_vars

import rego.v1

title := "Cloud Run secret environment variables should come from Secret Manager"

description := "Cloud Run environment variables whose names look like secrets should reference Secret Manager instead of holding a literal value, which anyone who can view the service configuration can read. The value itself is never collected or reported."

risk_templates := [{
	"name": "Cloud Run plaintext secret in environment variable",
	"title": "Cloud Run service secret disclosure risk",
	"statement": "An environment variable that looks like a secret holds a literal value, so anyone who can view the service or its revisions can read the secret, and it is neither rotated nor audited as one.",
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
		"title": "Move the value to Secret Manager",
		"description": "Store the value in Secret Manager and make the environment variable reference the secret instead of a literal value.",
		"tasks": [
			{"title": "Rotate the exposed secret, because its old value stays readable in earlier revisions"},
			{"title": "Store the new value in Secret Manager"},
			{"title": "Grant the service's service account the Secret Manager Secret Accessor role on the secret"},
			{"title": "Replace the literal value of the environment variable with a reference to the secret and deploy a new revision"},
			{"title": "Re-run policy evaluation to confirm the variable uses a secret reference"},
		],
	},
}]

current := object.get(input, ["service_context", "current"], {})

looks_secret(name) if {
	some pattern in data.secret_env_var_name_patterns # regal ignore:unresolved-reference
	regex.match(pattern, name)
}

skip_reason := "Plaintext secret environment variable check is disabled" if data.require_secret_manager_for_secret_env_vars == false # regal ignore:unresolved-reference

violation[{"container": container, "id": "plaintext_secret_env_var", "name": name}] if {
	data.require_secret_manager_for_secret_env_vars # regal ignore:unresolved-reference
	some env_var in object.get(current, "env_vars", [])
	object.get(env_var, "has_literal_value", false) != false
	name := object.get(env_var, "name", "")
	looks_secret(name)
	container := object.get(env_var, "container", "")
}
