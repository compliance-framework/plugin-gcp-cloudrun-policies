# plugin-gcp-cloudrun-policies

Rego policies for Google Cloud Run services, evaluated by
[plugin-gcp-cloudrun](https://github.com/compliance-framework/plugin-gcp-cloudrun) through the CCF
agent. Each policy answers one question about one service and emits violations with an `id`.

The checks and their CIS Controls v8 safeguards come from the signed-off control mapping
`cis-v8-cloudrun-control-mapping.md` (ticket folder `tickets/feat/gcp-cloudrun`). The CIS GCP
Foundation Benchmark has no Cloud Run section, so the checks follow Google's Cloud Run security
guidance, and the safeguards for ingress and egress are the ones Google's Security Command
Center Compliance Manager maps them to.

The plugin runs every policy path containing `gcp-cloudrun-policies` against every service, so
keep that string in this repository's name.

## Policies

| File | Title | Controls (CIS v8) | Violation ids | Applies to |
| --- | --- | --- | --- | --- |
| `cloudrun_restrict_ingress.rego` | Cloud Run service ingress should be restricted to allowed sources | 4.1, 4.2, 12.2, 13.4, 13.7, 16.11 | `ingress_not_restricted` | Every service without an `ingress_exempt_service_label_keys` label |
| `cloudrun_deny_public_invoker.rego` | Cloud Run service should not be invocable by allUsers or allAuthenticatedUsers | 3.3, 6.8 | `public_iam_member`, `invoker_iam_disabled` | Every service without a `public_invoker_exempt_service_label_keys` label |
| `cloudrun_deny_default_service_account.rego` | Cloud Run service should run as a dedicated service account | 4.7 | `default_service_account` | Every service |
| `cloudrun_deny_plaintext_secret_env_vars.rego` | Cloud Run secret environment variables should come from Secret Manager | 3.11 | `plaintext_secret_env_var` | Every service |
| `cloudrun_require_cmek_for_scoped_services.rego` | Cloud Run service should use a customer-managed encryption key for scoped services | 3.11 | `service_cmek_required` | Services with a `cmek_required_service_label_keys` label, or all with `require_cmek_for_all` |
| `cloudrun_require_binary_authorization.rego` | Cloud Run service should enforce Binary Authorization for scoped services | 2.5 | `binauthz_not_enforced`, `binauthz_breakglass_used` | Services with a `binary_authorization_required_service_label_keys` label, or all with `require_binary_authorization_for_all` |
| `cloudrun_restrict_vpc_egress.rego` | Cloud Run service VPC egress should match the allowed settings | 3.1, 3.8, 6.8, 12.2, 13.6, 13.9 | `vpc_egress_not_allowed` | Services with VPC access (connector or Direct VPC) |

Violations that name a thing carry it: `ingress`, `member`, `service_account` (or
`project-default`), `container` and `name`, `egress`.

## Input

The plugin passes one service at a time. The policies read:

| Path | Type | Meaning |
| --- | --- | --- |
| `input.service_context.current.ingress` | string | Effective ingress; absent reads as `INGRESS_TRAFFIC_ALL` |
| `input.service_context.iam.public_members` | array of string | `allUsers` / `allAuthenticatedUsers` members of any binding |
| `input.service_context.current.invoker_iam_disabled` | bool | The IAM invoker check is off |
| `input.service_context.current.service_account` | string | Revision service account; empty or absent means the project default |
| `input.service_context.current.plaintext_env_vars` | array of `{container, name}` | Env vars set to a literal value (names only, never values) |
| `input.service_context.current.uses_cmek` | bool | The template sets a CMEK key |
| `input.service_context.current.binary_authorization_enforced` | bool | Default or named Binary Authorization policy |
| `input.service_context.current.binary_authorization_breakglass` | bool | A breakglass justification is set |
| `input.service_context.current.vpc_access_configured` | bool | A connector or Direct VPC interface is set |
| `input.service_context.current.vpc_egress` | string | Effective egress; absent reads as `PRIVATE_RANGES_ONLY` |
| `input.service_context.labels` | object | Service labels; scoping and exemptions match on label **keys** |

`input.service` holds the service's identity (`name`, `project_id`, `location`,
`resource_name`); see the plugin README for the full input.

## Policy data

| Key | Type | Default | Used by |
| --- | --- | --- | --- |
| `require_restricted_ingress` | boolean | `true` | `cloudrun_restrict_ingress` |
| `allowed_ingress_settings` | array of string | `["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "INGRESS_TRAFFIC_NONE"]` | `cloudrun_restrict_ingress` |
| `ingress_exempt_service_label_keys` | array of string | `["public-endpoint"]` | `cloudrun_restrict_ingress` |
| `require_non_public_invoker` | boolean | `true` | `cloudrun_deny_public_invoker` |
| `public_invoker_exempt_service_label_keys` | array of string | `["public-endpoint"]` | `cloudrun_deny_public_invoker` |
| `require_dedicated_service_account` | boolean | `true` | `cloudrun_deny_default_service_account` |
| `default_service_account_patterns` | array of regex | `["-compute@developer\\.gserviceaccount\\.com$", "@appspot\\.gserviceaccount\\.com$"]` | `cloudrun_deny_default_service_account` |
| `require_secret_manager_for_secret_env_vars` | boolean | `true` | `cloudrun_deny_plaintext_secret_env_vars` |
| `secret_env_var_name_patterns` | array of regex | `["(?i)(password\|passwd\|secret\|token\|api_?key\|private_?key\|credential)"]` | `cloudrun_deny_plaintext_secret_env_vars` |
| `require_cmek_for_all` | boolean | `false` | `cloudrun_require_cmek_for_scoped_services` |
| `cmek_required_service_label_keys` | array of string | `["confidential", "privacy"]` | `cloudrun_require_cmek_for_scoped_services` |
| `require_binary_authorization_for_all` | boolean | `false` | `cloudrun_require_binary_authorization` |
| `binary_authorization_required_service_label_keys` | array of string | `["production"]` | `cloudrun_require_binary_authorization` |
| `require_restricted_vpc_egress` | boolean | `true` | `cloudrun_restrict_vpc_egress` |
| `allowed_vpc_egress_settings` | array of string | `["ALL_TRAFFIC"]` | `cloudrun_restrict_vpc_egress` |

Mirror every key of `policies/data.json` in each agent config's `policy_data`, which overrides it.
Agent 0.9.7 was seen to apply `data.json` from a locally mounted bundle; that has not been checked
for a bundle pulled from a registry, so don't rely on it. A policy whose parameters are missing, or
whose `require_<check>` switch is `false`, finds no violations, and the agent reports that as
**satisfied**. The plugin README has a `policy_data` block with these defaults.

## Development

```shell
make test       # opa test policies
make validate   # opa check --strict policies
make build      # dist/bundle.tar.gz
```

CI also runs [Regal](https://docs.styra.com/regal) with the shared CCF config from
`compliance-framework/workflows`.

Test files ship in the bundle and the agent compiles them with its embedded OPA (1.14.1 in agent
0.9.1), which can be older than the CLI. A test file it can't type-check stops the whole bundle from
loading. Assert with `count(violations) == 1` and `violations[{...}]`, not `violations == {{...}: true}`.

## Releasing

- Releases come from release-please PRs: merging one tags `vX.Y.Z` and publishes the bundle to
  `ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies`.
- Release candidates (`vX.Y.Z-rcN`) come from the `cut-prerelease` workflow.

## Adding a policy

1. Add the check to the control mapping and get it signed off.
2. Create `policies/cloudrun_<check>.rego` with `package compliance_framework.cloudrun_<check>`,
   `import rego.v1`, a `# METADATA` block (`title`, `description`, `custom.controls`,
   `custom.schedule`) matching the module's `title` and `description`, and `risk_templates`
   listing every violation id.
3. Read input with `object.get` and a default. Put every threshold, list or switch in
   `policies/data.json` and read it as `data.<key>` with `# regal ignore:unresolved-reference`.
4. Add `policies/cloudrun_<check>_test.rego`: a pass, one test per violation id with the exact
   result, the check disabled, each data boundary, the field absent, and the metadata and
   risk-template tests.
5. Add the key to this README, the plugin README's `policy_data` block and the local-dev agent
   configs.
