# plugin-gcp-cloudrun-policies

Rego policies for Google Cloud Run services, evaluated by the
[plugin-gcp-cloudrun](https://github.com/compliance-framework/plugin-gcp-cloudrun) CCF plugin.
Controls are CIS Controls v8 safeguards.

Each policy evaluates one Cloud Run **service**, reading its `template` settings (what every new
revision gets), and reports `violation` entries with an `id`. A policy that doesn't apply to a
service, or that is disabled, sets `skip_reason`, and the agent sends no Evidence for it.

## Policies

| File | Title | Controls | Violation ids | Applies to |
| --- | --- | --- | --- | --- |
| `cloudrun_restrict_ingress.rego` | Cloud Run service ingress should be limited to allowed settings | 4.1, 4.2, 12.2, 13.4, 13.7, 16.11 | `ingress_not_restricted` (`ingress`) | Services without an `ingress_exempt_service_label_keys` label |
| `cloudrun_deny_public_invoker.rego` | Cloud Run service should not be invokable by the public | 3.3, 6.8 | `public_iam_member` (`member`, `role`), `invoker_iam_disabled` | Services without a `public_invoker_exempt_service_label_keys` label |
| `cloudrun_deny_default_service_account.rego` | Cloud Run service should run as a dedicated service account | 4.7 | `default_service_account` (`service_account`, `project-default` when unset) | All services |
| `cloudrun_deny_plaintext_secret_env_vars.rego` | Cloud Run secret environment variables should come from Secret Manager | 3.11 | `plaintext_secret_env_var` (`container`, `name`) | All services |
| `cloudrun_require_cmek_for_scoped_services.rego` | Cloud Run service should use a customer-managed encryption key when in scope | 3.11 | `service_cmek_required` | Services with a `cmek_required_service_label_keys` label, or all with `require_cmek_for_all` |
| `cloudrun_require_binary_authorization.rego` | Cloud Run service should enforce Binary Authorization when in scope | 2.5 | `binauthz_not_enforced`, `binauthz_breakglass_used` | Services with a `binary_authorization_required_service_label_keys` label, or all with `require_binary_authorization_for_all` |
| `cloudrun_restrict_vpc_egress.rego` | Cloud Run service VPC egress should be limited to allowed settings | 3.1, 3.8, 6.8, 12.2, 13.6, 13.9 | `vpc_egress_not_allowed` (`egress`) | Services with VPC access (connector or Direct VPC) |

Names in brackets are the details reported with the id. `ingress` and `egress` are the effective
settings: an unset ingress counts as `INGRESS_TRAFFIC_ALL` and an unset egress as
`PRIVATE_RANGES_ONLY`, the API defaults.

## Input schema

The plugin evaluates one service at a time. The policies read these fields:

| Field | Type | Used by |
| --- | --- | --- |
| `input.service_context.labels` | object: the service's own GCP labels | Ingress and public invoker (exemptions), CMEK and Binary Authorization (scope) |
| `input.service_context.current.ingress` | string | `cloudrun_restrict_ingress` |
| `input.service_context.current.iam_bindings` | array of `{role, members}` | `cloudrun_deny_public_invoker` |
| `input.service_context.current.invoker_iam_disabled` | boolean | `cloudrun_deny_public_invoker` |
| `input.service_context.current.service_account` | string | `cloudrun_deny_default_service_account` |
| `input.service_context.current.env_vars` | array of `{container, name, has_literal_value}`, never the value | `cloudrun_deny_plaintext_secret_env_vars` |
| `input.service_context.current.encryption_key` | string | `cloudrun_require_cmek_for_scoped_services` |
| `input.service_context.current.binary_authorization_use_default` | boolean | `cloudrun_require_binary_authorization` |
| `input.service_context.current.binary_authorization_policy` | string | `cloudrun_require_binary_authorization` |
| `input.service_context.current.binary_authorization_breakglass_used` | boolean | `cloudrun_require_binary_authorization` |
| `input.service_context.current.vpc_access_configured` | boolean | `cloudrun_restrict_vpc_egress` |
| `input.service_context.current.vpc_egress` | string | `cloudrun_restrict_vpc_egress` |

The plugin also passes `input.service`, other identity fields, `has_secret_ref` and binding
conditions. No policy reads them: a public binding fails even if it has a condition.

## Policy data

Defaults live in [policies/data.json](policies/data.json).

| Key | Type | Default | Used by |
| --- | --- | --- | --- |
| `require_restricted_ingress` | boolean | `true` | `cloudrun_restrict_ingress` |
| `allowed_ingress_settings` | array of string | `["INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", "INGRESS_TRAFFIC_NONE"]` | `cloudrun_restrict_ingress` |
| `ingress_exempt_service_label_keys` | array of string | `["public-endpoint"]` | `cloudrun_restrict_ingress` |
| `require_non_public_invoker` | boolean | `true` | `cloudrun_deny_public_invoker` |
| `public_invoker_exempt_service_label_keys` | array of string | `["public-endpoint"]` | `cloudrun_deny_public_invoker` |
| `require_dedicated_service_account` | boolean | `true` | `cloudrun_deny_default_service_account` |
| `default_service_account_patterns` | array of string (regex) | `["-compute@developer\\.gserviceaccount\\.com$", "@appspot\\.gserviceaccount\\.com$"]` | `cloudrun_deny_default_service_account` |
| `require_secret_manager_for_secret_env_vars` | boolean | `true` | `cloudrun_deny_plaintext_secret_env_vars` |
| `secret_env_var_name_patterns` | array of string (regex) | `["(?i)(password\|passwd\|secret\|token\|api_?key\|private_?key\|credential)"]` | `cloudrun_deny_plaintext_secret_env_vars` |
| `require_cmek_for_all` | boolean | `false` | `cloudrun_require_cmek_for_scoped_services` |
| `cmek_required_service_label_keys` | array of string | `["confidential", "privacy"]` | `cloudrun_require_cmek_for_scoped_services` |
| `require_binary_authorization_for_all` | boolean | `false` | `cloudrun_require_binary_authorization` |
| `binary_authorization_required_service_label_keys` | array of string | `["production"]` | `cloudrun_require_binary_authorization` |
| `require_restricted_vpc_egress` | boolean | `true` | `cloudrun_restrict_vpc_egress` |
| `allowed_vpc_egress_settings` | array of string | `["ALL_TRAFFIC"]` | `cloudrun_restrict_vpc_egress` |

- The `require_*` switches without `_for_all` turn a check off. A disabled check is skipped.
- The CMEK and Binary Authorization checks have no switch. To turn one off, set its `*_for_all` key
  to `false` and its label key list to `[]`.
- A label list holds label **keys**. A service matches when it has the key, whatever its value,
  even an empty one: `public-endpoint=false` is still exempt.
- Patterns are [RE2](https://github.com/google/re2/wiki/Syntax) regular expressions. OPA treats an
  invalid pattern as no match, so test changed patterns before using them.

`policy_data` in the agent config overrides `data.json` key by key; a list is replaced, not merged.
Every agent config should mirror all of the keys, so the values in force are visible in one place:

```yaml
plugins:
  gcp_cloudrun:
    policies:
      - ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies:<version>
    policy_data:
      require_restricted_ingress: true
      allowed_ingress_settings: ['INGRESS_TRAFFIC_INTERNAL_ONLY', 'INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER', 'INGRESS_TRAFFIC_NONE']
      ingress_exempt_service_label_keys: ['public-endpoint']
      require_non_public_invoker: true
      public_invoker_exempt_service_label_keys: ['public-endpoint']
      require_dedicated_service_account: true
      default_service_account_patterns: ['-compute@developer\.gserviceaccount\.com$', '@appspot\.gserviceaccount\.com$']
      require_secret_manager_for_secret_env_vars: true
      secret_env_var_name_patterns: ['(?i)(password|passwd|secret|token|api_?key|private_?key|credential)']
      require_cmek_for_all: false
      cmek_required_service_label_keys: ['confidential', 'privacy']
      require_binary_authorization_for_all: false
      binary_authorization_required_service_label_keys: ['production']
      require_restricted_vpc_egress: true
      allowed_vpc_egress_settings: ['ALL_TRAFFIC']
```

## Development

Requires the [OPA CLI](https://www.openpolicyagent.org/docs/latest/cli/).

```shell
make test      # opa test policies
make validate  # opa check --strict policies
make build     # dist/bundle.tar.gz
make clean     # remove build output
```

CI also runs `opa fmt --list --fail policies` (fix with `opa fmt -w policies`) and
[Regal](https://www.openpolicyagent.org/projects/regal).

Test files ship in the bundle, and the agent compiles them with its embedded OPA (1.14.1 in agent
0.9.1), which can be older than the CLI. A test file it can't type-check stops the whole bundle from
loading. Assert with `count(violations) == 1` and `violations[{...}]`, not
`violations == {{...}: true}`.

To run the policies with a local agent, point the plugin's `policies` entry at this folder's
`dist/bundle.tar.gz`.

## Adding a policy

1. Agree the check, its controls and its violation ids in the control mapping.
2. Create `policies/cloudrun_<check_name>.rego` with package
   `compliance_framework.cloudrun_<check_name>` and `import rego.v1`.
3. Add the `# METADATA` block (`title`, `description`, `custom.controls`, `custom.schedule`) and
   `title` and `description` rules with the same text.
4. Add `risk_templates`. Every violation id must be in a `violation_ids` list, and every listed id
   must be produced by a rule.
5. Write `violation` rules with an `id` and the details that failed, and a `skip_reason` for when the
   check is disabled or the service is out of scope.
6. Put every parameter in `policies/data.json` with a conservative default, and in the tables above.
7. Add `policies/cloudrun_<check_name>_test.rego` in the same package: a pass, one failure per
   violation id with the exact result, disabled, out of scope, changed parameters, absent fields,
   metadata, and risk template ids.
8. Run `make test validate build`.

## Releasing

Merge the release-please pull request. It tags `vX.Y.Z`, and the release workflow publishes the
bundle to `ghcr.io/compliance-framework/plugin-gcp-cloudrun-policies`. Don't tag by hand.
