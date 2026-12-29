# AGENTS.md — cdk-preflight

Guide for AI agents (and humans) working on this repository.

## The rules are not here

The rules, the tools that prove them right, and the guide for adding and fixing them live in
[aws-preflight-rules](https://github.com/badmintoncryer/aws-preflight-rules) ([AGENTS.md](https://github.com/badmintoncryer/aws-preflight-rules/blob/main/AGENTS.md)).
terraform-provider-preflight uses the same rules. This repository is the CDK side: the loader, the CLI, the quota check, the GitHub Action, and the releases to npm and PyPI.

- A false positive or a missing rule: fix it in aws-preflight-rules, and send reporters there.
- `rules.lock.json` names the commit of aws-preflight-rules that this package ships. `scripts/fetch-rules.sh` checks it out into `.rules/` (gitignored) and packs it, as part of every build.
- `rules-update` looks for a newer commit once a day and keeps one pull request open (`rules/update`) that lists what was added, changed and removed. Nothing ships until a maintainer merges it. New rules make a minor release (`feat:`), corrections a patch (`fix:`).
- To try rules that are not on its `main` yet: `npm run bundle` in a checkout of aws-preflight-rules, then `CDKPF_RULES_DIR=<that checkout> npx projen build` here.

## What this package is

Rules are Rego documents evaluated by `@aws/cloudformation-validate` (the engine bundled inside `aws-cdk-lib` >= 2.267.0). The loader (`src/index.ts`) only selects rules and registers them with the CDK validation machinery.

`src/private/conditions.ts`, `enforce.ts` and `quota.ts` also exist in aws-preflight-rules, because its tools have to judge what CDK users will see. The ones here are the originals. After changing them, copy them there.

**The quota check reads the account; it never assumes one.** `checkQuotas: true` (`src/private/quota.ts`, AWS calls in `quota-worker.ts`) is the one feature that makes synth talk to AWS, and it stays opt-in. Its rules: (a) the threshold is the account's *applied* quota (`GetServiceQuota`, falling back to the default only when the account has no applied value), never a constant; (b) demand is summed in TypeScript over every stack and nested stack that targets the same account × Region, because Rego sees one template; (c) only resources that the deployed template (`GetTemplate`) does not already have are counted, so a redeploy is never double-counted — the misses this leaves (`Condition`-gated resources, the overlap during a replacement) are on the false-negative side by choice; (d) when the check cannot see the account — no credentials, missing permissions, credentials for another account than the stack's — it emits one `pf-quota-check-skipped` warning and lets synth proceed, so opting in never breaks a CI without credentials. A new quota joins only if the template determines its count without guessing and its usage has a read API. Its proof is not `verify-rule.sh` of aws-preflight-rules (which treats quota errors as scaffolding noise, rightly for rules): unit tests in `test/quota.test.ts` pin both sides of every threshold (`used + new == quota` passes, `+1` fails), and `bench/verify-quota.sh` fills the bench account's usage to the limit and shows the check firing and the real deploy failing with the quota error. Two traps it already hit (2026-10-16): writing under `cdk.out` from `validate()` fails synth with `IllegalPluginOperation` once a file already exists there (the cache is written after `app.synth()` instead), and parallel creation slips past the EIP quota (4 of 5 used + two parallel `AWS::EC2::EIP` both succeed), so the fail fixture chains its resources with `DependsOn`. Evidence: `bench 2026-10-16 us-east-1 quota=5 used=4: 1 EIP -> synth clean, CREATE_COMPLETE; 2 chained EIPs -> pf-quota-elastic-ips-per-region, deploy "The maximum number of addresses has been reached." (ROLLBACK_COMPLETE)`.

**The calls of `AwsCustomResource` are checked against the API model, not one by one.** `src/private/api-calls.ts` compares them with `data/api` (made by aws-preflight-rules from aws/api-models-aws). What the model can prove (required, type, length, range, pattern) is an ERROR. What AWS may have added since (names of services, APIs and parameters, enum values) is a WARN, like any allow-list that grows. Rules with `cfn: false` whose type only the API has are shipped as `callOnly`: `callResources` turns a call into a resource of that type for a second pass, where only these rules count. Evidence: `bench 2026-12-29 us-east-1: AwsCustomResource ssm:PutParameter without Value, with a Description of 1,025 characters, a map for Tags -> CREATE_FAILED "failed to satisfy constraint"; Description of 1,024 -> CREATE_COMPLETE; dynamodb:PutItem without the sort key -> CREATE_FAILED "Missing the key sk in the item"`. On the 1,006 calls in the integration tests of aws-cdk, all of the findings are real mistakes in three tests.

## Repository layout

```
rules.lock.json             # which commit of aws-preflight-rules is shipped
src/index.ts                # Preflight.apply / PreflightOptions (jsii surface: keep minimal)
src/cli.ts                  # npx cdk-preflight init / check
src/private/enforce.ts      # enforce-mode plugin (calls the engine directly)
src/private/quota.ts        # opt-in quota check, with its AWS calls in quota-worker.ts
src/private/api-calls.ts    # the API calls of AwsCustomResource
data/api/                   # GENERATED from model/api of the pinned rules and GITIGNORED, but shipped: the limits of the AWS API
src/rules.generated.ts      # GENERATED from the pinned rules and GITIGNORED: `npx projen bundle-rules` (runs in preCompile)
scripts/                    # fetch, pack and update the rules; the smoke test of the published package
action.yml, action/         # the pull request report Action
bench/perf.ts               # speed of the plugin
bench/verify-quota.sh       # real-deploy proof of the quota check (needs an AWS account; not part of CI)
```

## Commands

| Task | Command |
|---|---|
| Generate src/rules.generated.ts (gitignored) | `npx projen bundle-rules` |
| Regenerate docs/rules.md + README (the release does it on main) | `npx projen bundle-docs` |
| Unit tests | `npx jest` |
| Full build (jsii, lint, tests, package) | `npx projen build` |
| Install the packed tarball into a scratch app | `CI=true npx projen package:js && npx projen smoke` |

`.projenrc.ts` generates the workflows, `package.json` and the lockfile. Change it, then run `npx projen`.

## Known engine facts

- Custom rule diagnostics carry `source: "CUSTOM"`; schema checks are `SCHEMA` (e.g. `F3034`), cfn-lint-derived rules are `CFN_LINT`.
- The CDK plugin path downgrades every finding to a warning; `@aws-cdk/core:validateAgainstDefaultRules` does not promote them (confirmed inert in aws-cdk-lib 2.267.0). This is why `enforce` mode exists — and why it is the default (`enforce: false` opts into warn-only reporting).
- The engine validates instance/node types **against the deploy region** when one is supplied via `validateDetailed(tpl, { pseudoParameterOverrides: { region } })` — `E3628` ('trn1.32xlarge' is not valid for region 'ap-northeast-1'), measured 2026-09-03. Without a region it validates against the union of all regions and emits `I9003`. The enforce plugin passes the region whenever the app's env is concrete, so region-availability rules for instance types belong to the engine, not this pack.
- **Rule compilation cost scales with the number of custom modules, not their total size** (measured 2026-09-11): 1,775 modules / 2.0MB of Rego compile in 6.2s; the same rules concatenated into 38 service-level modules compile in 1.0s and produce identical diagnostics. `src/private/enforce.ts#mergeRuleModules` therefore loads one module per service. Module boundaries carry no semantics in Rego — every rule is `package cdk_preflight`, so the whole pack is one namespace whether or not it is concatenated, and a diagnostic's `ruleId` comes from `make_diag_full`, never from the module name. The flip side is that a helper named the same in two rules has *always* merged silently into one incremental definition; `bundle-rules` now fails on any top-level name owned by two modules (`nameCollisions`), and shared definitions belong in `rules/_lib/`.
- **Constructing a second `RegoEngine` in one process degrades super-linearly unless the previous one is freed first** (measured 2026-09-11): 3.8s -> 11.2s -> 22.1s for three identical engines; calling `engine.free()` *before* building the next one gives 3.5s -> 0.4s -> 0.5s (the WASM module stays warm). `src/private/enforce.ts` therefore keeps a single-slot engine cache and frees the old engine before compiling a new rule set.
- **`validateDetailed(tpl, { disableBuiltinRules: true })` skips the engine's own rules**: first validate of a 70-resource template drops from 3.27s to 0.22s (measured 2026-09-11). The enforce plugin passes it whenever `strict` is off, because the CDK built-in plugin already evaluates those rules on the same template and we discard their diagnostics anyway.
- **Probe scripts that load the engine outside jest never exit on their own** and were found spinning at 100% CPU an hour later (measured 2026-09-05). End ad-hoc `ts-node` probes with `process.exit(0)` and wrap them in `perl -e 'alarm 300; exec @ARGV'`.
