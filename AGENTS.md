# Repository guidelines

## Backward compatibility

Backward compatibility is not a goal of this project. Do not consider backward compatibility unless the user explicitly asks for it.

## Permission policies

- Never hardcode permission policies in implementation code. Define all built-in policies in the `default` group of `extensions/default-config.json`. If the schema cannot express an intended policy, stop and ask the user how to proceed.
- Never implicitly allow environment variables. Explicitly list each variable a policy uses in the declaring group's `allowedEnvironmentVariables`.
- Never commit changes to `.pi/config/permission-groups.json` unless the user explicitly asks you to do so.

## Sandbox executor

- Never add sandbox executor preflight checks or probing in this extension. Delegate this to the sandbox runtime.

## Machine-specific rule for `zpan-mba2022`

When the local machine's name is `zpan-mba2022`:

- Skip all sandbox-related tests when running local testing. For sandbox-related testing, only truct CI.
- Don't run any command with `sandbox-exec` locally. When you need a temporary probe, use a temporary branch and temporary CI job. Delete that branch after the probe.
- Don't trust any probing/testing result from a local run of `sandbox-exec` or the sandbox runtime.

## Changelog

For future versions in `docs/changelog.md` and `docs/changelog.zh-CN.md`:

- Format each version section title as `## [<version_number>] - <YYYY-MM-DD>`.
- Categorize entries under `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, and `Security` (omitting empty categories).
- Write unreleased changes under a top `## [Unreleased]` section, and change it to the actual version number and date during the releasing procedure.

## Release readiness

When preparing a release of either this extension or the sandbox runtime:

- First create and push a branch named `release/v<version_number>`.
- Do all release preparation and make all release-related changes on that branch:
  - For extension releases only, verify compatibility with the latest `pi2.nvim` API. If the extension is incompatible, update it without waiting for further approval and repeat verification until compatibility is confirmed.
  - Never modify `pi2.nvim` itself unless the user explicitly asks you to do so.
  - Check whether the sandbox runtime's upstream has a new release or version tag since our last sandbox runtime release. If it has, integrate the upstream changes while preserving our additions and intentional behavior changes. Verify that the upstream functionality and our customizations still work together.
  - Run CI on the release branch. Keep fixing issues and rerunning CI until all checks pass, unless user requests ignoring CI result.
  - After fixing all CI issues, merge the release branch into `main` without asking for further approval.
  - After finishing merging the release branch into `main`, automatically run the publish workflow (create and publish the release) without asking for further approval.
