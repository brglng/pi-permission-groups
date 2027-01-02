# Version history

Each entry records the requirements and design of a release. Add new versions
at the top.

## [0.38.0] - 2027-01-02

### Added

- Add built-in `allowRead` rules in `default.sandbox.filesystem` (`extensions/default-config.json`) for non-credential Git and system SSH client configuration files read by `git commit` and `git push` (`~/.gitconfig`, `~/.config/git/config`, `~/.config/git/ignore`, `~/.config/git/attributes`, `~/.gitignore`, `~/.gitignore_global`, `~/.gitattributes`, `/etc/gitconfig`, `/etc/ssh/ssh_config`, `/etc/ssh/ssh_config.d`, and `/etc/ssh/ssh_known_hosts`), with generic canonicalized symlink handling for shipped non-project deny/read-only rules and a generic security guard that withholds built-in `allowRead` grants when targets involve hardlinks, special files, cyclic symlinks, or any non-root restricted path or delegated restriction across policy layers.

### Changed

- Lower default `ai-reviewer` context budgets from `maxContextTokens: 500000` / `maxContextBytes: 536870912` to `maxContextTokens: 64000` / `maxContextBytes: 256000` to keep review latency bounded in long sessions while leaving ample room for preserved base system prompt tool descriptions, `repoRules`, current-turn context, human approvals, and multi-turn history (still automatically clamped to the model's `contextWindow` and `inputLimits.maxRequestBytes`, and configurable upwards when needed).
- Preserve system prompt `<tools>` descriptions and `<rules>` usage guidelines (including extension-provided tools) in `ReviewContext.systemPrompt` and `ai-reviewer`'s `baseContext.baseSystemPrompt`—capturing clean `before_agent_start` `event.systemPromptOptions` (omitting `sections` and `forceSystemPrompt`) merged with live `pi.getActiveTools()`/`pi.getAllTools()`, falling back to `ctx.getSystemPromptOptions()` or the `session_start` snapshot—while continuing to exclude runtime `before_agent_start` extension injections and explicitly clarifying to the reviewer that those tools belong only to the reviewed session's context as reference, not to the reviewer itself.

## [0.37.0] - 2027-01-02

### Added

- Capture the session's original base system prompt at `session_start` (excluding `before_agent_start` extension injections and extension tool snippets/guidelines) plus `AGENTS.md` and other repository rule files (`RepoRuleFile` on `ReviewContext.systemPrompt` / `ReviewContext.repoRules`), placing them under a leading `baseContext` section ahead of `evidence` and `request` for `ai-reviewer` while treating `repoRules` as repository-controlled guidance that cannot override hard denies or grant direct high-risk authorization.
- Track session-local human approval history (`HumanApprovalRecord`, covering `ask` prompts with `once`/`session` scope and custom denial reasons as well as `isHuman: true` reviewers such as `pi2.nvim`) and active session grant summaries (`activeSessionGrants`) on `ReviewContext`, and supply them as dedicated `humanApprovals` / `activeSessionGrants` evidence sections for `ai-reviewer`.
- Add Chinese user-facing classifier reason descriptions (`AI_REVIEWER_CLASSIFIER_REASON_DESCRIPTIONS_ZH`) and localized classifier rationale/escalation/truncation messages when running in a Chinese locale, and instruct chat-model `ai-reviewer` calls to write `rationale` in the current environment language while keeping JSON keys and enum values in English.

### Changed

- Collect full active-branch history (`getBranch()` preferred over compaction-trimmed `buildContextEntries()`) of raw `userMessages` and `toolCalls` for `ai-reviewer`, and prune older `toolCalls` and earlier `userMessages` before `repoRules` (supplemental → global/ancestor → workspace), `baseSystemPrompt`, current-turn `toolCalls`, `humanApprovals`/`activeSessionGrants`, UTF-8 byte-aware head+tail truncation of the latest `userMessage`, and oversized `request` fields across both `maxContextTokens` and `maxContextBytes` limits.
- Dynamically clamp `ai-reviewer` effective context budgets against both `model.contextWindow` (including prompt-repetition headroom for `llama-cpp-classify`) and `model.inputLimits.maxRequestBytes` (reserving request/question framing overhead), and raise the default `maxContextBytes` from `240000` to `536870912` (512 MiB) so auto-detected model limits govern by default.

### Security

- Unconditionally exclude raw `toolResult` output text from `ai-reviewer` evidence payloads to eliminate indirect prompt-injection (judge-injection) vectors from untrusted tool output.

## [0.36.0] - 2027-01-02

### Added

- Support pre-launch model-requested authorization, reviewer chains (with required `reason`), human approval prompts (once and session grants, TUI/`pi2.nvim`/subagent relay), and runtime grant wiring for `sandboxAccess.unixSockets` (exact literal paths on macOS; `'*'` wildcard on Linux/Android with fail-closed narrower-deny checks) and `sandboxAccess.unauthenticatedSocksProxy` (`${PI_PERMISSION_GROUPS_SANDBOX_SOCKS_ENDPOINT}`, `127.0.0.1:*`, or exact `127.0.0.1:<port>`, layered with live runtime `CONNECT` checks).
- Add capability-aware 3-tier (`exact` / `fuzzy` / `none`) denial diagnostics and recovery guidance across `filesystem`, `unixSockets`, and `unauthenticatedSocksProxy` backed by `@brglng/sandbox-runtime` `InvocationDiagnostics` (`capabilities`), avoiding Tier-3 noise when a backend supports exact/fuzzy diagnostics and no denial occurred.
- Add optional `reason?: string` on `ReviewRequest` variants `sandbox.filesystem`, `sandbox.unixSockets`, and `sandbox.unauthenticatedSocksProxy` in `@brglng/pi-permission-groups/api`.

### Changed

- Replace the `filesystemAccess` tool parameter with unified `sandboxAccess` (`{ filesystem? }` on non-shell confined tools; `{ filesystem?, unixSockets?, unauthenticatedSocksProxy? }` on shell tools).
- Decouple the built-in optional `${SSH_AUTH_SOCK}` Unix socket rule in `default.sandbox.unixSockets` from `sandbox.filesystem` read decisions so delegating `unixSockets: "default.sandbox"` works even when `sandbox.filesystem` defaults to `review` or denies paths outside the workspace (while preserving all `sandbox.unixSockets` policy checks, `allowedEnvironmentVariables` validation, and unaliased socket verification).

### Fixed

- Align `/permission-groups get sandbox.unixSockets <path>` with runtime `unixSocketPaths()` verification so concrete-path lookups match `${SSH_AUTH_SOCK}` only when it resolves to an existing, unaliased, single-link Unix socket.

### Security

- Detect project policy loosening when a project config enables or loosens optional environment-backed `sandbox.unixSockets` rules (such as delegating `unixSockets: "default.sandbox"` for `${SSH_AUTH_SOCK}` when the global policy does not allow it, or dropping a global restriction on the active socket path), preventing silent trust-refresh escalation.
- Restore `"./.ssh": "deny"` and `"~/.ssh": "deny"` in `extensions/default-config.json` (removing redundant per-key `id_*` denials under `.ssh`) and carve out verified exact regular-file `denyWrite` exceptions for `~/.ssh/config`, `~/.ssh/authorized_keys`, `~/.ssh/known_hosts`, `~/.ssh/allowed_signers`, and standard `.pub` public keys.

## [0.35.0] - 2026-12-31

### Added

- Add `/permission-groups get [<type>[.<subtype>] [<pattern> [<param-pattern>]]]` to dynamically inspect the active configuration (including the session layer, delegation chains, and untrusted project clamping) for both concrete inputs and glob/wildcard patterns, reporting the exact matched rule, declaring group, source file path, and 1-based line number (with separate `read`/`write` reporting for `sandbox.filesystem`).
- Support full configuration routing parity in `/permission-groups set` (including `ask`, bare and `<group>.<chain>` reviewer chains, `<group>.<type>` and bare `<type>` delegations to `<defaultGroup>.<type>`, `userShell` session rules, custom policy targets on supported scopes, and `sandbox` / `sandbox.<subtype>` shorthands).

### Changed

- Validate sandbox backend expressibility and runtime support (compiled filesystem rules, Unix socket allowlists/overlaps/platform support, and `unauthenticatedSocksProxy` runtime support) during policy loading and `/permission-groups set` session updates, reporting `PolicyConfigurationError` directly to the user instead of failing at tool execution time to the model.
- Add `"tool_search": "review"` to the built-in `default.tool` policy in `extensions/default-config.json`.
- Overhaul `/permission-groups` slash command syntax and completions to `/permission-groups get ...`, `/permission-groups set <type>[.<subtype>] [<pattern> [<param-pattern>]] <target>`, and `/permission-groups <yolo|enforce>`, restricting `yolo` and `enforce` to bare `<type>[.<subtype>]` (and bare `/permission-groups yolo|enforce`).
- Reserve `get` and `set` in `registerSlashCommand`.

### Removed

- Remove `PolicyTypeDefinition.slashCommand` (`PolicyTypeSlashCommand`, `PolicySlashCommandContext`) from `@brglng/pi-permission-groups/api`; custom slash subcommands now use `registerSlashCommand` / `registerSlashCommands`.

### Fixed

- Harden subagent permission state relay against transient `Live parent permission state is unavailable.` failures under parent/child load: raise `stateTimeoutMs` from `1500ms` to `5000ms` (`10000ms` initial server frame timeout), add bounded retry with backoff on transient timeouts/disconnects while keeping fast-fail on `ENOENT`/`ECONNREFUSED` and explicit `null` responses, and raise `serveApprovals` connection caps (`128` active sockets with a dedicated `64`-connection cap for pending approvals so approval dialogs cannot starve `state` lookups).
- Eliminate O(N) per-entry parent state round-trips in `executeLs` (preventing both `ls` latency amplification and `ls.js` silently swallowing per-entry stat errors to drop directory entries), and reuse freshly fetched state across immediate back-to-back guard checks in `decide()`, `takeNativeGuard()`, `executeRead()`, `executeWrite()`, `executeEdit()`, `executeSearch()`, and `executeCompanion()` while keeping fresh revocation checks before writes and post-`ls` return.
- Stop `discoverPi2SubsessionParents()` once the local session directory's `.pi2-subsessions.json` matches instead of synchronously parsing all sibling project manifests, and preserve `Live parent permission state is unavailable.` / `Permission state changed` messages in `decide()` instead of rewriting them as `Permission dialog failed`.

## [0.34.0] - 2026-12-28

### Added

- Support all third-party Pi providers and virtual models in `ai-reviewer`, including native `Provider` implementations (`pi.registerProvider(provider)`), legacy `ProviderConfig` registrations (`pi.registerProvider(name, config)`), composed providers, and virtual models (`pi.registerVirtualModel(...)`, `api: "pi-virtual"`) routed through `modelRegistry.streamSimple` with a fresh isolated context.

### Changed

- Rename `ai-reviewer`'s `failureMode` configuration value from `"fallback"` to `"defer"` (`"deny" | "defer"`, default `"deny"`).

## [0.33.1] - 2026-12-27

### Fixed

- Keep verified SSH read exceptions exact in macOS confined searches when `/` requires approval, while preserving the root read restriction and more specific denials.

## [0.33.0] - 2026-12-27

### Changed

- Change `extensions/default-config.json` defaults: set `default.sandbox.network` to `review` (instead of `allow`) and remove `"/tmp"` and `"/private/tmp"` allow rules from `default.sandbox.filesystem`.
- Default undeclared `sandbox.unauthenticatedSocksProxy` rules and undeclared `sandbox` policies to `review` across `unauthenticatedSocksEndpointDecision()`, clamping, and project policy loosening detection, and preserve explicit `ask`/`review` `unauthenticatedSocksProxy` rules instead of downgrading them to `deny`.

### Fixed

- Handle `review` chain decisions (not only `"ask"`) in `shellFilesystemRetryGuidance`, `missingWriteParents`, and confined search `readable` checks in `extensions/permission.ts`, and resolve project group `review` defaults in `detectProjectPolicyLoosening` for `sandbox.unixSockets` and wildcard `sandbox.network` fallbacks.

## [0.32.0] - 2026-12-26

### Added

- Require `ReviewerDefinition` to declare `isHuman: boolean` (`pi2.nvim` is flagged `isHuman: true` and built-in `ai-reviewer` is flagged `isHuman: false`), and treat any reviewer chain containing a non-human reviewer as looser than a chain containing only human reviewers during loosening comparisons.

### Changed

- Replace `isLooseningGlobal` on `PolicyTypeDefinition` and `ReviewerDefinition` (and `isAiReviewerLooseningGlobal`) with `compareConfigStrictness(config, baseline, ctx)` returning `"stricter" | "equal" | "looser" | "incomparable"` (with `"looser"` and `"incomparable"` failing closed as loosening).

## 0.31.0

- Replace the global `allowProjectPolicyLooseningGlobal` configuration flag with interactive trust prompts and a cross-process Bakery-locked state store (`~/.pi/agent/state/permission-groups/trusted-projects.json`, accepting only canonical absolute directory keys) that records global and project config hashes separately, auto-updates non-loosening changes, re-prompts on loosening changes, and clamps untrusted project policies at runtime across `tool`, `userShell`, `sandbox`, and custom policy types.
- Compare final effective project policies against global baselines in `detectProjectPolicyLoosening` (respecting runtime `globalOrigin > builtinOrigin` and terminal-vs-route priority shadowing, resolving same-type `<group>.<type>` delegations down to terminal rules, and displaying fully qualified `<group>.<chain>` names for reviewer chains in loosening reasons).
- Add the `denyWrite` terminal action for `sandbox.filesystem` (allowing reads while directly denying writes without falling through to other rules), reserve `denyWrite` in group names and policy type keys, and update built-in defaults to use `denyWrite` (including protecting relocated config/state paths via `${PI_CODING_AGENT_DIR}`).
- Restrict `PolicyTypeDefinition.terminalActions` in `@brglng/pi-permission-groups/api` to built-in `TerminalAction` values (`allow`, `deny`, `ask`, `allowRead`, `denyWrite`), removing custom terminal action support, and remove legacy `extensions/pi-permission-groups/config.json` fallback loading.
- Emit `{ path, literal: true }` filesystem entries on non-exact Linux sandbox backends when literal paths contain glob metacharacters, and add bounded glob probe / containment helpers.
- Improve `ai-reviewer` decision-model (`classifier`) handling with expanded quoted reason descriptions, notification telemetry, strict string validation, and hard-deny / defer reason consistency enforcement.
- Double `pi2.nvim` ask float prompt width limits and add `.pi2-subsessions.json` parent-relay discovery so `pi2.nvim` sub-sessions inherit live YOLO / enforce state.

## 0.30.0

- Stop emitting `"/"` in `denyWrite` inside `buildSandboxFilesystem` when root read is denied or ungranted, so approved out-of-project `filesystemAccess` write grants (and allowed project/temp writes) are not overridden by `denyWrite` precedence in `@brglng/sandbox-runtime`.
- Change `allowRead` write resolution to defer to the most specific matching remaining rule and fall back to `review` when no rule matches (instead of hard-denying writes), so configurations with `"/**": "allowRead"` allow requesting out-of-project writes via `filesystemAccess` while preserving explicit `deny` ancestors (such as `~/.ssh`).

## 0.29.0

- Allow third-party extensions to register multiple immutable groups via `registerGroup` / `registerGroups` and `groups` in `"pi-permission-groups:register"`, removing the single-group `owner` / `createRegistrar` restriction.
- Tighten project reviewer chain loosening checks (`allowProjectPolicyLooseningGlobal: false`) to require competing project chains to have the exact same reviewers in the exact same order, with every reviewer passing `isLooseningGlobal` as non-loosening.
- Rename the built-in `model-reviewer` (reviewer, `/permission-groups ai-reviewer` subcommand, widget, details key, audit log path, relay event, and module/symbols) to `ai-reviewer`.
- Update `@brglng/sandbox-runtime` to `0.0.93` (integrating upstream `carderne/sandbox-runtime` `v0.0.83` per-user sandbox temporary directory).

## 0.28.0

- Replace the top-level `reviewers` linked-list with group-scoped immutable `reviewerChains` (`groups.<groupName>.reviewerChains.<chainName>`), moving the built-in `review` chain (`{ "pi2.nvim": {} }`) into `groups.default.reviewerChains` while keeping reviewers global.
- Support declaration-order fallback to `"ask"` (preserving JSON source order even for numeric reviewer names), `"^"`/`"$"` chain composition, bare `<chain>` resolution (`<referencingGroup>.<chain>` → `<globalDefaultGroup>.<chain>` → `default.<chain>`, with project loosening protection when `allowProjectPolicyLooseningGlobal` is `false`), and explicit `<group>.<chain>` targets.
- Preserve `exactLiteral` and bare chain/type resolution when delegating via a universal fallback key (`""`) to a same-type `<group>.<type>` policy.
- Remove the `reviewFileEdits` option from `model-reviewer` (use separate reviewer chains instead), prefix `<provider>/` to displayed model names (including slash-containing `responseModel` IDs), lowercase `model-reviewer` in widget/tool/notification prefixes, and place the above-editor widget status line on line 2 whenever no reason is shown.

## 0.27.0

- Disallow targeting named `<reviewer>` entries directly from policy rules (`tool`, `userShell`, `sandbox`, and custom policy types); only `"review"` is allowed to invoke the configured reviewer chain.
- Default an omitted `defaultGroup` to the first group declared in `groups` (falling through to the next layer only when `groups` is omitted or empty), while continuing to enforce project custom-type loosening checks on the selected entry group.

## 0.26.0

- Move the default configuration path to `config/permission-groups.json` (both `<agent-dir>/config/permission-groups.json` and `.pi/config/permission-groups.json`), falling back to the legacy `extensions/pi-permission-groups/config.json` path when the new file does not exist.
- Resolve bare `<type>` targets dynamically against the referencing group (keeping `<group>.<type>` bound to that exact group), and inherit omitted project `<type>` policies from the active global `<type>` while preserving the project group as the referencing context.
- Default undeclared `tool` and `sandbox` rules to `review` instead of `ask` (while keeping unauthenticated SOCKS endpoint decisions fail-closed as `deny`).
- Support `review`, named reviewers, and custom API-registered policy types in `userShell` (defaulting omitted `userShell` to the active group's `sandbox`) while rejecting direct and indirect routes to `tool` / `<group>.tool`, and reject direct and indirect `sandbox` routes to `tool`, `userShell`, `<group>.tool`, and `<group>.userShell`.
- Emit `pi2.nvim` notifications for relayed subagent `model-reviewer` completions in RPC mode.
- Bound the TUI permission prompt preview height with keyboard and mouse scrolling, scroll indicators, and heading clamping so long tool details do not overflow the terminal, and truncate long tool details and review notes in `pi2.nvim` `__pi_ask__` floating windows.

## 0.25.1

- Lower the default `model-reviewer` `maxContextBytes` budget to `240000` and remove the System One model-specific byte-cap special case.
- Place the `model-reviewer` above-editor widget status line on line 1 and the review reason on line 2, keeping line 2 as a blank line when no reason is present (including in `idle` state).

## 0.25.0

- Improve `model-reviewer` above-editor widget truncation so right-side token usage, duration, and call count always remain visible on screen while truncating only the middle command/target content when space is tight.
- Add `widgetAutoHide` (boolean, default `false`) and rename `widgetHideDelayMs` to `widgetIdleDelayMs` (default `8000` ms): after `widgetIdleDelayMs` elapses following a completed review, the widget returns to `idle` (or hides when `widgetAutoHide` is `true`); `0` keeps the last completed review visible.

## 0.24.0

- Introduce a linked-list reviewer architecture (`review` action and top-level `reviewers` chain) separating automated/diff review from explicit `ask`, with `pi2.nvim` registered as a built-in reviewer (`review` → `pi2.nvim` → `ask` by default), explicit `pi2DiffReview` relay signaling, and third-party reviewer/slash-command registration plus `pi-permission-groups:decision` terminal event broadcasts (`@brglng/pi-permission-groups/api`).
- Add the built-in fail-closed `model-reviewer` supporting both chat models and Pi decision (`classifier`) models (`modelType`, `thinkingLevel`, `minConfidence`, `reviewFileEdits: false` default), configurable token and UTF-8 byte context budgets (`maxContextTokens: 500000` clamped to `model.contextWindow`, `maxContextBytes: 250000` with System One headroom), relevant-only sanitized tool results, symlink/FIFO-safe redacted `0o600` JSONL audit logging with `/permission-groups model-reviewer [audit]`, TUI tool-result attachment via `pi.registerToolRenderer`, `pi2.nvim` notifications, and a 2-line above-editor widget (`widgetHideDelayMs`, `idle` state, `:<thinkingLevel>` suffix when effective, and subagent widget relay).
- Add `isLooseningGlobal` hooks to `PolicyTypeDefinition` and `ReviewerDefinition` (fail-closed when omitted, enforced across project overlays and `defaultGroup` switches) and `^<reviewer>` / `$<reviewer>` linked-list prepend/append syntax gated by `allowProjectPolicyLooseningGlobal: true`.
- Harden runtime authorization and subagent relays: re-authorize non-shell tools against reviewer-selected sandboxes, revalidate abort/policy/session-version/CWD after asynchronous reviews (including public `review()`), preserve named reviewers through custom-type sandbox delegation, and add serialized inode-verified stale Unix socket recovery in `approval-relay.ts`.

## 0.23.0

- Inject a dynamic `<pi-permission-groups>` system prompt section whenever third-party extensions override active confined tools while sandbox enforcement is active, redirecting those tools to their `sandbox_*` aliases and documenting `filesystemAccess` when filesystem enforcement is on; updates automatically on mid-session policy toggles and preserves other extensions' system prompt modifications.
- Default unmatched `unixSocket()` queries to `ask` (matching `filesystem` and `network`) and allow exact regular-file FFF read grants on macOS when root reads default to `ask` (with `/` in `denyRead`/`denyWrite`).
- Pin `@brglng/sandbox-runtime` to `0.0.92` (supporting deny-by-default root reads with essential system read paths on macOS and Linux).

## 0.22.0

- Migrate policy configuration to singular `defaultGroup` and typed `groups.<group>.<type>` entries (`tool`, `userShell`, `sandbox`), supporting `<group>.<type>` targets, bare `<type>` same-group shorthand, and separate group/type namespaces with immutability across built-in, third-party, and global layers.
- Remove legacy `pass` and `passRead` actions: `allow` on `tool` and `userShell` bypasses the sandbox, routing to `<group>.sandbox` runs confined, sandbox resources use `allow`/`allowRead`, and interactive `Allow` prompts approve a single rule without bypassing the sandbox.
- Support `userShell: "ask"` (confined single-command prompt with parent approval relay in child sessions) and default omitted/unmatched rules to `ask` (except `userShell`, which defaults to the active group's `sandbox`) with no implicit fallback to `default.<type>`.
- Enforce routing and tie-breaking invariants: `tool` targets only `tool` or supported `sandbox` routes, `userShell` targets only `userShell` or `sandbox`, `sandbox` cannot route to `tool` or `userShell` (directly or indirectly) and allows custom-type routing on `network`/`unauthenticatedSocksProxy` while rejecting custom routes on OS-compiled `filesystem`/`unixSockets`, and `allowProjectPolicyLooseningGlobal` applies only to terminal-vs-terminal ties with order-independent 3-way tie resolution.
- Add third-party extension API (`@brglng/pi-permission-groups/api` and `pi.events`: `pi-permission-groups:ready` / `pi-permission-groups:register`) with owner-scoped single-group registration, atomic rollback on failed late registration, `getActivePolicy()` / `getEnforcement()` / fail-closed `getLiveEnforcement(signal?)`, and `/permission-groups` slash-command support for extension-registered types.
- Re-license the extension under `MITNC-1.0` (`MIT + NO CLAUDE License`).

## 0.21.0

- Make `userShell` a top-level `/permission-groups` scope (`/permission-groups userShell yolo|enforce`, replacing `sandbox userShell`) and honor configured `userShell: "allow"` even when `userShell enforce` is active.
- Standardize sandbox filesystem approval prompt wording to `Allow read from` and `Allow read and write in`.
- Include the updated rule target(s) and action in `/permission-groups` session rule update notifications (e.g. `Permission rule updated for this session: tool bash -> allow.`).
- Update npm package description/keywords and pin `@brglng/sandbox-runtime` `0.0.91`.

## 0.20.1

- Clarify `allow` vs. `pass` evaluation semantics in `README.md` and `README.zh-CN.md` (`allow` permits and stops evaluation; `pass` permits and continues evaluation to downstream rules).

## 0.20.0

- Remove the `reason` field from `filesystemAccess` requests (accepting only `path` and `kind`) and update the sandbox retry guidance and documentation accordingly.

## 0.19.0

- Disallow resolving `userShell` to `ask` (throwing `PolicyConfigurationError` when reached), default omitted `userShell` to `pass` (enforcing the sandbox), and remove the operator-shell command approval prompt.
- Add `passRead` as a reserved sandbox filesystem action (resolving to `pass` for reads and `deny` for writes), allow terminal actions on `""` fallback keys across tools and sandbox resources, pass `/tmp` by default in `extensions/default-config.json`, and set built-in read/search tool rules (`read`, `grep`, `find`, `ls`, `ffgrep`, `fffind`) to `"pass"`.
- Improve permission prompts: add a separate whole-tool session approval option (`[l]` `Allow \`<tool>\` in this session`) for parameter-matching tools without bypassing sandbox or `deny` rules, rename `Allow in this session` to `Allow \`<tool>\` in this session` for tools without parameter matching, wrap `<tool>` and `<path>` in backticks across all permission prompts, trim `read` prompt previews to path and line range, and return approved Pi2 diffs cleanly.

## 0.18.2

- Remove `terminate: true` from all tool denials in `extensions/permission.ts` (including policy denials, sandbox denials, sandbox access prompts, validation errors, and Pi2 diff review rejections), so sessions can continue automatically after a denied tool call without stalling for user input.

## 0.18.1

- Stop setting `terminate: true` when redirecting an unowned canonical `edit` or `write` tool call to `sandbox_edit` or `sandbox_write` under active sandbox enforcement, so the model can immediately retry via the sandbox alias instead of stalling the turn.

## 0.18.0

- Use `""` as the universal group fallback key across all four `sandbox` resource maps (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) and all `tools.<tool>` argument maps (path tools, command tools, and `codemode`), allowing group fallback to coexist with catch-all rules (such as `"filesystem": { "": "default", "/**": "allowRead" }`). In top-level `tools`, `""` behaves as an alias for `"**"`. Remove the old overloaded `"*"`/`"**"` named-fallback special cases.
- Align `*` and `**` syntax in `sandbox` resources with `@brglng/sandbox-runtime`: restrict bare `"*"` in object-valued `sandbox.network` (and `sandbox network` session rules) to `"deny"` only, switch `default-config.json`’s `sandbox.network` to string shorthand `"pass"`, accept backend filesystem globs ending in `/**` (such as `src/*/**`) without parse-time Linux glob rejection, reject bare `*`/`**` in `unixSockets` and `unauthenticatedSocksProxy`, and document per-platform (macOS, Linux/Android, Windows) key semantics.

## 0.17.0

- Allow each sandbox resource (`network`, `filesystem`, `unixSockets`, `unauthenticatedSocksProxy`) inside an object-valued `sandbox` to be configured as a shorthand string (`allow`, `deny`, `ask`, `pass`, or a visible group name, plus `allowRead` for `filesystem`) behaving like a catch-all rule or named fallback key, rejecting `allowRead` at parse time on non-filesystem resources.

## 0.16.0

- Remove the `trustedPi2Installation` top-level `config.json` setting and eager startup pinning. Lazily discover and pin companion search extension entries (`grep`, `find`, `fffind`, `ffgrep`, `fff-multi-grep`) from `info.sourceInfo.path` outside the current workspace (with canonical regular-file checks, tamper revocation, and global `@ff-labs/pi-fff` fallback), so companion extensions loaded after `pi-permission-groups` or registering tools dynamically are discovered automatically.

## 0.15.1

- Restore `fff-multi-grep` (reverting the erroneous `fff_multi_grep` rename) and gate all FFF tools (`fffind`, `ffgrep`, `fff-multi-grep`) so each is supported, aliased, and treated as a confined FFF tool only when registered in Pi's tool registry.

## 0.15.0

- Support string-valued `sandbox` terminal actions (`allow`, `ask`, `deny`, `pass`) and group references, move `userShell` to the group top level, fall back omitted resource keys to `ask` (and omitted project sandbox keys to the global `defaultGroup`), use `/` or `/**` for whole-filesystem delegation, and rename `allowProjectPolicyLooserThanGlobal` to `allowProjectPolicyLooseningGlobal`.
- Deny common agent auth files and secret paths by default in the built-in `default` group.
- Improve permission prompt choices with path-aware session approvals (`Allow <tool> in <path> in this session`, `<dir>/*`, `<dir>/**`) and split sandbox filesystem approvals into read-only and read-and-write choices (`Allow read from <path>`, `Allow read and write for <path>`, and session / `<dir>/*` / `<dir>/**` variants) with automatic filtering of impossible or policy-denied options and lowercase mnemonic TUI hotkeys.
- Keep TUI permission prompts visible with long command or file previews (cropping and mouse-wheel scrolling / click-to-expand), delegate filesystem enforcement directly to the sandbox backend without prechecks, rename `fff-multi-grep` to `fff_multi_grep`, and pin `@brglng/sandbox-runtime` `0.0.90`.

## 0.14.1

- Ask the user in the extension for every `ask`-resolved `filesystemAccess`
  request before compiling the sandbox profile, including `{ path: "/", kind:
  "read" }` root-read grants, and defer representability checks to the sandbox
  compiler/executor so failures return full retry guidance.
- Validate `allowRead` on unsupported resources (`tools`, `sandbox.userShell`,
  `sandbox.network`, `sandbox.unixSockets`, `sandbox.unauthenticatedSocksProxy`)
  at resolution time (`PolicyConfigurationError`) rather than parse time, so
  shadowed or unreachable `allowRead` rules do not fail config loading.
- Align sandbox filesystem glob resolution in `sandbox-policy.ts` and
  `policy.ts` with `@brglng/sandbox-runtime` on the running platform (POSIX
  character classes, literal invalid/unclosed brackets, macOS `deny`/`ask`
  subtree matching without widening read grants, and Windows literal brackets).
- Fix **Deny with Reason** (Pi TUI/select `ctx.ui.input` prompt) and custom
  denial text in `pi2.nvim`’s `ask` float for sandbox `filesystemAccess`
  approval prompts, report distinct reasons when a `sandbox_*` alias is
  unavailable, and reuse 3rd-party `write`/`edit` TUI preview renderers (such
  as `pi-tidy`) for `sandbox_write` and `sandbox_edit`.

## 0.14.0

- Always provide `sandbox_*` aliases for all 11 supported tools, including
  `sandbox_read`, `sandbox_write`, and `sandbox_edit`, regardless of canonical
  tool ownership. Override canonical tools only when provided by Pi (`builtin`),
  leaving 3rd-party overrides in place and redirecting unowned canonical calls
  to their `sandbox_*` alias with its registered parameter schema.
- Surface full sandbox executor diagnostics (error code, failed path or Linux
  path hint, full message, registered schema with `filesystemAccess`, and
  partial side-effects warning) on both macOS and Linux, including when
  sandboxed shell commands exit non-zero. Gate the `pi2.nvim` stock-Bash
  reminder on `pi2.nvim` RPC sessions.
- Ask for `filesystemAccess` approval in the extension and pass approved
  requests directly to the sandbox executor without pre-ask compilation
  preflights; allow arbitrary ask-eligible `filesystemAccess` paths on `grep`
  and `find` (stock and `pi2.nvim` companion) and parent write paths on `write`.
- Enable `pi2.nvim` (`sandbox_find`, `sandbox_grep`) and `@ff-labs/pi-fff`
  (`sandbox_fffind`, `sandbox_ffgrep`, `sandbox_fff-multi-grep`) companion
  workers on Linux as well as macOS, and detect registered FFF tools without
  checking tool provenance.
- Pin `@brglng/sandbox-runtime` `0.0.89`, remove non-upstream
  `supportsProbeFreeSandboxExecution` checks, remove `"/**": "allowRead"` from
  the built-in `default` group (allowing user/project configs to opt into
  `"/**": "allowRead"` as a read-only root baseline), and use `pass` for
  built-in `network` and `unixSockets` defaults.
- Move trusted `pi2.nvim` installation configuration to global
  `trustedPi2Installation` in `config.json`.

## 0.13.0

- Confine stock Bash, PowerShell, and search tools under their canonical names
  as well as aliases. Wrap only tools Pi reports as built-in after discovery;
  leave identifiable Pi2 and other overrides in place and require the alias
  when the active sandbox cannot enforce the canonical route.
- Keep canonical and alias filesystem approvals separate. For a shell call
  that requests several paths, approve each distinct path that requires
  consent without prompting for already allowed paths.
- Preserve stock `ls` entries and output limits after authorizing the requested
  directory. Report confined shell exit status and separate output streams
  without rerunning commands; native search reports status without exposing
  raw search streams.
- Require sandbox runtime 0.0.86. For the managed unauthenticated SOCKS
  listener, apply equally or more specific network rules to listener access,
  scope approvals to the matching rules, and authorize the requested
  destination separately.

## 0.10.0

- Reserve `default` for the immutable built-in policy. Select a named group
  with `defaultGroup`; project groups may fall back to global groups but
  cannot redefine them. **Migration:** move custom `default` rules to a
  named group and select that group explicitly.
- Require each group to list the environment variables its path globs expand
  in `allowedEnvironmentVariables`. Project-relative globs now match resolved
  in-project targets, not symlinks that escape the project.
- Use Pi’s built-in Bash interface for `sandbox_bash`, including in Pi2.
  The alias no longer supports Pi2-specific Bash task controls. Use confined
  aliases for Bash and search when the canonical tools are blocked by active
  sandbox enforcement.
- Keep configurable permissions and approval for guarded stock `read`,
  `write`, and `edit`. Their `pass` and approved `ask` routes retain filesystem
  checks. Overrides detected in the live registry are blocked during filesystem
  enforcement; this assumes stable registrations, not verified dispatch identity.
- Keep accepted Pi2 file reviews subject to session admission and use ordinary
  approval for replacement file tools when filesystem enforcement is off.

## 0.9.0

- Add `sandbox_bash`, `sandbox_grep`, `sandbox_find`, and `sandbox_ls`
  without taking ownership of the original tools. **Migration:** Original
  tools follow ordinary permission policy and may run outside OS confinement.
  Use the aliases where confinement is required.
- With a configured trusted Pi2 installation, manage background Bash jobs
  in individual sandboxes with separate task controls. Jobs use the standard
  process-group cleanup guarantee, not a whole-job-tree guarantee.
- Reuse trusted Pi2 and FFF search tools in confined macOS workers. Recursive
  search may reveal denied names or counts; `sandbox_ls` filters denied
  entries before formatting. Companion search fails closed on Linux.
- Require runtime 0.0.84 for verified Linux and macOS bootstrap and exact
  macOS companion rules. Confined launches fail closed where those
  guarantees cannot be enforced, including Android/Termux configurations
  without a trusted Linux bootstrap.

## 0.8.0

- Agent `bash` and operator `!`/`!!` now use the OS sandbox by default.
  Requires `@brglng/sandbox-runtime` 0.0.83 for this release and a working
  platform backend. Unsupported backends or unrepresentable rules fail
  closed, not back to an unconfined shell. Native file tools check requested
  paths; search tools check only their starting scope, not every result.
- Migrate ordinary tool `allow` rules to `pass` to skip tool prompts without
  bypassing sandbox checks. Keep `allow` only for intentional bypass. An
  approved tool `ask` still applies the sandbox. The built-in tool policy
  passes only `read`; other tools ask unless configured otherwise.
- Replace `/permission-groups enable|disable` with `enforce|yolo`. Tool,
  filesystem, network, and operator-shell enforcement can be changed
  separately for the session. Set a group's `sandbox.userShell` to `false`
  to opt operator shells out in policy without changing agent `bash`.
- Add per-group filesystem, domain, Unix socket, and unauthenticated SOCKS
  rules, including filesystem `allowRead`, and session rule overrides.
  `sandbox_request_access` requests exact one-time or session filesystem
  grants for Bash without editing policy files or overriding a deny.
- Running and new local subagents follow the root session's current rules and
  enforcement modes. A confirmed session approval is shared at its original
  scope; one-time approvals stay with the requesting call. Restart existing
  Pi sessions so the parent and child load the same relay protocol.
- Runtime 0.0.83 enables Linux filesystem-only wrapping when networking is
  unenforced, exact macOS Unix socket grants, and destination-scoped
  unauthenticated SOCKS for the built-in listener. Ordinary network
  authorization still applies to those SOCKS connections.

## 0.7.0

- Forward permission requests from supported local headless Pi subagents to
  an interactive parent. Requests without a live approval route fail closed,
  and session grants remain local to the requesting child.
- Match direct approval prompts in the Pi TUI and pi2.nvim, including the
  TUI's single-letter shortcuts. Forwarded pi2.nvim file reviews use a
  disposable snapshot and only authorize the original proposal.
- Add the global `approvalTimeoutMs` setting for forwarded requests. It
  defaults to `0` (no timeout); cancellation or disconnect blocks approval.

## 0.6.1

- Fix project-local `grep` and `ffgrep` denials in large workspaces. Reuse
  filesystem observations within each decision without a traversal limit.
  Skip cyclic symlink branches in rule globs; a requested path that cannot be
  resolved because of a symlink cycle still fails closed.

## 0.6.0

- Ship the built-in policy as `extensions/default-config.json` and link to
  it from the README. Built-in and file-based policies use the same parser
  and matcher. Built-in rules still apply only when neither scope decides.
- Replace the built-in filesystem checks with ordinary path globs. The
  `./**` fallback for reads and searches does not require paths to exist or
  symlink targets to stay inside the project. Review the default rules and
  add explicit policy rules if you relied on the previous checks.

## 0.5.0

- Support ordered `tools` arrays for per-tool exceptions and fallback
  rules. Existing `tools` objects retain specificity-based matching.
- Match `codemode` policy keys against the full source literally, including
  whitespace and newlines.
- Scope session grants to the tool and exact path, command, or source where
  applicable. For other tools, a grant applies to the tool name regardless
  of arguments. Existing policy denials still take precedence.
- Add `/permission-groups enable|disable` for the current session.
  Enforcement is enabled by default and resets on session start or reload.
- Improve approval previews and layout in the Pi TUI and pi2.nvim, and
  forward native edit errors to the model.

## 0.4.1

- Scope session approvals for file and search tools to the same tool and path.
  Keep complete-input matching for other tools.
- Allow built-in FFF searches with blank paths or glob filters whose literal
  directory prefix can be verified inside the project.
- Use free-text answers in the pi2.nvim `ask` float as denial reasons without a
  second prompt. Keep the standard Pi picker's separate Deny with Reason option.

## 0.4.0

- Use the native pi2.nvim `ask` float for ordinary permission prompts. A
  pi2.nvim version with the float is required; there is no legacy fallback.
- Keep the standard Pi picker outside pi2.nvim and keep pi2.nvim diff review
  for `write` and `edit`. Cancelled and invalid answers do not grant access.

## 0.3.1

- Base built-in search decisions on `path` alone. An omitted path uses the
  current project directory, even when a cursor is supplied.
- Document named-group fallback and pi2.nvim integration. Verify that relative
  `read`, `write`, and `edit` paths resolve from Pi's working directory.

## 0.3.0

- Allow `codemode` by default when no configured policy decides.
- Follow symbolic links on both sides of filesystem glob matching, including
  intermediate hops and wildcard branches. Prefer a conflicting `deny` reached
  through a link within the same policy scope.
- Expand `${NAME}` and leading `~` in configured path globs. Leave raw tool
  arguments, tool-name globs, and command globs unchanged.
- Support path glob maps for the scopes of `grep`, `find`, `fffind`, `ffgrep`,
  and `ls`. By default, allow verifiable project-local scopes (`ls` only
  allows directories), deny credential paths, and ask for outside or ambiguous
  scopes. Keep `fff-multi-grep` limited to tool-wide policies.

- Remove the shared `filesystem` map. Configure path globs independently in
  `tools.read`, `tools.write`, and `tools.edit`. Legacy `filesystem` and
  `fallback` keys are rejected as invalid configuration.
- Built-in `read` denies common credential paths and allows existing regular
  files inside the current project after realpath checks. Reads that cannot
  be verified and all `write`, `edit`, and other calls default to `ask`.

## 0.2.0

- Remove per-group fallback behavior. Legacy `fallback` values are ignored,
  including during graph validation; actual rules still reject missing group
  references and cycles.
- Warn when a named group cannot decide and resume ranked rules in the scope's
  `groups.default` entry. Preserve named-group precedence and the initial
  nested miss shortcut to filesystem rules.
- If neither scope decides, deny common credential paths for `read`, `write`,
  and `edit`; ask for everything else. This lexical check does not follow
  symlinks or parse commands. Trust and explicit global denies are unchanged.
- Use the standard Pi selection dialog for ordinary permission prompts,
  ignoring `PI_PERMISSION_GROUPS_PI2_PICKER`. Keep Pi2 diff review for writes
  and edits.

## 0.1.0

### Requirements

- Distribute a single Pi extension as `@brglng/pi-permission-groups`.
- Replace source-only permission rules with global and trusted project JSON
  configuration. Support named groups, fallbacks, and terminal `allow`, `deny`,
  and `ask` decisions.
- Match tool names, file paths for `read`, `write`, and `edit`, and raw command
  lines for `bash` and `powershell` without parsing shell syntax.
- Keep one-time and session approvals, denial with an optional reason, and Pi2
  diff review. Support requests from child calls when an interactive UI is
  available.

### Policy design

- Load `<agent-dir>/extensions/pi-permission-groups/config.json` and, for
  trusted projects, `.pi/extensions/pi-permission-groups/config.json` on
  session start and reload. Resolve each scope independently from
  `groups.default`. Project decisions win except against a global `deny`,
  unless the global file sets `allowProjectOverrideGlobalDeny: true`.
- Try tool rules first, then `filesystem` for file tools, then the group's
  `fallback`. Missing decisions default to `ask`; invalid configuration,
  unknown references, and cycles fail closed.
- Prefer exact matches. Rank matching globs by fewer full-segment `**`, then
  fewer other wildcards, then more literal characters. Configuration order
  breaks ties. Use Node's POSIX globs on raw arguments.

### Integration and ownership

This repository owns the Pi extension, its Node regression tests, and the npm
manifest. The dotfiles repository owns the Pi2 launcher, custom Lua picker,
RPC routing, and headless Lua tests. Do not reintroduce a colocated extension or
an explicit permission `-e` in the Lua configuration.

The extension serializes permission decisions, including the optional denial
reason and the full diff review. It validates edit/write inputs before checking
policy. JSON rules resolve independently per scope; see README.md for the file
locations, group resolution, and global deny override. A terminal allow skips
interactive review, including Pi2 diff, and works without a UI. Ask needs a live
UI. Ordinary session grants use a snapshot of the complete input and are reset
on `session_start`.

The Pi2 diff protocol is used only when `ctx.mode === "rpc"` and
`PI_NVIM_SCOPE_FILE` is nonempty (Pi2 provides it for its RPC processes,
including subagents). A plain `Accept` never authorizes a diff write. A
structured acceptance reports the frontend's completed work and blocks the
original tool call to prevent a second write. For top-level calls, a
`message_end` hook marks those accepted tool results as successful.

The ordinary menu stays readable in stock Pi2, other RPC clients, and the TUI.
Only a Pi2 RPC process with `PI_PERMISSION_GROUPS_PI2_PICKER=1` receives a
tagged, whitespace-preserving title for the dotfiles picker. The dotfiles
launcher sets that flag on the Pi child for configured launches only. Its
diagnostic mode resolves extension paths without loading extension code. With
no configured exclusions, dotfiles leaves the normal launch path in place:
settings discovery and Pi2 diff review still work, but the ordinary menu is
not tagged. With exclusions, the launcher replays enabled SDK-resolved paths;
an in-process reload does not rerun that discovery. Restart existing Pi2
sessions after migrating so they drop any cached explicit path to the old
extension.

### Limits

Session approvals are not persistent, and there is no approval relay for
headless subprocesses. This is not an OS security boundary:
it covers calls that reach Pi's `tool_call` hook, not arbitrary work performed
by extensions, approved tools, or child processes. Rules inspect raw arguments
rather than canonical paths or command effects. The Pi2 environment markers
select a frontend protocol; they are not authentication. RPC with no responding
UI client cannot complete an interactive approval.

### Verification

- Run `npm test` and `npm pack --dry-run` here. The mocked tests do not need
  Pi installed as an npm dependency.
- From the dotfiles root, run
  `nvim --headless -u NONE -i NONE -l config/nvim/tests/pi2-permission-routing.lua`
  and the same command with `config/nvim/tests/pi2-permission-select.lua`.
  The launcher diagnostic `--list-extensions-json` should list
  `extensions/permission.ts` via the local package in global Pi settings.
- Before a release, manually smoke-test Pi TUI and Pi2 diff accept/reject on
  throwaway files, review policy overlap with any other permission extensions,
  and check compatibility with the intended Pi/Pi2 versions.
