# Stable 4.x CI coverage backport

This backport targets the existing stable maintenance branch at `b11b8b4c`.
The upstream reference is `main` at `a8231bac0834948fd14bf5928b0d7a799b86808c`
(the final #2151 commit). Existing stable backports and newer action pins are
preserved. The initial backport deferred testing to hosted CI. The follow-up
below records the resulting CI failures and the stable adaptations used to
repair them; hosted package smoke validation is still required.

## Upstream sources

| Source | Changes carried |
| --- | --- |
| #2069, `1644640b` | Installed authentication harness and CI-only Entra fixture. |
| #2081, `4782e118` | Expanded authentication/SDK probes, request inventory, EmailOTP dispatch and regressions. |
| #2083, `15f7386e` | Authenticator, Remote NGC, transport hardening and stricter witnesses. |
| #2102, `d66d2bec` | Read only completed fixture request records. |
| #2085, `b59c9b99` | NSS group-resolution smoke assertions only. |
| #2089, `438c7b44` | Sign-in-frequency smoke scenarios, fixture support, and adapted production recovery after the hosted broker failure exposed the missing prerequisites. |
| #2151 follow-up, `8cacc45c` | Preserve AADSTS70043 through decoupled Hello application fallback, adapted for stable's APIs and both SDK error formats. |
| #2140, `b0c64019` | Recover existing Hello sessions after AADSTS50196 using the adapted recovery flow; retain initial provisioning behavior. |
| #2151, through `a8231bac` | Prepared guests, isolated SDK reuse, smoke caches/timings, shared Debian compilation, APT retries, Cargo caches/tools, resource diagnostics and workflow concurrency. |
| #1325, `200153d9`, and test follow-ups | HSM credential initializer regressions without production script changes. |
| #1967, `e4b1bc75` | Daemon post-install compatibility regressions. |
| #1803, `2ad5a39c`, and applicable test follow-ups | NixOS service comparison framework and evaluation fixture. |
| `9f511c66` and NSS test follow-ups | NSS script fixtures adapted to stable's inline post-install script. |
| #1856, `949aaf19`, and test follow-ups | SSO script lifecycle, administrator-policy preservation, and permissions checks. |

The authentication and smoke files use their final upstream versions, including
subsequent fixture corrections, rather than stopping at each introductory PR.
No broad cherry-pick of these mixed product/test commits is intended.

## Coverage and stable adaptations

The complete **159-scenario** authentication inventory is enabled on both
Ubuntu 26.04 and Fedora 44: 68 PAM, 37 daemon-protocol and 54 SDK scenarios.
No authentication scenarios are skipped or converted into expected failures.
Basic package installation, service lifecycle and NSS checks run separately.
SDK-only cases remain distinct from installed-stack evidence. Request-shape
witnesses do not claim Rust code coverage or physical authenticator coverage.

The standalone fixture pins `libhimmelblau = 0.8.51`, matching stable's production
lockfile. Its build script rejects version drift between the two lockfiles.
The frozen source inventory was refreshed from the published 0.8.51 source:
there are still **61** request sites. The former
`auth::resolve_nametosid:GET:1` site moved to
`auth::request_sidtoname:GET:1`; its existing `/sidtoname` witness is retained.
The runtime inventory gate still rejects missing, stale or unwitnessed sites.

Stable's package set, orchestrator defaults, distro support, and production
dependency versions remain intact. Debian packages compile together before
`cargo deb --no-build`; generated configuration/service assets are refreshed
even when compilation caches hit. Both Test and Clippy serialize compilation.
Test retains native linking of all features and targets, and the Build status
fails if Test fails or is skipped. Fuzz, Nix and crate2nix PR runs cancel only
superseded PR work. Scheduled workflows still follow GitHub's default-branch
rules; this backport does not create an independent stable schedule.

Additional blocking checks cover stable packaging, daemon post-install, HSM
credentials, NSS installation, browser policies, resource diagnostics,
SELinux home-label helpers, and NixOS service definitions. Existing systemd
FD-store tests are wired into CI; their live user-manager cases retain the
upstream explicit opt-in requirement. Independent tooling steps continue after
a failure so the first hosted run can report multiple defects.

## Explicit unsupported features

These are visible `unittest.skip` entries, not successful feature checks:

| Test | Reason |
| --- | --- |
| NixOS `test_broker_uses_configured_pinentry` | Stable has no `services.himmelblau.pinentryPackage` option. |
| NixOS `test_firefox_policy_force_installs_the_packaged_release` | Stable uses legacy Firefox `Extensions.Install`, not the newer force-install policy. |
| SSO `test_upgrade_converts_firefox_and_keeps_admin_entries` | The `ExtensionSettings` migration feature is not backported. |
| SSO `test_remove_without_jq_lists_managed_firefox_urls` | The assertion concerns removal instructions for that newer policy schema. |
| NSS `test_remove_restores_databases_and_preserves_other_services` | Stable has no NSS removal script or `update-nss` removal helper. |

Fresh-install SSO expectations use stable's legacy policy schema; lifecycle,
permissions and error-handling assertions remain strict. The Nix evaluation
fixture uses stable's package interfaces and does not introduce production
module options. Its generic comparison still detects service drift.

## Production boundary and hosted follow-up

Authentication changes now include EmailOTP prompt dispatch, rejection of
conflicting broker account hints, configured Graph targets, downstream MFA
recovery, cached-user refresh credential selection, Hello recovery after
sign-in-frequency expiry (AADSTS70043), and #2140 request-loop recovery
(AADSTS50196). The daemon also bounds client admission and request/response
waiting, with matching service resource caps.
The broker validates both supplied account hints while preserving stable's
requirement for an explicit username. Recovery retains the Hello key and
validated PIN through MFA, password fallback and password change. Rejected
sealed and in-memory PRTs are removed before fresh authentication. Pending
reauthentication must complete online. These changes do not alter the broker
wire format, configuration, or persisted credential format.

The #2089/#2140 adaptations retain stable's loaded-key APIs, PRT renewal and
refresh-token fallback. They do not import the deferred PRT-reuse optimization.
The new-provisioning flag used by #2140 is true only for SetupPin and false for
an ordinary PIN login. The unrelated resolver change from #2085, Collabora,
Chromium greeter, orchestrator opt-in behavior, maintenance automation and
review-policy infrastructure remain outside this backport.

The hosted run at `f3770ed8` passed the workspace tests but failed the separate
Chrono test because the override was not a workspace member. Chrono is now an
explicit member with its dev-dependency in the lockfile and generated Nix graph;
CI tests it both with and without serde. Both smoke jobs failed the same 83
scenarios at the nested broker-account rejection assertion, before the
sign-in-frequency scenarios reached their fault injection. The broker fix
keeps those assertions strict. The authentication follow-ups cover the missing
recovery behavior identified while reviewing those masked paths.

For the later full GitHub run, require both package smoke jobs, strict source
inventory/runtime witness gates, all Rust test configurations, all-target
Clippy, native linking, Nix builds/service checks and the added script suites.
Review every skipped test against the table above and inspect per-scenario
diagnostics, resource samples and cache timings. Existing supported behavior
must fail its checks when defective. Local unit checks do not establish that
the installed-stack scenarios pass; both hosted smoke jobs must complete after
these fixes before claiming CI success or release readiness.

## Local verification of the CI repairs

Before the additional backports below, `8d564c9d` passed these checks on
openSUSE Tumbleweed (20261206):

- `cargo test --locked`: 481 passed, none failed or ignored. A process subreaper
  reaped orphaned compliance-test grandchildren because this container's PID 1
  does not reap them.
- `cargo test -p aad-tool --no-default-features --locked`: 37 passed.
- Chrono tests with no default features: 4 passed without serde, 5 with serde,
  including `optional_unix_seconds_json`.
- Smoke tooling: 38 package tests, 32 protocol tests, 8 inventory tests passed.
- `cargo fmt --all -- --check`, `git diff --check`, and
  `cargo clippy --all-features --all-targets --keep-going --locked` passed.
- `cargo build --all-features --all-targets --locked` passed, including native
  linking of the optional targets, fuzz binaries and shared libraries.
- crate2nix 0.15.0 regenerated `Cargo.nix` without a diff after the workspace and
  dev-dependency update.

Docker and Podman are unavailable in this environment. Candidate package builds,
installed authentication smoke scenarios, hosted Build status, and Nix builds
remain required on the repaired PR head.

## Additional requested backports

These follow the CI repairs at `8d564c9d`, in upstream dependency order. Each
backport retains its upstream commit title, description and attribution, with
stable adaptation notes.

| Source | Stable adaptation |
| --- | --- |
| #2122, `48f159bf` | 256 clients globally, 32 per UID including root; 10-second first request, five-minute idle, 30-second response deadlines; 100-millisecond accept backoff. Peer credentials and admission are checked before spawning. Preserve stable's frame limits, provider and authorization checks. |
| #2145, `371500c3` | Derive user/Intune resources, default scopes and custom application permissions from the configured Graph endpoint. Normalize trailing slashes, retain empty consumer refresh scopes, stable's Hello-key APIs and its renewal/fallback behavior. |
| #1786, `9599fd7c` | Only PasswordFirst may transition from a downstream token MFA demand to a fresh ForceMFA flow. Repeated demands after MFA and mixed policy/device failures deny. Retain the provider-flow tests, adapting their keystore to stable JSON and omitting main-only handler/cache-update fields. The scripted calls also check configured Graph scopes. |
| #1847, `aad0dca4` | Prefer a cached user's PRT or refresh token over app lookup. Retain app-first discovery and LookupOnly fallback when refresh credentials are unavailable; preserve the existing exchanges/retries and identity protections. Verify stale group membership removal in returned tokens and the database. |

#2122 sets LimitNOFILE=4096 and TasksMax=512 in the generator and stable's
existing NixOS service, and Backlog=128 in the shared main socket and generator.
Stable's NixOS module does not define sockets; this backport does not import
main's socket activation structure. Its existing version gates remain intact.
The PAM PIN-change path drops its initial availability probe before prompting
and reconnects only after preparing the request.

The requested `b0c64019` (#2140) is already covered by `8d564c9d`. PR #2158's
narrower 70043 backport is covered by `ecc7af32`; it adds no missing behavior
here. Keep the existing broader recovery: both SDK error formats, sealed and
memory PRT removal, and PIN preservation through OTP, password change and FIDO
fallback. Neither patch is applied a second time.

No SDK/dependency upgrade, configuration option, wire-format change, or database
migration is introduced. Docker/Podman and Nix remain unavailable locally;
hosted package smoke and Nix validation are still required before release.

Combined local validation of these four backports on openSUSE Tumbleweed
(20261206):

- `cargo test --locked`: 500 passed, none failed or ignored, using the same
  orphan-reaping wrapper described above.
- `cargo test -p aad-tool --no-default-features --locked`: 37 passed.
- All-feature/all-target Clippy and native linking passed; formatting and diff
  checks passed. Cargo.toml, Cargo.lock and regenerated Cargo.nix are unchanged.
- Smoke tooling: 38 package, 32 protocol and 8 inventory tests passed.
- Service generator: 3 passed; 4 opt-in live user-systemd tests skipped.
  Daemon packaging: 10 passed. NixOS comparison helpers: 7 passed, with 25
  environment/feature-dependent tests skipped; this is not a Nix evaluation.
