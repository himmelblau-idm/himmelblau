# Stable 4.x CI coverage backport

This backport targets the existing stable maintenance branch at `b11b8b4c`.
The upstream reference is `main` at `a8231bac0834948fd14bf5928b0d7a799b86808c`
(the final #2151 commit). Existing stable backports and newer action pins are
preserved. Tests and builds have **not** been run locally; the full GitHub CI
run and investigation of its failures are deferred.

## Upstream sources

| Source | Changes carried |
| --- | --- |
| #2069, `1644640b` | Installed authentication harness and CI-only Entra fixture. |
| #2081, `4782e118` | Expanded authentication/SDK probes, request inventory, EmailOTP dispatch and regressions. |
| #2083, `15f7386e` | Authenticator, Remote NGC, transport hardening and stricter witnesses. |
| #2102, `d66d2bec` | Read only completed fixture request records. |
| #2085, `b59c9b99` | NSS group-resolution smoke assertions only. |
| #2089, `438c7b44` | Sign-in-frequency smoke scenarios and fixture support only. |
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

The only new authentication behavior is the explicitly requested EmailOTP
prompt dispatch, with its upstream regression tests. Other Rust changes are
upstream test-scoped lint allowances and equivalent test assertions needed for
all-target Clippy. The production NSS, HSM, NixOS and SSO policy implementations
are unchanged. Packaging generator changes are limited to CI/build reuse and
bounded dependency installation retries.

Do not import the production resolver changes from #2085, the Hello state-machine
changes from #2089, or #2151's carried sign-in-frequency authentication fix
without reviewing actual hosted failures. Collabora, Chromium greeter,
orchestrator opt-in behavior, maintenance automation and review-policy
infrastructure are outside this backport.

For the later full GitHub run, require both package smoke jobs, strict source
inventory/runtime witness gates, all Rust test configurations, all-target
Clippy, native linking, Nix builds/service checks and the added script suites.
Review every skipped test against the table above and inspect per-scenario
diagnostics, resource samples and cache timings. Existing supported behavior
must fail its checks when defective; follow-up product fixes need the hosted
evidence. No CI success, performance improvement, or production defect fix is
claimed before that run.
