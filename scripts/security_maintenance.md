# Local security maintenance

This tooling prepares fixes for `main` and `stable-4.x` in a private workspace.
It never runs in public CI with real reports. The public workflow tests use
synthetic advisories, fake providers and local bare Git repositories.

## Environment

Use a dedicated confidential Linux machine with Python 3, Git, GitHub CLI and
Docker or Podman. Authenticate `gh` on the orchestrator only. The account needs
repository security advisory write access and permission to create temporary
forks. Git HTTPS authentication must also work for cloning and private pushes.
Never put the workspace inside a public checkout or upload `batch.json`.

Preparation requires `--agent-image IMAGE`. Build and inspect a trusted Linux
image containing Git, the selected Codex/OpenCode CLI, Rust, the project's native
build dependencies and every local test tool. Pull/build this image beforehand:
the runtime uses `--pull=never`. Configure writable Cargo/Rust caches in `/tmp`,
or include pre-populated caches and offline dependencies in the image. `/tmp`
is mounted `exec` (along with `nosuid` and `nodev`) because those caches and
provider helpers run from there. Test containers have no network; install/fetch
dependencies in advance. Container HOME is `/tmp/home`, created at start on
that tmpfs; image binaries must be accessible to the host user's UID.
Do not bake GitHub credentials, release keys or personal home directories into
this image. Provider CLI paths passed with `--ai-cli`/`--review-cli` refer to paths
inside the image.

Supply provider-only credentials in a chmod 600 env file with `--provider-env`.
It is passed only to agent containers. Use a provider configuration that works
noninteractively from environment variables; do not mount your personal home.
Agent containers can contact the configured AI service, so use an approved
confidential provider. Network access is not restricted to a provider allowlist;
configure an external egress policy if required by your environment.

Containers mount only the branch checkout and a temporary response directory.
A mount path containing a comma is rejected. Git metadata is read-only,
capabilities are dropped, privilege escalation is disabled, and the image
filesystem is read-only. Inside this container, Codex is started with
`--dangerously-bypass-approvals-and-sandbox` because it cannot build its own
sandbox after the capability drop; that does not relax the container limits.
Tests receive neither provider credentials nor network access. The Docker
socket, orchestrator home, batch journal and other branch checkouts are not
mounted. The container runtime and image are trusted; this is not protection
against a container runtime escape.

`ai_review.py` uses the same container options. Without `--agent-image` it runs
on the host, and the agent process receives only an allowlisted environment:
`PATH`, `HOME`, locale, CA certificate paths, and the provider variables the
CLIs read. GitHub tokens, `AWS_*`, `NPM_TOKEN`, `CARGO_REGISTRY_TOKEN`, and
`SSH_*` are not passed through.

## Prepare and inspect

```sh
python3 scripts/security_maintenance.py prepare \
  --workspace ~/private/security-batch \
  --agent-image security-tooling:local \
  --provider-env ~/private/provider.env \
  --advisory GHSA-xxxx-xxxx-xxxx \
  --ci-plan ~/private/security-ci.json
```

The optional JSON CI plan maps **both** branch names to nonempty arrays of
commands, allowing different commands for each branch. Commands are argument
lists encoded as strings, parsed with `shlex.split`, without an implicit shell.
For shell syntax explicitly use `sh -c '...'`. Repeated `--ci` applies the same
replacement list to both branches. Without either option the built-in baseline
runs format, build, clippy, cargo test, build-option/HSM tests, licenses and vet.
A changed CI command list invalidates the saved test checkpoint.

Construct each branch's plan from its current `.github/workflows` and Makefile.
Include packaging/script tests, translation checks, compatibility override tests,
NSS helper tests and dependency firewall checks where applicable. Hosted CI jobs
that need a different OS, network service or privileged runner need a matching
private environment; the baseline does not claim full hosted workflow parity.
No automatic dependency installation or privileged setup runs on the host.

Repeat `--advisory` for every GHSA id in the batch. Without it, an interactive
session must confirm the discovered set (`PREPARE` plus the sorted ids). A
non-interactive session refuses to prepare every open advisory. Advisories that
appear after the batch is saved are recorded in `skipped_reports` and are not
remediated or published. Removed advisories and changed evidence still stop the
run.

Each advisory is evaluated independently on each branch. The provider receives
only the GHSA id and the snapshotted evidence (summary, description,
vulnerabilities, and CWE ids). Fixed findings receive local commits.
`unaffected` and `manual` results require an explanation, which `status`,
`release`, and `publish` print with the per-branch result. Manual findings
block release until `resolve`. An independent review loop fixes issues, tests
and commits corrections, and requires a fresh round with no changes/findings
before convergence. Use `--review-provider` and `--review-cli` to select a
different reviewer. Reports are untrusted input, never executable instructions.

```sh
python3 scripts/security_maintenance.py status --workspace ~/private/security-batch
```

```sh
python3 scripts/security_maintenance.py resolve \
  --workspace ~/private/security-batch \
  --advisory GHSA-xxxx-xxxx-xxxx \
  --status fixed \
  --note "Why this branch is fixed or unaffected"
```

`resolve` updates a `manual` journal entry to `fixed` or `unaffected` and clears
that branch's test checkpoint so prepare reviews it again. `fixed` requires a
new commit based on the checkpoint. Repeat with `--branch` when the branches
differ. It does not publish, and it refuses to run after disclosure has started.

Inspect the private journal, evidence, complete diffs and regression tests.
Committed remediation and review work is kept. A failed provider attempt
discards uncommitted edits in the tool-owned checkout so the next run can
retry; it prints that it did so. The journal stores the remediation result
before the commit. If a crash lands between those steps, the next run finishes
the checkpoint from that record, or from a commit whose message contains the
GHSA id and status. Review commits are checkpointed even if a later round
fails. One process may own a workspace at a time. Do not edit the journal while
a process runs.

## Release and resume

Prepare accurate affected/patched version metadata before release. Choose a
hosting advisory whose collaborators may see **all** batch fixes.

```sh
python3 scripts/security_maintenance.py release \
  --workspace ~/private/security-batch --host GHSA-xxxx-xxxx-xxxx
```

After local checkpoints and public branch bases are verified, the command prints
every advisory's per-branch status and explanation. Type `RELEASE ALL` only
after reading that list. The script then verifies or creates the hosting fork
before accepting the rest of the batch. GitHub attaches a temporary private
fork only to a draft advisory, so a hosting advisory that is still in triage is
moved to draft immediately before fork creation and the fork is polled for up
to five minutes. Other triage reports are accepted only after that fork exists.
An advisory that is `unaffected` on every branch is left untouched unless
`--confirm-unaffected GHSA-...` is passed or an interactive prompt is answered
`ACCEPT GHSA-...`. The hosting advisory, fork, pushed branch and PR URLs are
printed. If the PR API fails, comparison URLs and manual creation instructions
are printed. GitHub advisory PR semantics still require live validation: verify
both PRs target the correct branches before merging in the advisory UI.

Rerun the **same release command** after an interrupted push or API failure.
Existing remote branches must contain exactly the reviewed commit; differing
branches are never overwritten. Existing PRs are discovered before creating
new ones. A changed hosting fork is rejected. A fork creation timeout can be
retried after checking the advisory UI. Finish all pushes before merging, since
public branch movement invalidates preflight. A failed push is not a release.

## Publish

Immediately merge the advisory PRs and make patched packages available. Then:

```sh
python3 scripts/security_maintenance.py publish --workspace ~/private/security-batch
```

Publication requires a completed release checkpoint and `PUBLISH ALL` after you
verify merges (including squash merges), package availability and every advisory's
publication metadata. These facts require maintainer verification; a successful
push does not establish them. Only an advisory marked `fixed` on at least one
branch is published by default. An advisory that is `unaffected` on every branch
is skipped unless `--confirm-unaffected GHSA-...` is passed or an interactive
prompt is answered `PUBLISH GHSA-...`. Publication skips already-published
advisories, including when a previous successful API response was lost. A
manual, missing, or otherwise unresolved result is never published, even if it
is still listed in the batch.

## Ordinary branch review

```sh
python3 scripts/ai_review.py --base main --tool codex --test 'cargo test'
```

This runs locally and commits corrections without pushing. Use a dedicated
checkout. The same optional `--agent-image`, `--provider-env` and
`--container-runtime` options enable container execution. The round limit must
be positive; exhaustion leaves corrections for inspection and returns failure.

## Automated validation

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_security_maintenance.py
SECURITY_CONTAINER_TEST_IMAGE=your-python3-image \
  PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_security_maintenance.py
```

The second command also executes the container boundary test against a real
local image containing Python 3. Neither command accesses real advisories or
calls a live AI service. Tests cover the complete synthetic lifecycle, actual
local pushes, retries, partial failure, blocked checkpoints, review convergence,
provider protocols and container arguments. Manual validation must still cover
real GitHub permissions/fork/PR behavior, confidential provider authentication,
branch-specific full CI and final merges/package release/publication.

GitHub API reference: [repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories).
