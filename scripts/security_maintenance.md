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
or include pre-populated caches and offline dependencies in the image. Test
containers have no network; install/fetch dependencies in advance. Container
HOME is `/tmp/home`; image binaries must be accessible to the host user's UID.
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
Git metadata is read-only, capabilities are dropped, privilege escalation is
disabled, and the image filesystem is read-only. Tests receive neither provider
credentials nor network access. The Docker socket, orchestrator home, batch
journal and other branch checkouts are not mounted. The container runtime and
image are trusted; this is not protection against a container runtime escape.

## Prepare and inspect

```sh
python3 scripts/security_maintenance.py prepare \
  --workspace ~/private/security-batch \
  --agent-image security-tooling:local \
  --provider-env ~/private/provider.env \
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

Each advisory is evaluated independently on each branch. Fixed findings receive
local commits; unaffected findings require evidence. Manual findings block
release. An independent review loop fixes issues, tests and commits corrections,
and requires a fresh round with no changes/findings before convergence.
Use `--review-provider` and `--review-cli` to select a different reviewer.
Reports are untrusted input, never executable instructions.

```sh
python3 scripts/security_maintenance.py status --workspace ~/private/security-batch
```

Inspect the private journal, evidence, complete diffs and regression tests.
A failed run preserves its work. Inspect an unclean checkout before retrying;
the script refuses to discard or silently adopt unknown changes. Review commits
are checkpointed even if a later round fails. A changed advisory evidence
snapshot requires a new workspace or explicit manual reconciliation. One process
may own a workspace at a time. Do not edit the journal while a process runs.

## Release and resume

Prepare accurate affected/patched version metadata before release. Choose a
hosting advisory whose collaborators may see **all** batch fixes.

```sh
python3 scripts/security_maintenance.py release \
  --workspace ~/private/security-batch --host GHSA-xxxx-xxxx-xxxx
```

After local checkpoints and public branch bases are verified, type `RELEASE ALL`.
Only then does the script accept triage reports (transition to draft), create a
temporary private fork if necessary, poll up to five minutes for it, push the
reviewed commit IDs and attempt private PR creation. The hosting advisory, fork,
pushed branch and PR URLs are printed. If the PR API fails, comparison URLs and
manual creation instructions are printed. GitHub advisory PR semantics still
require live validation: verify both PRs target the correct branches before
merging in the advisory UI.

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
push does not establish them. Publication skips already-published advisories,
including when a previous successful API response was lost. Never publish an
invalid or unresolved report simply because it belongs to the batch.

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
