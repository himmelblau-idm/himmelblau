# Local security maintenance

This tooling prepares fixes for `main` and `stable-4.x` in a private workspace.
It never runs in public CI with real reports. The public workflow tests use
synthetic advisories, fake providers and local bare Git repositories.

## Environment

Run in your existing laptop, workstation or development container environment
with Python 3, Git, GitHub CLI, Codex (or OpenCode), Rust, the project's native
build dependencies and the tools required by your CI commands installed.
Authenticate `gh` and the selected AI CLI normally in that environment. The
GitHub account needs repository security advisory write access and permission
to create temporary forks. Git HTTPS authentication must also work for cloning
and private pushes.

Agents and test commands run directly in this environment; the workflow does
not launch additional containers or require an image or credential file.
The AI CLI uses its existing login/configuration (`HOME` and `CODEX_HOME` are
preserved). Provider environment variables are passed through, while GitHub,
AWS, SSH and other unrelated secrets are filtered from the agent environment.
Tests use the current environment and can access the network and installed
dependencies. Codex retains its own workspace sandbox.

The workspace contains unpublished vulnerabilities. Keep it outside public
checkouts and do not upload `batch.json`.

## Prepare and inspect

To prepare all open advisories as one batch, run from the repository root:

```sh
make security-maintenance
```

This uses `~/security-batch` and your installed, authenticated Codex CLI. It
prompts you to confirm the complete advisory set before processing both
branches. Rerun the same command to resume the batch. To change the workspace:

```sh
make security-maintenance SECURITY_WORKSPACE=/path/to/security-batch
```

The target runs preparation only; release and publication are separate steps.
For a selected batch, a different provider or a custom CI plan, invoke the
script directly:

```sh
python3 scripts/security_maintenance.py prepare \
  --workspace ~/security-batch \
  --advisory GHSA-xxxx-xxxx-xxxx \
  --ci-plan ~/security-ci.json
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
Before any remediation or review agent runs, prepare checks directly invoked
`cargo fmt`, `cargo clippy`, `cargo deny`, and `cargo vet` commands from both
branches' effective CI lists using version probes in their checkout directories.
Failures report the branch, probe error and manual installation command. This
checks availability, not whether the eventual validation will pass. Shell-wrapped
commands and other custom prerequisites remain the operator's responsibility.

The default CI needs the Rust `rustfmt` and `clippy` components, plus the separate
`cargo-deny` and `cargo-vet` tools. For example, install missing tools manually:

```sh
rustup component add rustfmt clippy
cargo install cargo-deny --locked
cargo install cargo-vet --locked
```

Use tool versions compatible with the branch and its CI policy. Verify the tools
in the environment used to launch the batch, including its `PATH`, `CARGO_HOME`
and any checkout-specific Rust toolchain selection.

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
prints its exit code and the path to a private, mode-0600 JSON diagnostic file
in the checkout's `.git` directory (`ai-failure-*.json`). The file preserves the
provider, command, working directory, stdout and stderr. Treat these files as
confidential; they survive worktree cleanup and are excluded from commits.
A failed provider attempt leaves uncommitted edits in place. On resume, an AI
recovery pass inspects interrupted work before deciding how to continue; it does
not blindly reset or clean the checkout. The journal stores the remediation result
before the commit. If a crash lands between those steps, the next run finishes
the checkpoint from that record, or from a commit whose message contains the
GHSA id and status. Review commits are checkpointed even if a later round
fails. One process may own a workspace at a time. Do not edit the journal while
a process runs.

## Progress display

Preparation prints a text progress bar for each branch's recovery, remediation,
review and final validation stages. Advisory progress includes the GHSA id being
worked on and identifies cached results reused on resume. Review output shows
the current round and limit; validation output names each command and its index.
Long operations print a `still running` update with elapsed time every 30 seconds.
Each operation reports completion or failure and its elapsed time.

Progress goes to stderr without terminal cursor manipulation or captured child
output, so command stdout, stderr and errors remain visible and redirected logs
remain readable. The final branch count distinguishes completed validation from
branches blocked on manual findings. Advisory counts measure recorded results.
`--rounds` sets the limit for initial corrective passes and a separate limit
for targeted follow-up passes. Both limits default to three.

## Recover an interrupted preparation

When validation includes `cargo fmt --all -- --check` (or `cargo fmt -- --check`),
each review round first applies the matching `cargo fmt` command after the AI
review. Formatting edits are validated, committed, and reviewed in a fresh round
before preparation can converge. Validation commands remain read-only, including
when they fail. A failed command sends its command line, exit status, and up to
64 KiB of diagnostic output to the configured review provider for repair. Output
also remains visible in the terminal. Repairs preserve existing work, run Cargo
formatting when configured, and restart the complete branch-specific check list.
Each validation pass allows up to `--rounds` repair attempts. No source changes,
unresolved repair findings, invalid agent responses, and execution errors stop
the run and preserve work for recovery. Checks that modify source files or HEAD
stop immediately without triggering repair.

Any repair must pass a fresh independent review before a validation checkpoint
can be saved. This also applies to failures during final validation: repaired
changes are committed, reviewed again, and checked again. Final validation may
return to review up to `--rounds` times; a persistent failure then stops the run.
Exhausted repair attempts and formatter execution errors preserve edits and
commits for recovery; they never mark the branch validated.

Each corrective round receives the prior round's unresolved findings. If the
last corrective round commits changes and reports no remaining findings,
preparation requests an independent, read-only review of the committed diff.
If the corrective round or the read-only review leaves unresolved findings,
preparation gives the editing agent those specific findings to investigate and
fix. Each targeted pass validates and commits corrections, then requests a
fresh read-only review of the full diff. A clean verification reruns the
checks on that commit before preparation proceeds to final validation.

If findings remain after all targeted passes, preparation stops and prints the
path to a private, mode-0600 `ai-review-findings-*.json` file in that checkout's
`.git` directory. The file records the review response and commit. On resume,
when the saved base and HEAD match the checkout, review starts with targeted
follow-up using those findings.

A failed validation command does not mean that remediation was lost. Prepare
records advisory results and commits as it proceeds. Successful individual test
commands are not checkpointed: review and validation run again for a branch
without a completed test checkpoint. The next branch may not have started yet.

1. Ensure no batch process is running. Before retrying, make a private,
   permission-preserving copy of the entire workspace, including `batch.json`,
   each checkout's `.git` directory, and untracked files. Keep that backup outside
   public checkouts. Do not delete the journal or reset the branches.
2. Run `status --workspace /path/to/security-batch` with this script, and inspect
   each existing checkout with `git status --short`. Compare its `git rev-parse
   HEAD` to the journal's saved branch `head`; inspect pending results and local
   diffs privately. A missing `tested` checkpoint is expected after failed tests.
3. Leave useful uncommitted edits in place for AI recovery. Review runs tests
   before committing corrections, so a test failure can leave useful source edits
   and new tests uncommitted. Resume snapshots the staged and unstaged diffs plus
   untracked files into a private, mode-0600 archive under each checkout's
   `.git/security-recovery/`, then asks a read-only AI pass to classify them using
   the diffs, files, history, advisory evidence and journal. The recovery decision
   and explanation are saved beside the archive and printed. Source changes,
   tests and partial fixes are preserved in a recovery commit; completed findings
   get recorded results, unfinished remediation continues, and independent review
   and validation run afterward. Only edits classified entirely as disposable
   generated output are cleaned, after archiving. Ambiguous or invalid decisions
   stop without host-side cleanup. Unexpected HEAD differences outside supported
   checkpoint recovery still require manual reconciliation. Do not rewrite the
   journal to bypass that check. Archives contain the original `HEAD`, separate
   `staged.patch` and `unstaged.patch` files, and original untracked files under
   `untracked/`; they remain outside commits.
4. Repair the reported prerequisite in the batch's launch environment. For
   `error: no such command: deny`, install `cargo-deny` manually with `cargo
   install cargo-deny --locked`. In each existing checkout, verify `cargo deny
   --version`, `cargo vet --version`, `cargo fmt --version`, and `cargo clippy
   --version` if using the default CI list. Install any other missing tools.
5. Rerun the original preparation command with the same workspace, advisory
   selection, provider and custom CI arguments. For the Makefile default:

   ```sh
   make security-maintenance SECURITY_WORKSPACE=/home/dmulder/security-batch
   ```

   The failure message prints the script invocation to resume. Recorded results
   are skipped, unfinished advisories continue, and branches without a valid
   checkpoint repeat review and validation. A recovery commit itself never marks
   a branch tested. Changed advisory evidence still
   stops preparation and must be reconciled explicitly.
6. After preparation, verify every batch advisory has a result on both branches,
   with no unresolved manual findings. Each checkout must be clean, with actual
   HEAD matching both its saved `head` and `tested` values. Inspect the private
   diffs before starting the separate release procedure.

The presence of committed fixes alone does not establish a successful review or
validation checkpoint. Never set `tested` manually or omit the failed check to
force completion.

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
checkout. The standalone review CLI also supports optional container execution
with `--agent-image`, `--provider-env` and `--container-runtime`. A positive
`--rounds` value limits both initial corrective passes and targeted follow-ups.

## Automated validation

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_security_maintenance.py
SECURITY_CONTAINER_TEST_IMAGE=your-python3-image \
  PYTHONDONTWRITEBYTECODE=1 python3 scripts/test_security_maintenance.py
```

The second command also checks the standalone review CLI's optional container
execution against a real local image containing Python 3. Neither command accesses real advisories or
calls a live AI service. Tests cover the complete synthetic lifecycle, actual
local pushes, retries, partial failure, blocked checkpoints, review convergence,
provider protocols and container arguments. Manual validation must still cover
real GitHub permissions/fork/PR behavior, confidential provider authentication,
branch-specific full CI and final merges/package release/publication.

GitHub API reference: [repository security advisories](https://docs.github.com/en/rest/security-advisories/repository-advisories).
