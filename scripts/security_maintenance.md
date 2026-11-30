# Local security maintenance (experimental)

Run on a dedicated private VM/account, not public Actions. Use a confidential
AI provider and isolate its process and credentials. Removing token environment
variables is not a sandbox: CLI configuration, home-directory credentials and
network access must be restricted independently. Do not give agents release keys.

From the tooling checkout:

    python3 scripts/security_maintenance.py --workspace ~/private/security-batch

The default prepares both main and stable-4.x, using Codex. Use --ai-provider
opencode or --review-provider opencode for an independent provider. Each report
is examined against each branch. The private batch.json contains findings and
checkpoints; never upload it or agent transcripts. Manual findings block release.
If a run stops with uncommitted modifications, inspect them before restarting.
A changed advisory snapshot requires a fresh batch or manual reconciliation.

The built-in checks are a baseline, not complete hosted CI parity. Supply
repeated --ci 'command arguments' options for the actual branch-compatible CI
suite, including packaging and dependency firewall checks where applicable.
Install dependencies in advance. Review the full diffs, including test coverage,
before release. Do not execute reporter-supplied proof-of-concept commands.

Accept validated triage reports in GitHub and prepare accurate affected/patched
version metadata. Create an empty temporary fork for a hosting advisory (prefer
one with no external collaborators). Verify it has no unrelated open PRs.
Then:

    python3 scripts/security_maintenance.py release --workspace ~/private/security-batch --host GHSA-xxxx-xxxx-xxxx

This is the disclosure boundary. Both batch branches are pushed only after
confirmation; the script attempts private PR creation and prints advisory,
branch and PR/compare URLs for immediate manual merging. GitHub's temporary
fork API/PR semantics require live integration testing; do not assume a
successful push means a merge. If a push fails halfway, inspect the remote and
complete the remaining steps manually using the printed URLs. No force pushes.

After merging and releasing patched packages:

    python3 scripts/security_maintenance.py publish --workspace ~/private/security-batch

Verify all advisories before confirming. Publication skips already published
reports on restart. Do not publish an invalid or unresolved report simply
because it is in the batch; reconcile the batch before release.

General-purpose local review (clean checkout):

    python3 scripts/ai_review.py --base main --tool codex --test 'cargo test'

The review loop commits corrections locally, but does not push. It stops when
a fresh review returns no findings and makes no changes, or fails at the
configured round limit.
