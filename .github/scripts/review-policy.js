'use strict';

// This module runs only from trusted main, never from a PR checkout.
const CHECK = 'Review policy';
const ACTIONS_APP = 15368;
const REQUIRED_CI = ['Build', 'Test', 'Clippy', 'Vet Dependencies'];
const AI = new Map([
  ['coderabbitai[bot]', 'coderabbit'],
  ['copilot-pull-request-reviewer[bot]', 'copilot'],
  ['chatgpt-codex-connector[bot]', 'codex'],
  ['cursor[bot]', 'cursor'],
]);
const DELEGATED = /^<!-- review-policy:ai:(coderabbit|copilot|codex) -->\s*$/m;
const CURSOR_AUTOMATION = /^(?:<!-- CURSOR_AUTOMATION_ID: 23db8056-ed14-11f1-a83f-1254d1a6b4db \| RUN_ID: bc-[a-f0-9-]+ -->\r?\n)+/;
const CURSOR_REREVIEW_INTRO = /^Re-review of head \x60[a-f0-9]{7,40}\x60(?: \([^\r\n)]+\))?\.[ \t]+/;
const CURSOR_RESOLVED = 'No blocking issues; this addresses the points from my previous review.';

// These rules come from trusted main, never the candidate PR. Test both
// names of a rename so moving code cannot shed its review requirement.
const SENSITIVE_DIRS = [
  '.github', 'src/pam', 'src/nss', 'src/daemon', 'src/common', 'src/idmap',
  'src/broker', 'src/broker-client', 'src/sso', 'src/cli', 'src/policies',
  'src/sshd-config', 'platform/systemd', 'nix/modules', 'src/overrides',
  'supply-chain',
];
const SENSITIVE_FILES = new Set([
  'scripts/gen_authselect.py', 'scripts/gen_servicefiles.py',
  'scripts/obs_update.py', 'scripts/backport.py', 'scripts/fix-bugs.py',
  'scripts/dependabot_automerge_check.sh', 'scripts/dependabot_rollup.py',
  'scripts/cargo_vet_review.py', 'scripts/cargo-patch-config.toml',
]);
const SECURITY_DEP = /\b(?:libhimmelblau|identity_dbus_broker|broker-client|okta(?:-auth-rs)?|openidconnect|oauth2|libkrimes|kanidm[\w-]*|crypto[\w-]*|rsa|rustls[\w-]*|openssl[\w-]*|ring|aws-lc[\w-]*|webpki[\w-]*|zeroize|secrecy|webauthn[\w-]*|sha2|authenticator|libwebauthn|argon2|pbkdf2|password-hash|rpassword|totp[\w-]*|aead|aes(?:-[\w-]*)?)\b/i;
const MANIFEST_NON_DEP_KEYS = new Set([
  'resolver', 'edition', 'features', 'default-features', 'build', 'workspace',
  'rust-version', 'msrv',
  'post_install_script', 'pre_install_script', 'post_uninstall_script',
  'pre_uninstall_script', 'post_trans_script', 'pre_trans_script',
  'rpm_post_install_script', 'rpm_pre_uninstall_script',
  'assets', 'maintainer-scripts',
  'description', 'name', 'authors', 'license', 'repository', 'homepage',
]);

function manifestTable(line) {
  const match = /^\[([^\]]+)\]/.exec(line.trim());
  return match ? match[1] : null;
}

function dependencyTable(section) {
  if (!section) return false;
  return /^workspace\.(?:dev-|build-)?dependencies(?:\.|$)/i.test(section)
    || /^(?:dev-|build-)?dependencies(?:\.|$)/i.test(section)
    || /^target\.[^.]+\.(?:dev-|build-)?dependencies(?:\.|$)/i.test(section);
}

function packageSection(section) {
  return section === 'package' || section === 'workspace.package';
}

function manifestKey(line) {
  const match = /^([\w.-]+)\s*=/i.exec(line.trim());
  return match ? match[1].toLowerCase() : null;
}

function normalizeManifestDiffLine(line, inDependencyTable, inPackageSection = false) {
  const trimmed = line.trim();
  const key = manifestKey(trimmed);
  if (key && (MANIFEST_NON_DEP_KEYS.has(key) || /^\d/.test(key))) return trimmed;
  if (/^(?:edition|features|default-features)\s*=/i.test(trimmed)) return trimmed;
  const depVersion = /^([\w.-]+)\s*=\s*"[0-9][^"]*"/;
  if (/^version\s*=\s*"/i.test(trimmed)) {
    // Package/workspace version bumps are AI-eligible only with table context.
    if (!(inPackageSection && inDependencyTable === false)) return trimmed;
    return trimmed.replace(/^version\s*=\s*"[^"]*"/, 'version = "VERSION"');
  }
  if (depVersion.test(trimmed)) {
    if (inDependencyTable === true) {
      let normalized = trimmed.replace(depVersion, '$1 = "VERSION"');
      return normalized.replace(/\bversion\s*=\s*"[^"]*"/g, 'version = "VERSION"');
    }
    if (inDependencyTable === false && inPackageSection && key === 'version') {
      return trimmed.replace(depVersion, '$1 = "VERSION"');
    }
    // Without a known dependency table, do not guess; fail closed.
    return trimmed;
  }
  return trimmed;
}

function versionBumpOnly(patch) {
  const removed = [], added = [];
  let inDependencyTable = null;
  let inPackageSection = false;
  let sawSection = false;
  for (const line of patch.split('\n')) {
    if (/^@@/.test(line)) {
      inDependencyTable = null;
      inPackageSection = false;
      // Manifest section context does not carry across diff hunks.
      sawSection = false;
      continue;
    }
    if (/^ /.test(line)) {
      const table = manifestTable(line.slice(1));
      if (table) {
        sawSection = true;
        inDependencyTable = dependencyTable(table);
        inPackageSection = packageSection(table);
      }
      continue;
    }
    if (!/^[+-](?![+-])/.test(line)) continue;
    const content = line.slice(1);
    const table = manifestTable(content);
    if (table) {
      sawSection = true;
      inDependencyTable = dependencyTable(table);
      inPackageSection = packageSection(table);
    }
    const normalized = normalizeManifestDiffLine(content, inDependencyTable, inPackageSection);
    (line[0] === '+' ? added : removed).push(normalized);
  }
  // Patches without a manifest section header cannot establish table context.
  if (!sawSection) return false;
  return removed.length > 0 && JSON.stringify(removed) === JSON.stringify(added);
}

function sensitiveChanges(pr, files) {
  if (!Array.isArray(files) || !Number.isInteger(pr.changed_files)
      || files.length !== pr.changed_files) return ['Changed-file list is incomplete.'];
  const sensitive = [];
  for (const file of files) {
    const paths = [file.filename, file.previous_filename].filter(Boolean);
    if (!paths.length) return ['Changed-file metadata is incomplete.'];
    if (paths.some(p => SENSITIVE_DIRS.some(d => p === d || p.startsWith(`${d}/`))
        || SENSITIVE_FILES.has(p) || /^platform\/[^/]+\/(?:pam-config[^/]*|sshd_config|[^/]+\.(?:service|socket|timer|path|mount))$/.test(p)
        || /(?:^|\/)build\.rs$/.test(p))) {
      sensitive.push(file.filename);
      continue;
    }
    const patch = file.patch;
    const changed = patch?.split('\n').filter(l => /^[+-](?![+-])/.test(l)).join('\n');
    const buildFile = paths.some(p => /(?:^|\/)(?:Cargo\.nix|flake\.lock|flake\.nix|sources\.nix|default\.nix|shell\.nix|Makefile)$/.test(p)
        || p.startsWith('.cargo/'));
    // Build orchestration files need a human until a version-only allowlist
    // exists. Cargo manifests/locks keep the narrower rules below.
    if (buildFile) {
      sensitive.push(file.filename);
      continue;
    }
    if (paths.some(p => /(?:^|\/)(?:Cargo\.toml|Cargo\.lock)$/.test(p))) {
      if (!patch || SECURITY_DEP.test(patch)
          || (paths.some(p => /(?:^|\/)Cargo\.toml$/.test(p)) && !versionBumpOnly(patch))
          || /\b(?:git|path|registry|source|patch|replace|build|features|default-features)\s*[=:]/i.test(changed)
          || /(?:https?:\/\/|git\+|ExecStart|chmod|chown|setcap|rustc-workspace-wrapper)/i.test(changed)) {
        sensitive.push(file.filename);
      }
    }
  }
  return sensitive;
}

// Commands must be the entire comment, not quoted text or a substring of a
// conversation. Full SHAs ensure a new push invalidates every attestation.
function command(comment, sha) {
  if (comment.user?.type !== 'User') return null;
  const match = /^\/(confirm-tested|revoke-tested|sponsor-ai|revoke-sponsor) ([a-f0-9]{40})(?: (https:\/\/github\.com\/[^\s]+))?$/.exec((comment.body || '').trim());
  if (!match || match[2] !== sha || (match[3] && match[1] !== 'confirm-tested')) return null;
  return { action: match[1], evidence: match[3], comment };
}

function latestCommand(comments, permissions, sha, actions) {
  return comments.map(c => command(c, sha))
    .filter(c => c && permissions[c.comment.user.login] === true && actions.includes(c.action))
    .sort((a, b) => (Date.parse(a.comment.updated_at || a.comment.created_at) || 0)
      - (Date.parse(b.comment.updated_at || b.comment.created_at) || 0)
      || Number(a.comment.id) - Number(b.comment.id)).at(-1);
}

async function testingConfirmation({ github, owner, repo, pr, comments, permissions }) {
  const latest = latestCommand(comments, permissions, pr.head.sha, ['confirm-tested', 'revoke-tested']);
  if (latest?.action !== 'confirm-tested') return null;
  if (!latest.evidence) return { by: latest.comment.user.login, url: latest.comment.html_url };
  const url = new URL(latest.evidence);
  const match = /^\/([^/]+)\/([^/]+)\/(issues|pull)\/(\d+)$/.exec(url.pathname);
  const anchor = /^#issuecomment-(\d+)$/.exec(url.hash);
  if (!match || !anchor || url.search || url.origin !== 'https://github.com'
      || match[1].toLowerCase() !== owner.toLowerCase() || match[2].toLowerCase() !== repo.toLowerCase()) return null;
  const number = Number(match[4]);
  if (match[3] === 'pull' ? number !== pr.number : !await linkedIssue(github, owner, repo, pr, number)) return null;
  let evidence;
  try {
    ({ data: evidence } = await github.rest.issues.getComment({ owner, repo, comment_id: Number(anchor[1]) }));
  } catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
  if (evidence.issue_url !== `https://api.github.com/repos/${owner}/${repo}/issues/${number}`
      || evidence.user?.type !== 'User' || !evidence.body?.trim()) return null;
  // The writer attests that the linked human comment reports successful
  // testing of this head and resolution of the bug; no prose classifier.
  return { by: latest.comment.user.login, url: latest.evidence, tester: evidence.user.login };
}

async function linkedIssue(github, owner, repo, pr, number) {
  const explicit = new RegExp(`https://github\\.com/${owner}/${repo}/issues/${number}(?![0-9])`, 'i');
  if (explicit.test(pr.body || '')) return true;
  let cursor = null;
  do {
    const result = await github.graphql(`query($owner:String!,$repo:String!,$number:Int!,$cursor:String) {
      repository(owner:$owner,name:$repo) { pullRequest(number:$number) {
        closingIssuesReferences(first:100,after:$cursor) {
          nodes { number repository { nameWithOwner } } pageInfo { hasNextPage endCursor }
        }
      } }
    }`, { owner, repo, number: pr.number, cursor });
    const connection = result.repository.pullRequest.closingIssuesReferences;
    if (connection.nodes.some(i => i.number === number
        && i.repository.nameWithOwner.toLowerCase() === `${owner}/${repo}`.toLowerCase())) return true;
    cursor = connection.pageInfo.hasNextPage ? connection.pageInfo.endCursor : null;
  } while (cursor);
  return false;
}

function latestBy(items, key, timestamp = () => 0) {
  const result = new Map();
  for (const item of [...items].sort((a, b) => timestamp(a) - timestamp(b) || Number(a.id) - Number(b.id))) {
    result.set(key(item), item);
  }
  return [...result.values()];
}

function delegated(review) {
  return DELEGATED.exec(review.body || '')?.[1]
    // Older reviews in this repository used this explicit disclosure.
    || (/contributing this review as Codex/i.test(review.body || '') ? 'codex' : null);
}

function botReviewProvider(review) {
  const provider = review.user?.type === 'Bot' && AI.get(review.user.login);
  // Only trust the Cursor automation configured for this repository.
  if (provider === 'cursor' && !CURSOR_AUTOMATION.test(review.body || '')) return null;
  return provider;
}

function cursorReportsBlockers(summary) {
  return summary.split(/\r?\n/).some(line => {
    const text = line.trim().replace(/^(?:(?:#{1,6}|[-+*]|\d+[.)])[ \t]+)+/, '').replace(/\*\*|__/g, '');
    return /^(?:actually:[ \t]*)?(?:still[ \t]+)?(?:blockers?\b|blocking\b|must fix\b|changes requested\b)/i.test(text);
  });
}

function cursorOpening(body) {
  return body.replace(CURSOR_AUTOMATION, '').split(/\r?\n\r?\n/, 1)[0].trim().replace(CURSOR_REREVIEW_INTRO, '');
}

function cleanBotReview(review, checks, comments, sha) {
  const provider = botReviewProvider(review);
  if (!provider || review.commit_id !== sha) return null;
  if (!['COMMENTED', 'APPROVED'].includes(review.state)) return null;
  const body = review.body || '';
  if (provider === 'coderabbit') {
    // The app's success check means publication completed, not that there
    // were no findings. Also require its SHA-bound clean review summary.
    const completed = checks.some(c => c.name === 'CodeRabbit'
      && c.app?.id === 347564 && c.app?.slug === 'coderabbitai'
      && c.status === 'completed' && c.conclusion === 'success');
    const summaries = latestBy(comments.filter(c => c.user?.login === 'coderabbitai[bot]'
      && c.user?.type === 'Bot' && (c.body || '').includes('<!-- recent_review_status_start -->')),
    () => 'summary');
    const clean = summaries.some(c => {
      const text = c.body || '';
      return text.includes(`<!-- change_assessment_commit:"${sha}" -->`)
        && /<!-- recent_review_status_start -->\s*No actionable comments were generated in the recent review\.\s*<!-- recent_review_status_end -->/.test(text)
        && !/Failed pre-merge checks:/.test(text);
    });
    return completed && clean && !/Failed pre-merge checks:|Actionable comments posted:\s*[1-9]/.test(body) ? provider : null;
  }
  if (provider === 'copilot') {
    // "No open issues" alone also appears under "Needs a closer look".
    return /^<!-- ccr-overview-v2 -->\s*### (?:🟢[ \t]+)?(?:Ready to approve|Approval recommended)\s*$/m.test(body)
      && /\*\*No open issues\*\*/.test(body) ? provider : null;
  }
  if (provider === 'cursor') {
    // Cursor also submits positive verdicts as COMMENTED reviews, with optional
    // non-blocking notes. Its re-reviews can put the verdict in the opening.
    if (review.state === 'APPROVED') return provider;
    const summary = body.split(/\r?\n\r?\n<div>/)[0].trimEnd();
    if (cursorReportsBlockers(summary)) return null;
    const opening = cursorOpening(summary);
    return /(?:^|\r?\n\r?\n)(?:No changes requested\.(?:[ \t]+Please [^\r\n]+)?|No blocking issues\.?)$/.test(summary)
      || /^No blocking issues\.?$/.test(opening) || opening === CURSOR_RESOLVED
      ? provider : null;
  }
  // A formal Codex review is commit-bound. Reactions on a PR are not and
  // cannot prove that Codex reviewed its current head.
  return /^###?\s*(?:🤖\s*)?Codex Review:\s*(?:Didn't find any major issues\.|No findings\.)/m.test(body)
    ? provider : null;
}

function cleanCodexComment(comments, reviews, sha) {
  const login = 'chatgpt-codex-connector[bot]';
  const latest = latestBy(comments.filter(c => c.user?.type === 'Bot' && c.user.login === login), () => login)[0];
  if (!latest) return false;
  const body = latest.body || '';
  const reviewed = /Reviewed commit:\s*`([a-f0-9]{10,40})`/.exec(body)?.[1];
  if (!reviewed || !sha.startsWith(reviewed)
      || !/^(?:#{1,3}\s*)?(?:[💡🤖]+\s*)?Codex Review:\s*Didn't find any major issues\./mu.test(body)) return false;
  // A newer submitted review can supersede this comment, even on another head.
  return !reviews.some(r => r.user?.type === 'Bot' && r.user.login === login
    && Date.parse(r.submitted_at) > Date.parse(latest.updated_at || latest.created_at));
}

function botChangeDecision(review, checks, comments, sha) {
  if (['CHANGES_REQUESTED', 'DISMISSED'].includes(review.state)) return true;
  if (review.commit_id !== sha) return false;
  if (review.state === 'APPROVED') return true;
  // A fresh general all-clear can still leave the earlier formal request open.
  const body = review.body || '';
  const confirmsResolution = /^Previous blockers (?:are|have been) resolved\.?[ \t]*\r?$/im.test(body)
    || (botReviewProvider(review) === 'cursor' && cursorOpening(body) === CURSOR_RESOLVED);
  return confirmsResolution && Boolean(cleanBotReview(review, checks, comments, sha));
}

function evaluate({ pr, authorCanWrite, permissions, reviews, threads, checks, comments, files, tested = null }) {
  const reasons = [];
  if (pr.base.ref !== 'main') return { eligible: false, reasons: ['Only main is eligible.'] };
  if (pr.state !== 'open' || pr.draft) reasons.push('PR must be open and ready for review.');
  if (threads.some(t => !t.isResolved)) reasons.push('Unresolved review threads remain (including outdated threads).');
  // Human decisions persist across comments.
  const decisions = latestBy(reviews.filter(r => r.user.type === 'User'
    && permissions[r.user.login] && ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state)), r => r.user.login);
  const botReviews = reviews.filter(r => r.state !== 'PENDING' && botReviewProvider(r));
  // Use submission time for bot reviews; review IDs reflect creation order.
  const byLogin = r => r.user.login;
  const submittedAt = r => Date.parse(r.submitted_at) || 0;
  const latestBotReviews = latestBy(botReviews, byLogin, submittedAt);
  const botDecisions = latestBy(botReviews.filter(r => botChangeDecision(r, checks, comments, pr.head.sha)),
    byLogin, submittedAt);
  const blockedBots = new Set(botDecisions.filter(r => r.state === 'CHANGES_REQUESTED').map(byLogin));
  if (blockedBots.size || decisions.some(r => r.state === 'CHANGES_REQUESTED')) {
    reasons.push('An authorized reviewer still requests changes.');
  }
  const votes = new Map();
  for (const review of decisions) {
    if (review.state !== 'APPROVED' || review.commit_id !== pr.head.sha
        || review.user.login === pr.user.login) continue;
    const ai = delegated(review);
    votes.set(ai ? `ai:${ai}` : `human:${review.user.login}`, ai ? 'ai' : 'human');
  }
  for (const review of latestBotReviews) {
    const clean = cleanBotReview(review, checks, comments, pr.head.sha);
    if (clean && review.user.login !== pr.user.login && !blockedBots.has(review.user.login)) {
      votes.set(`ai:${clean}`, 'ai');
    }
  }
  const codex = 'chatgpt-codex-connector[bot]';
  if (pr.user.login !== codex && !blockedBots.has(codex) && cleanCodexComment(comments, latestBotReviews, pr.head.sha)) {
    votes.set('ai:codex', 'ai');
  }
  const humanCount = [...votes.values()].filter(v => v === 'human').length;
  const sponsorship = latestCommand(comments, permissions, pr.head.sha, ['sponsor-ai', 'revoke-sponsor']);
  const sponsoredBot = pr.user.type === 'Bot' && sponsorship?.action === 'sponsor-ai';
  const teamAuthor = authorCanWrite || sponsoredBot;
  const sensitive = sensitiveChanges(pr, files);
  if (sensitive.length && humanCount < 1) reasons.push(`Human approval required for sensitive changes: ${sensitive.join(', ')}.`);
  if (teamAuthor ? votes.size < 1 : votes.size < 2 || humanCount < 1) {
    reasons.push(teamAuthor ? 'Need one current human or AI approval.'
      : 'Need two distinct current reviewers, including a human with write access.');
  }
  // Incomplete API results block manual eligibility too, not just automation.
  if (!Array.isArray(files) || files.length !== pr.changed_files) reasons.push('Cannot verify all changed files.');
  const autoReasons = [];
  if (!teamAuthor) autoReasons.push('Outside-contributor PRs require manual merging by a writer.');
  if (sensitive.length) autoReasons.push('Sensitive changes require manual merging, even with human approval.');
  if (!tested) autoReasons.push('Waiting for a writer to confirm successful testing and bug resolution on this head.');
  return { eligible: reasons.length === 0, reasons, reviewers: [...votes.keys()], sensitive,
    teamAuthor, sponsoredBy: sponsoredBot ? sponsorship.comment.user.login : null,
    autoEligible: reasons.length === 0 && autoReasons.length === 0, autoReasons };
}

function ciReasons(headChecks, headStatuses, mergeChecks = [], mergeStatuses = []) {
  const reasons = [];
  const headLatest = latestBy(headChecks, c => `${c.app?.id}:${c.name}`);
  const mergeLatest = latestBy(mergeChecks, c => `${c.app?.id}:${c.name}`);
  const mandatory = [...headLatest, ...mergeLatest];
  for (const name of REQUIRED_CI) {
    if (!mandatory.some(c => c.name === name && c.app?.id === ACTIONS_APP
      && c.status === 'completed' && c.conclusion === 'success')) reasons.push(`Waiting for successful ${name}.`);
  }
  for (const latest of [headLatest, mergeLatest]) {
    for (const check of latest) {
      // The coordinator and its read-only wakeup are not CI. Counting the
      // running coordinator would prevent it ever reaching the merge call.
      if (check.app?.id === ACTIONS_APP
          && [CHECK, 'Evaluate main reviews', 'Review policy wakeup'].includes(check.name)) continue;
      if (check.status !== 'completed' || !['success', 'neutral', 'skipped'].includes(check.conclusion)) {
        reasons.push(`Check ${check.name} is ${check.conclusion || check.status}.`);
      }
    }
  }
  for (const statuses of [headStatuses, mergeStatuses]) {
    for (const status of latestBy(statuses, s => s.context)) {
      if (status.state !== 'success') reasons.push(`Status ${status.context} is ${status.state}.`);
    }
  }
  return reasons;
}

async function reviewThreads(github, owner, repo, number) {
  const threads = [];
  let cursor = null;
  do {
    const result = await github.graphql(`query($owner:String!,$repo:String!,$number:Int!,$cursor:String) {
      repository(owner:$owner,name:$repo) { pullRequest(number:$number) {
        reviewThreads(first:100,after:$cursor) { nodes { isResolved } pageInfo { hasNextPage endCursor } }
      } }
    }`, { owner, repo, number, cursor });
    const connection = result.repository.pullRequest.reviewThreads;
    threads.push(...connection.nodes);
    cursor = connection.pageInfo.hasNextPage ? connection.pageInfo.endCursor : null;
  } while (cursor);
  return threads;
}

// Required checks are commit-scoped; multiple open PRs on the same head SHA
// cannot publish independent Review policy results. Fail closed unless every
// peer on that SHA satisfies the same gate.
function peerPolicy(item) {
  return item.finalPolicy || item.policy;
}

function sharedHeadCheckEligible(peers, policy) {
  return policy.eligible && peers.every(item => peerPolicy(item).eligible);
}

function sharedHeadAutoEligible(peers, policy) {
  return policy.autoEligible && peers.every(item => peerPolicy(item).autoEligible);
}

async function evaluateAtMergeBoundary({ github, owner, repo, item, canWrite }) {
  const { pr, sha, args, files, permissions } = item;
  const finalReviews = await github.paginate(github.rest.pulls.listReviews, { ...args, pull_number: pr.number });
  const finalComments = await github.paginate(github.rest.issues.listComments, { ...args, issue_number: pr.number });
  const finalThreads = await reviewThreads(github, owner, repo, pr.number);
  for (const login of Object.keys(permissions)) delete permissions[login];
  const finalAuthorCanWrite = pr.user.type === 'User' && await canWrite(pr.user.login);
  for (const review of finalReviews) {
    if (review.user.type === 'User') await canWrite(review.user.login);
  }
  for (const comment of finalComments) {
    if (command(comment, sha)) await canWrite(comment.user.login);
  }
  const finalTested = await testingConfirmation({ github, owner, repo, pr, comments: finalComments, permissions });
  const finalChecks = await github.paginate(github.rest.checks.listForRef, { ...args, ref: sha, filter: 'all' });
  const finalStatuses = await github.paginate(github.rest.repos.listCommitStatusesForRef, { ...args, ref: sha });
  let finalMergeChecks = [];
  let finalMergeStatuses = [];
  if (pr.merge_commit_sha && pr.merge_commit_sha !== sha) {
    finalMergeChecks = await github.paginate(github.rest.checks.listForRef, { ...args, ref: pr.merge_commit_sha, filter: 'all' });
    finalMergeStatuses = await github.paginate(github.rest.repos.listCommitStatusesForRef, { ...args, ref: pr.merge_commit_sha });
  }
  const finalCI = ciReasons(finalChecks, finalStatuses, finalMergeChecks, finalMergeStatuses);
  const finalPolicy = evaluate({ pr, authorCanWrite: finalAuthorCanWrite, permissions,
    reviews: finalReviews, comments: finalComments, threads: finalThreads, files, tested: finalTested,
    checks: latestBy(finalChecks, c => `${c.app?.id}:${c.name}`) });
  return { finalPolicy, finalCI };
}

// Event payloads select work only; all authorization still comes from fresh API reads.
function affectedPRs(prs, context) {
  const event = context.payload || {};
  const numbers = new Set();
  const shas = new Set();
  if (context.eventName === 'pull_request_target') {
    numbers.add(event.pull_request?.number);
    if (event.action === 'synchronize' && event.before) shas.add(event.before);
  }
  else if (context.eventName === 'issue_comment' && event.issue?.pull_request) numbers.add(event.issue.number);
  else if (context.eventName === 'workflow_run') {
    for (const pr of event.workflow_run?.pull_requests || []) numbers.add(pr.number);
    // Fork workflow runs can have an empty pull_requests array.
    if (event.workflow_run?.head_sha) shas.add(event.workflow_run.head_sha);
  } else if (context.eventName === 'check_run') {
    if (event.check_run?.head_sha) shas.add(event.check_run.head_sha);
  } else if (context.eventName === 'status' && event.sha) shas.add(event.sha);
  // Schedules, dispatches, issue evidence comments and unknown payloads sweep all.
  if (![...numbers, ...shas].some(Boolean)) return prs;
  for (const pr of prs) {
    if (numbers.has(pr.number) || shas.has(pr.merge_commit_sha)) shas.add(pr.head.sha);
  }
  // Always include every sibling sharing the affected commit's required check.
  return prs.filter(pr => numbers.has(pr.number) || shas.has(pr.head.sha));
}

// A new or changed sibling must never inherit an earlier cohort's success.
function reconcilePeers(peers, open, sha) {
  return open.filter(pr => pr.head.sha === sha).map(current =>
    peers.find(peer => peer.pr?.number === current.number
      && peer.sha === sha && peer.pr.base.sha === current.base.sha
      && peer.pr.draft === current.draft)
    || { summary: current, policy: { eligible: false, autoEligible: false } });
}

function sameCheck(existing, check) {
  return existing.status === check.status && existing.conclusion === check.conclusion
    && existing.output?.title === check.output.title
    && existing.output?.summary === check.output.summary;
}

async function run({ github, context, core, merge = false, sleep = ms => new Promise(resolve => setTimeout(resolve, ms)) }) {
  const { owner, repo } = context.repo;
  // Both the trigger and this API filter enforce the main-only scope.
  const listOpen = () => github.paginate(github.rest.pulls.list, { owner, repo, state: 'open', base: 'main', per_page: 100 });
  const open = await listOpen();
  const permissionCache = new Map();
  const prs = [...affectedPRs(open, context)];
  const queuedHeads = new Set(prs.map(pr => `${pr.number}:${pr.head.sha}`));
  const attempts = new Map();
  async function enqueueCohort(current, includeCurrent = false) {
    const cohort = [...await listOpen()];
    if (includeCurrent) cohort.push(current);
    for (const peer of cohort.filter(peer => peer.head.sha === current.head.sha)) {
      const key = `${peer.number}:${peer.head.sha}`;
      if (!includeCurrent && peer.number === current.number) {
        queuedHeads.add(key);
        continue;
      }
      if (!queuedHeads.has(key) && (attempts.get(peer.number) || 0) < 3) {
        queuedHeads.add(key);
        prs.push(peer);
      }
    }
  }
  let errors = 0;
  const evaluated = [];
  const evaluationFailuresBySha = new Map();
  for (const summary of prs) {
    if ((attempts.get(summary.number) || 0) >= 3) continue;
    attempts.set(summary.number, (attempts.get(summary.number) || 0) + 1);
    let pr;
    try {
      pr = (await github.rest.pulls.get({ owner, repo, pull_number: summary.number })).data;
      if (pr.base.ref !== 'main' || pr.state !== 'open') continue;
      if (summary.head.sha !== pr.head.sha) {
        // Reload membership and expand the work queue before evaluating a new head.
        await enqueueCohort(pr);
      }
      const sha = pr.head.sha;
      const args = { owner, repo, per_page: 100 };
      const permissions = {};
      async function canWrite(login, refresh = false) {
        if (Object.hasOwn(permissions, login)) return permissions[login];
        try {
          if (!refresh && permissionCache.has(login)) return (permissions[login] = permissionCache.get(login));
          const { data } = await github.rest.repos.getCollaboratorPermissionLevel({ owner, repo, username: login });
          const allowed = data.user?.permissions?.push === true
            || ['write', 'maintain', 'admin'].includes(data.permission);
          permissionCache.set(login, allowed);
          return (permissions[login] = allowed);
        } catch (error) {
          if (error.status === 404) return (permissions[login] = false);
          throw error;
        }
      }
      const authorCanWrite = pr.user.type === 'User' && await canWrite(pr.user.login);
      const reviews = await github.paginate(github.rest.pulls.listReviews, { ...args, pull_number: pr.number });
      for (const review of reviews) {
        if (review.user.type === 'User') await canWrite(review.user.login);
      }
      const threads = await reviewThreads(github, owner, repo, pr.number);
      const comments = await github.paginate(github.rest.issues.listComments, { ...args, issue_number: pr.number });
      for (const comment of comments) {
        if (command(comment, sha)) await canWrite(comment.user.login);
      }
      const files = await github.paginate(github.rest.pulls.listFiles, { ...args, pull_number: pr.number });
      const tested = await testingConfirmation({ github, owner, repo, pr, comments, permissions });
      const checks = await github.paginate(github.rest.checks.listForRef, { ...args, ref: sha, filter: 'all' });
      const statuses = merge ? await github.paginate(github.rest.repos.listCommitStatusesForRef, { ...args, ref: sha }) : [];
      const policy = evaluate({ pr, authorCanWrite, permissions, reviews, threads, files, tested,
        checks: latestBy(checks, c => `${c.app?.id}:${c.name}`), comments });
      let mergeChecks = [];
      let mergeStatuses = [];
      if (merge && pr.merge_commit_sha && pr.merge_commit_sha !== sha) {
        mergeChecks = await github.paginate(github.rest.checks.listForRef, { ...args, ref: pr.merge_commit_sha, filter: 'all' });
        mergeStatuses = await github.paginate(github.rest.repos.listCommitStatusesForRef, { ...args, ref: pr.merge_commit_sha });
      }
      // PR workflows may report on the synthetic merge SHA instead of head.
      // Mandatory names may succeed on either ref; other checks and statuses
      // are evaluated per ref so one cannot hide a failure on the other.
      const ci = merge ? ciReasons(checks, statuses, mergeChecks, mergeStatuses) : [];
      const fresh = (await github.rest.pulls.get({ owner, repo, pull_number: pr.number })).data;
      if (fresh.head.sha !== sha || fresh.base.ref !== 'main' || fresh.base.sha !== pr.base.sha
          || fresh.state !== 'open' || fresh.draft !== pr.draft) {
        core.info(`#${pr.number}: PR changed during evaluation; refresh its current cohort.`);
        if (fresh.head.sha !== sha && fresh.base.ref === 'main' && fresh.state === 'open') {
          // Immediately invalidate any shared success on the newly joined head,
          // even if membership loading or a bounded reevaluation later fails.
          await github.rest.checks.create({ owner, repo, name: CHECK, head_sha: fresh.head.sha,
            external_id: `main-review-policy:${pr.number}`, status: 'completed', conclusion: 'failure',
            output: { title: 'Policy reevaluation required after head change',
              summary: 'The new head and its current peers must complete policy evaluation.' } });
          await enqueueCohort(fresh, true);
        }
        // Same commit-scoped required checks bind every PR on this head. Until a
        // full evaluation succeeds, treat a raced sibling as a blocking peer.
        const blocked = evaluationFailuresBySha.get(sha) || [];
        blocked.push({ summary, policy: { eligible: false, autoEligible: false } });
        evaluationFailuresBySha.set(sha, blocked);
        continue;
      }
      // A stable reevaluation supersedes an earlier failure for this PR/head.
      evaluationFailuresBySha.set(sha, (evaluationFailuresBySha.get(sha) || [])
        .filter(peer => peer.summary.number !== pr.number));
      evaluated.push({ summary, pr, fresh, sha, args, permissions, canWrite, authorCanWrite, policy, ci,
        tested, files, checks });
    } catch (error) {
      errors++;
      core.error(`#${summary.number}: ${error.message}`);
      const headSha = pr?.head?.sha || summary.head?.sha;
      const baseRef = pr?.base?.ref || summary.base?.ref;
      if (headSha && baseRef === 'main') {
        const failure = { owner, repo, name: CHECK, status: 'completed', conclusion: 'failure',
          output: { title: 'Policy evaluation failed', summary: 'Inspect the Main review policy workflow logs. No automatic merge was attempted after this error.' } };
        await github.rest.checks.create({ ...failure, head_sha: headSha, external_id: `main-review-policy:${summary.number}` });
        const blocked = evaluationFailuresBySha.get(headSha) || [];
        blocked.push({ summary, policy: { eligible: false, autoEligible: false } });
        evaluationFailuresBySha.set(headSha, blocked);
      }
    }
  }
  const peersBySha = new Map();
  for (const item of evaluated) {
    const peers = peersBySha.get(item.sha) || [];
    peers.push(item);
    peersBySha.set(item.sha, peers);
  }
  for (const [sha, blocked] of evaluationFailuresBySha) {
    const peers = peersBySha.get(sha) || [];
    peers.push(...blocked);
    peersBySha.set(sha, peers);
  }
  for (const item of evaluated) {
    let checkId;
    const { pr, fresh, sha, args, permissions, canWrite, authorCanWrite, policy, ci, tested, files, checks } = item;
    const existing = [...checks].sort((a, b) => Number(b.id) - Number(a.id)).find(c => c.name === CHECK && c.app?.id === ACTIONS_APP
      && c.external_id === `main-review-policy:${pr.number}`);
    checkId = existing?.id;
    try {
      const publicationMembership = await listOpen();
      if (!publicationMembership.some(current => current.number === pr.number && current.head.sha === sha)) continue;
      const peers = reconcilePeers(peersBySha.get(sha), publicationMembership, sha);
      const sharedEligible = sharedHeadCheckEligible(peers, policy);
      const sharedAutoEligible = sharedHeadAutoEligible(peers, policy);
      const extraReasons = [];
      if (peers.length > 1 && !sharedEligible) {
        const blocked = peers.filter(peer => peer.summary?.number !== pr.number && !peerPolicy(peer).eligible)
          .map(peer => `#${peer.summary.number}`);
        if (blocked.length) extraReasons.push(`Another open main PR on this commit still fails review policy: ${blocked.join(', ')}.`);
      }
      const description = [...policy.reasons, ...ci, ...policy.autoReasons, ...extraReasons];
      const output = {
        title: sharedEligible ? 'Review requirements satisfied' : 'Waiting for reviews or discussion resolution',
        summary: [`Author has write access: ${authorCanWrite}.`,
          `AI companion sponsor: ${policy.sponsoredBy || 'none'}.`,
          `Sensitive paths: ${(policy.sensitive || []).join(', ') || 'none'}.`,
          `Testing confirmed by: ${tested?.by || 'nobody'}${tested?.url ? ` (${tested.url})` : ''}.`,
          `Current reviewers: ${(policy.reviewers || []).join(', ') || 'none'}.`,
          ...description, merge ? 'Automatic squash merge enabled.' : 'Report only; automatic merging disabled.'].join('\n\n'),
      };
      // This check represents reviews only. Native required CI remains an
      // independent server-side gate, and the coordinator also inspects CI.
      const check = { owner, repo, name: CHECK, status: 'completed',
        conclusion: sharedEligible ? 'success' : 'failure', output };
      if (existing) {
        checkId = existing.id;
        if (!sameCheck(existing, check)) await github.rest.checks.update({ ...check, check_run_id: checkId });
      } else {
        const created = await github.rest.checks.create({ ...check, head_sha: sha, external_id: `main-review-policy:${pr.number}` });
        checkId = created.data.id;
      }
      core.info(`#${pr.number}: ${description.join(' ') || 'Ready to merge.'}`);
      // GitHub enforces protections again at merge time; never use an admin
      // bypass. Unknown/blocked/behind states wait instead of forcing merge.
      if (merge && sharedAutoEligible && ci.length === 0) {
        // Publishing success can unblock GitHub's asynchronously computed merge state.
        let mergeReady;
        for (let attempt = 0; attempt < 3; attempt++) {
          mergeReady = (await github.rest.pulls.get({ owner, repo, pull_number: pr.number })).data;
          if (mergeReady.head.sha !== sha || mergeReady.base.ref !== 'main'
              || mergeReady.base.sha !== pr.base.sha || mergeReady.state !== 'open' || mergeReady.draft) break;
          if (mergeReady.mergeable === true && mergeReady.mergeable_state === 'clean') break;
          if (attempt < 2) await sleep(1000);
        }
        if (mergeReady.head.sha !== sha || mergeReady.base.ref !== 'main'
            || mergeReady.base.sha !== pr.base.sha || mergeReady.state !== 'open' || mergeReady.draft
            || mergeReady.mergeable !== true || mergeReady.mergeable_state !== 'clean') continue;
        // Mergeability may have computed a new synthetic commit since evaluation.
        item.pr = { ...pr, merge_commit_sha: mergeReady.merge_commit_sha };
        // Re-read reviews, threads, permissions and attestations at the merge
        // boundary. GitHub's SHA lease and native protections remain the final
        // guard; reads and a merge cannot be made atomic through this API.
        let finalCI;
        for (const peer of peers) {
          if (!peer.pr || !peer.canWrite) continue;
          const reloaded = await evaluateAtMergeBoundary({ github, owner, repo, item: peer, canWrite: login => peer.canWrite(login, true) });
          peer.finalPolicy = reloaded.finalPolicy;
          if (peer.summary.number === pr.number) finalCI = reloaded.finalCI;
        }
        if (finalCI === undefined) {
          const reloaded = await evaluateAtMergeBoundary({ github, owner, repo, item, canWrite: login => canWrite(login, true) });
          item.finalPolicy = reloaded.finalPolicy;
          finalCI = reloaded.finalCI;
        }
        const finalPolicy = item.finalPolicy;
        const finalPeers = reconcilePeers(peers, await listOpen(), sha);
        const finalSharedEligible = sharedHeadCheckEligible(finalPeers, finalPolicy);
        const finalSharedAutoEligible = sharedHeadAutoEligible(finalPeers, finalPolicy);
        if (!finalSharedAutoEligible || finalCI.length) {
          await github.rest.checks.update({ ...check, check_run_id: checkId,
            conclusion: finalSharedEligible ? 'success' : 'failure',
            output: { title: 'Automatic merge deferred after revalidation',
              summary: [...finalPolicy.reasons, ...finalPolicy.autoReasons, ...finalCI].join('\n\n') } });
          continue;
        }
        const finalPR = (await github.rest.pulls.get({ owner, repo, pull_number: pr.number })).data;
        if (finalPR.head.sha !== sha || finalPR.base.ref !== 'main' || finalPR.base.sha !== pr.base.sha
            || finalPR.merge_commit_sha !== item.pr.merge_commit_sha
            || finalPR.state !== 'open' || finalPR.draft || finalPR.mergeable !== true
            || finalPR.mergeable_state !== 'clean') continue;
        const result = await github.rest.pulls.merge({ owner, repo, pull_number: pr.number,
          merge_method: 'squash', sha });
        core.info(`#${pr.number}: ${result.data.message}`);
      }
    } catch (error) {
      errors++;
      core.error(`#${pr.number}: ${error.message}`);
      const failure = { owner, repo, name: CHECK, status: 'completed', conclusion: 'failure',
        output: { title: 'Policy evaluation failed', summary: 'Inspect the Main review policy workflow logs. No automatic merge was attempted after this error.' } };
      if (checkId) await github.rest.checks.update({ ...failure, check_run_id: checkId });
      else await github.rest.checks.create({ ...failure, head_sha: sha, external_id: `main-review-policy:${pr.number}` });
    }
  }
  if (errors) core.setFailed(`${errors} PR policy evaluation(s) failed.`);
}

module.exports = { run, evaluate, ciReasons, cleanBotReview, sensitiveChanges,
  sharedHeadCheckEligible, sharedHeadAutoEligible, peerPolicy,
  testingConfirmation, command, REQUIRED_CI, CHECK, affectedPRs, reconcilePeers };

