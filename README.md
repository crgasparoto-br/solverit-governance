# SolverIT governance controller

This repository contains an inactive prototype for a GitHub App check.
Product approval and candidate execution are explicitly blocked until the
missing security boundaries below are implemented and verified.

## Current status

The versioned controller policy is disabled and its App ID is unset. At the
last administrative readback, the repository was public, the
`approval-authority` environment was restricted to `main`, and its secret set
was empty. The active ruleset required pull requests, disallowed bypass, and
required the `Governance tests` GitHub Actions check. Recheck installation,
environment and ruleset state before any administrative action. This prototype
is not an operational approval authority and must not replace any Solverskills
rule.

## Trust boundaries

- The controller runs only from this repository's protected `main`, through
  `workflow_dispatch` or a bounded scheduled reconciliation.
- The target pull request is read as GitHub API data. The controller does not
  check out, import, build, or execute its head.
- The administrative policy fixes the intended test command and source-byte
  limit. The target reader checks the preview commit's ordered parents and
  tree, and verifies changed blob bytes against Git object IDs. This is not
  a complete evidence collector or a review of the product.
- The prior candidate job did not isolate network, filesystem or processes
  and did not transfer authenticated evidence to the authorizer. It is now
  blocked instead of executing candidate code. The product approval preflight
  and execution path are also blocked, even if activation settings are changed.
- A production-ready implementation still requires isolated execution, a
  minimal authenticated artifact bound to the workflow run and attempt,
  substantive review validation, and durable decision storage.
- `policy/controller.json` remains disabled, with no App ID configured.

## Reconciliation and revocation

The local `DecisionStore` is a prototype file and is neither connected to
authorization nor durable across GitHub-hosted runners. It does not revoke
old checks. The workflow's concurrency group does not exclude other GitHub
merge paths. No mandatory integration barrier is implemented or enforced.
If the GitHub API is unavailable, an already visible check may remain green
and cannot necessarily be revoked. Keep the product ruleset unchanged and
do not use this prototype as an integration authority.

The inactive M4 ledger models an append-only history on an administrative Git
ref. The signed M4a service connects it to M3, but not to the approval
controller, a workflow or an integration executor. Its tests use an in-memory
Git API fixture, not GitHub or independent runners.
The component requires a separately pinned genesis, authenticated GitHub
access and an existing protected ref with exclusive trusted writers and no
deletion or force updates. These protections are not configured or verified
here. A ref reset to an older valid ancestor is indistinguishable from an old
read without an independent monotonic anchor; exclusive ref protection and
authenticated read consistency are prerequisites, not properties of the
component. Review events deleted before observation cannot be reconstructed.
Only digests and identifiers belong in the ledger because this repository is
public. Do not configure or use it for approval until the end-to-end authority,
reconciliation and integration barriers have been independently reviewed and
the separately authorized GitHub pilot has established their limits.

## Controller updates

The workflow has a separate `workflow_dispatch` path for an administrative
controller PR. It runs only from `main` for the authorized operator, uses the
`approval-authority` environment restricted to `main`, and mints a short-lived
token from the dedicated App scoped to this repository. The repository
`GITHUB_TOKEN` has no Checks write permission. It reads the exact PR
base/HEAD, Git trees and changed-file inventory through the API; candidate
files are never checked out or executed. The operator must explicitly set
`authorize_controller_update=true`. The separate environment variable
`CONTROLLER_UPDATES_ENABLED` must also be exactly `true`; otherwise the
workflow fails before minting an App token. It is unset by default and is
independent of the product approval switch, so maintenance can be enabled
separately after administrative authorization.

The latest immutable PR comment must start with
`SOLVERIT_CONTROLLER_UPDATE_REVIEW_V1` and contain a JSON report binding the
repository, PR, base/HEAD, both tree SHAs and `diff_sha256`, with
`assurance=operator-attested-controller-update-review`,
`acknowledgement=single-operator-review-context-declared-not-cryptographically-proven`,
distinct implementation/audit context references, `separate_context_attested=true`,
`conclusion=approved`, and an empty `findings` list. The workflow re-reads the
diff and review, preserves a comment-ID revocation watermark, and emits
`SolverIT Controller Update Authorization (exact SHA)` on that PR HEAD. Its
check is an explicit administrative authorization, not the product App check
or proof of a second reviewer.

The authorization route is implemented and locally tested, but the
administrative ruleset requires the technical CI check but does **not yet
require** the update-authorization check. The initial App installation is a
separate, explicitly authorized administrative operation after independent
review; it must not wait for the update-authorization check to exist. Keep the controller and
`AUTHORITY_ENABLED` and `CONTROLLER_UPDATES_ENABLED` inactive during that
installation, use minimum App permissions, and read back the installation and
environment before any activation. The App must be installed on `solverit-governance` with Checks
write and read-only repository access before either App-emitted check path can
run.

After initial installation, exercise this route on a subsequent controller
update, authenticate its exact App emitter, and only then add
`SolverIT Controller Update Authorization (exact SHA)` as a required
administrative check for future updates, after establishing an independently
reviewed recovery procedure for an unavailable or defective authorizer. A
reviewed revert through the same required check alone cannot recover from an
authorizer that cannot emit that check. This check is not a prerequisite for
the initial installation or initial controller merge. Product authority
activation and Solverskills ruleset migration still require separate
operational proof and independent review. Each merged commit SHA is the
immutable controller version; rollback must be a reviewed revert through the
same protected branch, not a mutable tag or direct ref update.

An administrator-created installation or environment change is not an
operator review, a successful check, or permission to migrate the Solverskills
ruleset.

## M4a signed decision service (inactive candidate)

`src/signed_ledger.py` authenticates v2 ledger events with Ed25519 and binds
signatures to repository, ref, pinned genesis, parent and exact event. An
independently pinned public DER key is required; the private key must be
supplied only by a future protected writer. Unsigned legacy history is not
accepted by the signed reader. No key or genesis is provisioned here.
`src/m4_record.py` connects the signed ledger to actual M2/M3 reconstruction
and validation: record the latest visible immutable review body digest before
validation, require the exact prior observation, record decision digests,
revalidate and read back, revoke the exact observed review on known rejection.
It refuses a previously observed but deleted or superseded review. The output
is not authorization and cannot emit a check or merge. Tests use real
Ed25519, receipt, source and review validators with simulated REST responses.
No public ledger writer, credentials, ref protection, workflow wiring or
operational pilot is installed. A signed old ancestor remains valid bytes;
rollback resistance requires independently verified no-force/delete rules and
exclusive writer/read consistency. Events deleted before first observation
remain unknowable. M4b adds a reconciliation candidate; M4c must address
exclusive integration. The product hard stop and inactive policy remain.

## M4b reconciliation candidate (inactive)

The backend contract is versioned in `policy/ledger-backend.json`. It starts
with all operational pins unset and enabled=false. A future approved revision
must pin genesis, minimum retained history head, public DER key/digest, writer
App, installation and ruleset. A protected operator preflight can inspect the
inactive configuration with `python -m src.m4_backend --preflight`; it never
reads secrets, acquires a token or enables a writer. The factory is a library
boundary for a future already authenticated writer, not enforcement of App
identity or effective GitHub rules.

`src/m4_reconcile.py` replays signed history and reconstructs the exact M2/M3
input, rechecks the current operator review and compares every signed decision
digest. It never creates a positive decision. It returns a transient observation
only. A failure invalidates a known observation when a compensating signed
revocation can be read back; failure of readback returns BLOCKED_UNKNOWN. A
competing newer observation is not revoked by an older run. If the ledger
cannot be read, no write is attempted. There is no automatic retry of uncertain
revocations. Expected operational failures are logged by exception type without
raw details; unexpected errors propagate instead of being reported as ordinary
reconciliation outcomes. The pinned minimum head rejects rollback below that anchor;
a reset to a later valid ancestor is not distinguishable absent external
monotonic enforcement. All configured API limits count individual calls
including pagination. A single in-flight network call may outlast the
session deadline; subsequent operations block, so unknown outcomes are not
promoted to success. Full replay is intentionally bounded; if limits are hit,
stop for separately reviewed checkpoint/retention design, do not reset history.

No live administrative writer, automatic scheduler, check emission or product
integration is enabled here. The operational writer installation/ruleset
identity and exclusive-merge enforcement still require reviewed configuration
and a real pilot. Do not interpret CURRENT_OBSERVED as permission to merge.

## M4c — inactive integration candidate

`policy/integration.json` has all live pins unset; `python -m src.m4_integration --preflight` never mints a token or enables integration. The candidate library reconstructs the exact M2/M3 evidence and current signed decision, checks pinned substantive and exclusive rules, requires the tested HEAD tree to equal the preview tree, consumes the decision through a new signed reservation before emitting a companion App check, and revalidates the exact delivery, rule/check origin and reservation immediately before one synchronous merge request. The API receives the exact HEAD and merge method; the final merge commit must have ordered parents [base, HEAD], the reviewed tree, the pinned executor actor and the unique reservation marker. A reservation with uncertain acknowledgement never enables a send. An unresolved send blocks every new integration; later reconciliation only reads product state and may settle the exact confirmed result. A known abort before sending consumes the review; a new review is required.

The proposed exclusive layer contains only Restrict updates, with the dedicated App allowed through pull requests only; substantive rules remain strict and have no bypass. This is a proposal, **not a ruleset change**. It differs from requiring an empty bypass list in every layer; it needs explicit administrative authorization and a real negative pilot proving ordinary actors cannot merge, push or enqueue, and the App cannot evade substantive protections. The readback must expose the actual bypass list; omission is not an empty list. Rule layering does not itself prove that a particular API token/installation has the intended enforcement. GitHub merge requires Contents write and its SHA precondition binds HEAD, not base or an external ledger transaction. A revocation or privileged configuration change after the last read and before server integration cannot be made atomic by this library. No assertion of race-free enforcement is made.

Recovery must not depend on the unavailable product controller. Keep current gates and the exclusive integration layer; disable/freeze the executor and writer using the independently controlled administrative boundary, preserve the signed history and record the exact unresolved operation. Verify the PR and merge commit via authenticated readback. If exact success is established, reconcile it without a new send. If a send is uncertain and no exact result exists, do not reset the ledger, re-enable merge or retry automatically; an independently reviewed administrative recovery must establish that the former invocation cannot send and that no merge was accepted. Do not delete history or revoke rules for convenience. Retain the last trusted version and a reviewed restore procedure separate from the failing authorization check. The backend writer/key/genesis, actual credential identity, recovery authorization, exclusive enforcement and live pilot are not configured here. Existing product and administrative activation hard stops remain. CI uses synthetic REST responses with real M2/M3 validators and signed ledger; not a real check or merge.

References: https://docs.github.com/en/rest/pulls/pulls#merge-a-pull-request ; https://docs.github.com/en/rest/repos/rules ; https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets ; https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets .

## Corrections to A-001/A-002 (inactive candidate)

The ledger now separates reservation from a signed, compare-and-append
`send_started` transition. A persisted revoke or superseding observation
before that transition wins; no new decision replaces an unresolved
integration. A late invalidation is preserved as pending and reported if a
merge is subsequently confirmed; it is not misrepresented as an atomic
cancellation of an external request. A lost send-start acknowledgement does
not permit sending. The actual GitHub API/ledger race remains a pilot limit.

`approval-authority.yml` removes the permanently failing collector dependency.
A reachable credential-free preflight handles manual dispatch and scheduled
scan. A separate protected job uses the single `src/m4_runtime.py` entry point
for explicit record/reconcile/integrate/recover or bounded scan. New signed
decisions carry the prior M2 locator. Scan and recovery never mint check or
merge effect tokens or send a merge. Product and ledger tokens are scoped to
one repository; ledger layers must read back as pinned update-only writer and
no-bypass delete/force protections. Effect tokens are separate and minted only
for explicit integration. The runtime checks the pins, token scope and
installation-ID outputs from the pinned minting action. No credentials or
rules are configured by this PR. A new, separately reviewed administrative
revision and explicit approval are needed to set any runtime pin or switch.
The original legacy product controller hard stop remains intact. This is
wiring for a future protected runtime, not authorization to enable it.

A-003: the pinned M3 validator authenticates report structure, line anchors,
case IDs and declared context; it cannot establish semantic adequacy by
itself. Before activation require a separate human technical audit and real
negative-control evidence: the exact candidate and deliberate faulty variant,
controlled change/diff hash, command and expected discriminatory failure,
raw bounded outputs and hashes, authenticated producer/run/attempt and an
independent assessment that the control fails for the intended reason. A
passing test ID or an artificially forced failure is not that evidence.
Record the actual positive/negative pilot results in the acceptance matrix;
no fabricated raw evidence or automatically generated audit is permitted.
This semantic/pilot requirement is still open. No assertion of operational
readiness is made by offline CI.

## A-001 delta: actual post-send review observation

The post-send reconciliation reads the actual bounded GitHub comment inventory,
exact review and operator, rather than expecting another worker to insert a
ledger event. The consumed decision's exact comment ID and SHA-256 are the
comparison subject even after the PR closes. Observed deletion, editing,
supersession or operator change appends a signed reservation-specific
`review_invalidated` event (identifiers and digest only), preserving the
watermark and the first invalidation. It is also checked when the merge
response is uncertain. A successful exact merge with such an event is
reported with the invalidation, not as clean success. Unreadable API or
unconfirmed persistence is UNKNOWN, not proof of deletion or validity; it
keeps the unresolved send or follow-up available for later readback without
another merge request.

After confirmation, the next bounded scan includes the integration until
one later review observation has been durably recorded or invalidation is
known. An unchanged `review_followup` event completes that finite follow-up;
explicit recover/reconcile can inspect historical integrations again. This
avoids retaining every completed PR in the active scan inventory. It does
not provide indefinite automatic monitoring of historical merges, or detect
changes erased before observation. The external merge and GitHub review
API remain non-transactional; no atomic cancellation is claimed. Tests
mutate the actual REST fixture comments, including after a successful merge,
a lost response, an unavailable API, and an unconfirmed ledger write. No
operational pin, secret, ruleset or activation was changed.

## A-001-R1 — durable uncertainty before post-send observation

Every new post-send inspection is preceded by a signed, compare-and-append
`review_observation_started` event with a unique nonce and the exact
reservation. No comment query occurs without acknowledged start/readback.
Only the same invocation that acquired the start may record a matching
`review_observation_completed` after a clean inspection. A failed or
interrupted observation leaves its marker open across runner restarts.
A subsequent unchanged inventory cannot close an inherited marker. Recovery
may still record a visible invalidation and authenticate the merge result,
but absent a durable invalidation it reports `MERGE_CONFIRMED_REVIEW_UNKNOWN`
(or an unknown send) rather than clean success. The pending marker is retained
in scan, even if an earlier follow-up was completed, and blocks new integration
reservations while uncertainty remains. It does not assert the unseen digest
or numeric ID of a superseding comment whose persistence failed. If that
comment disappears, the uncertainty itself is durable; no ID is fabricated.
There is no automatic clearing or merge retry. A durable later invalidation
remains a non-success result and conserves the recorded history. An
unresolvable observation requires independently reviewed administrative
recovery; no such override is supplied here. This is intentionally conservative
and can block on a lost acknowledgement even without a real invalidation.
No claim of atomicity between GitHub and the ledger is made. All policies,
workflows and rulesets remain unchanged. Regression tests exercise vanished
supersession after failed persistence and restart, a lost merge ACK with
actual invalidation, failure and lost ACK of the start, and a later failed
observation after a completed follow-up. No operational credentials are used.

## M3 — recovered implementation context

When the real implementation conversation is unavailable and the pinned
operator policy opts in to `github-implementation-provenance`, M3 prepare
can expose `packet.implementation_provenance` in the non-authorizing input.
The proof is derived from authenticated GitHub reads, not the review: exact
open product PR, current base/HEAD/preview, a bounded complete ordered list
of unique PR commits, each immutable commit's single-parent link from the
current base, and equality of the HEAD and preview trees. Recovery supports
1–4 commits with 1–3 changed files, or one commit with four changed files.
The PR's changed-file count must agree with the reconstructed frozen diffs.
Larger shapes are refused before the commit walk; the ordinary session route
retains its existing domain. The deliberately narrow envelope addresses the
unchanged M4 reader limit (600 REST requests, 300 seconds), not a guarantee
of live latency or of success with extra pagination, multiple scans or
unavailable APIs. Real budgets still fail closed. Offline integrated tests
use the full M2/M3, signed ledger and bounded REST paths at both maximal
shapes, and exhaust the reader during record, reconcile and pre-send
validation without allowing reuse or a merge send. The handoff
binds the exact already authenticated M2 artifact ID and archive digest.
No historical fork-point, rebase transfer, merge commit in the chain or
incomplete inventory is accepted by this route. If optional recovery is
unavailable, prepare emits no proof; the ordinary real-session route remains
usable.

For a recovered review, the operator explicitly supplies
`report.sessions.implementation` as an object containing
`type: "github-implementation-provenance"`,
`original_session_unavailable: true`, and `github` equal to the complete
prepared proof. The real distinct audit-context reference and the operator's
explicit separation declaration remain mandatory. M3 reconstructs the proof
independently before and after verification, compares the complete canonical
JSON declaration (including exact numeric types), then reads back the exact
comment and current inventory after the last reconstruction. It refuses
discrepancies and never substitutes a fictional conversation. Sequential REST
reads are not atomic with GitHub; later external changes can still race. The pinned vendor validator
still enforces all semantic-review anchors, exact passed test IDs, operator
allowlist and non-authorizing receipt. Git proves material history and
artifact binding, not historical conversation identity or human separation.

The same-administrative-SHA M2/M3 restriction is unchanged. After an authorized
installation of this candidate, new M2/M3 collection under that exact SHA is
required; evidence from earlier authority stays historical, not silently
transferred. No controller, App, ledger, integration, ruleset or activation
pin changes here. A-003 remains open.

### M4 recovered-delivery capacity and signed history (inactive candidate)

A recovered review is admitted before a new durable observation, decision or
reservation only after read-only capacity probes count the actual pages of
comments, M2 jobs/artifacts and (for integration) checks, the material shape,
and a cold authenticated ledger replay. A conservative forecast counts the
repeated M2/M3 walks, additional rule/check/base reads, initial immutable
objects and 32 extra product requests for drift. This is planning, not
evidence: all existing material and review validation still executes. An
admission refusal is blocking, not a positive decision or a semantic
revocation; normal verification failures after observation retain their
existing compensation behavior.

The total 600 product / 900 ledger / 300 second policy is unchanged. Admitted
recovery reserves at least 64 product requests (more for large comment
inventories), 120 ledger requests and 45 seconds inside those totals for
compensation and post-send readback. Normal work cannot consume that reserve;
recovery cannot extend the absolute deadline or replenish either budget.
A missed or expired reserve never authorizes a send. Exhaustion during
compensation or readback can remain signed unknown/unresolved; there is no
automatic retry or claim that revocation was confirmed.

Each bounded service reuses only SHA-addressed immutable product tree/blob
responses within a 192 MiB process-local bound. Blobs are hash-checked; every
consumer still validates the object; mutable PRs, issues, refs, comments,
runs, jobs, artifacts, checks and commit/provenance reads remain fresh.
The signed ledger authenticates its entire history from the pinned genesis
and floor once per service, then authenticates and applies each new signed
suffix against the last verified head. Every read observes the live ref at
both ends; rollback/divergence, failed signature or changed ref block; no
state is cached across process restarts, no caller supplies a checkpoint,
and cached state is not returned by reference. This reduces the repeated
REST cost from multiplicative history walks to one cold replay plus new
events and live ref reads. A very large cold history still fails admission
within the original limits; durable checkpoint/rotation would require a
separate reviewed protocol, not an automatic truncation.

Offline tests cover the exact recovered material shapes, 201 comments,
multi-page jobs/artifacts/checks, 16 historical signed events, pre-admission
refusal, normal quota exhaustion, absolute ledger/deadline exhaustion and
post-send readback uncertainty. They do not measure live GitHub latency or
prove operational activation. All A-003 and protected-runtime prerequisites
remain open.
