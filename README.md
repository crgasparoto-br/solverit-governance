# SolverIT governance controller

This repository contains an inactive prototype for a GitHub App check that
would approve a SolverIT pull request only after the exact candidate and its
operator-attested review have been revalidated. It does not merge pull
requests, run candidate code, or accept a check based on its name alone.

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
- Review and evidence policy are versioned here. `policy/evidence-policy.json`
  fixes the required checks, source limits, candidate command and isolation
  contract. Collection authenticates the PR, issue, base, HEAD, preview,
  trees and file inventory through the API; it never imports product
  validators or reads authority policy from the product base.
- Candidate execution, when enabled for a collection job, is physically
  separate from the authorization job and has no approval credentials,
  network access or write permissions. The authorizer revalidates the
  packet's exact identity, policy digest, run and attempt before publishing.
- When installed and explicitly enabled, the dedicated GitHub App will emit
  `SolverIT Independent Approval (exact SHA)`. Its token is short-lived and
  scoped to the target repository. Secrets belong only to the
  `approval-authority` environment, whose deployment ref is restricted to
  `main`.
- `policy/controller.json` is intentionally inactive. Missing App setup,
  permissions, policy agreement, evidence, or live identity fails closed.

## Reconciliation and revocation

The schedule is a bounded recovery mechanism, not the sole freshness control.
An authorized operator must dispatch an exact-PR reconciliation after
publishing or revoking a review and immediately before any integration
decision. The controller re-reads review history, evidence, base, HEAD,
preview and tree before publishing. Without a webhook, revocation cannot be
observed instantaneously; the ruleset must remain unmigrated unless the
operational procedure and race limitations have been independently accepted.
Decisions are durable and explicitly revocable. A failure in identification,
collection, revalidation, policy, evidence, controller execution or authority
availability makes the decision unusable. If the GitHub API is unavailable,
the controller may be unable to revoke an already visible check immediately;
the integration barrier must therefore revalidate the durable decision and
exact identity instead of trusting a green historical check.

Reconciliation is serialized, caps the number of open pull requests, and
never repeats an uncertain Check API write blindly. The App check is attached
to the candidate HEAD; its external ID commits to the initial target identity,
controller policy/version, and workflow run. The terminal receipt separately
binds the reviewed identity, authenticated merge-preview reconciliation,
operator comment, and evidence digest.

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
