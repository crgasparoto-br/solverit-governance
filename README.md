# SolverIT governance controller

This repository contains an inactive prototype for a GitHub App check that
would approve a SolverIT pull request only after the exact candidate and its
operator-attested review have been revalidated. It does not merge pull
requests, run candidate code, or accept a check based on its name alone.

## Current status

The controller is disabled. No GitHub App is installed, and no App ID or
private key is configured. The repository is currently public; the
`approval-authority` environment is restricted to `main`, but its secret set
is empty. Its active ruleset requires pull requests and disallows bypass, but
does not yet require a status check. Consequently this prototype is not an
operational approval authority and must not replace any Solverskills rule.

## Trust boundaries

- The controller runs only from this repository's protected `main`, through
  `workflow_dispatch` or a bounded scheduled reconciliation.
- The target pull request is read as GitHub API data. The controller does not
  check out, import, build, or execute its head.
- Review policy is versioned here. The existing Solverskills collector and
  review verifier are read from the immutable commit in
  `policy/controller.json`, never from the target pull request.
- The controller deliberately does not call the pinned verifier's
  `prepare()` wrapper: that wrapper compares its own `TRUSTED_PATHS` against
  copies in the product PR base. Instead, it composes the pinned
  verifier's API, target, source-freeze, evidence, and reconciliation
  primitives directly. Product-base validator bytes are not an authority
  input. The product-base session-policy digest is retained only as part of
  the reviewed identity; the separately pinned governance policy is the
  authority used to validate the operator review.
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
`authorize_controller_update=true`.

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
administrative ruleset does **not yet require** that check or the CI check.
Only the observed technical CI check should be made mandatory for the initial
controller PR. The initial App installation is a separate, explicitly
authorized administrative operation after independent review; it must not
wait for the update-authorization check to exist. Keep the controller and
`AUTHORITY_ENABLED` inactive during that installation, use minimum App
permissions, and read back the installation and environment before any
activation. The App must be installed on `solverit-governance` with Checks
write and read-only repository access before either App-emitted check path can
run.

After initial installation, exercise this route on a subsequent controller
update, authenticate its exact App emitter, and only then add
`SolverIT Controller Update Authorization (exact SHA)` as a required
administrative check for future updates. This check is not a prerequisite for
the initial installation or initial controller merge. Product authority
activation and Solverskills ruleset migration still require separate
operational proof and independent review. Each merged commit SHA is the
immutable controller version; rollback must be a reviewed revert through the
same protected branch, not a mutable tag or direct ref update.

An administrator-created installation or environment change is not an
operator review, a successful check, or permission to migrate the Solverskills
ruleset.
