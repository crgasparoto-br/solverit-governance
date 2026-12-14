# M3 review-only checkpoint

The three vendored Python modules are exact Git blobs from
`crgasparoto-br/solverskills@3d33ec49e9a9b0028831a535e22614575cbfb5a3`:

- `scripts/session_review.py`: `a34eae7036caa7f93452ea2478509f7b38f0b5b8`
- `entregar-issue/scripts/specification.py`: `d5a7bd5c66a244bf8822df004fdc426419022957`
- `entregar-issue/scripts/build_test_candidate_index.py`: `9b167ce458433fe756ac36f0239aa6d8f68805f4`

They are verified before loading. Product validators are never imported.

The administrative workflow `m3-review.yml` is read-only and explicitly
non-authorizing. It can prepare review inputs or validate a later operator
review of an already completed M2 run, without rerunning candidate tests.
Both runs must use the same administrative SHA. An actual M2 producer and
consumer run must succeed; this is not demonstrated by offline fixture CI.

Prepare mode reauthenticates the artifact and live identity and reconstructs
canonical issue obligations, changed UTF-8 sources/diffs and unique passed
JUnit IDs. Its public artifact contains product evidence, not session
references or secrets. Unsupported changes fail closed.

Review comments use the marker `SOLVERIT_ADMIN_REVIEW_V1` on the first line,
followed by a JSON object with exactly `schema_version: 1`, `evidence` (copied
exactly from the prepared input) and `report` (the pinned V1 review contract).
Only real operator-supplied distinct context references are supported in
this checkpoint. No example comment should be treated as an actual attestation.
The review must be strictly later than the completed M2 consumer, bind the
exact identity and artifact, cover every canonical obligation, and cite real
frozen lines and three distinct passed test IDs with rationales. The newest
visible recognized review must be the exact explicitly supplied comment;
missing, edited, superseding or rejecting reviews block verification.

The output `REVIEW_VALIDATED_NOT_AUTHORIZATION` is a contract-validation
receipt, not proof of semantic truth, independent human identity, or permission
to merge. A review that was superseded by a subsequently deleted comment before
the first observation cannot be detected from the current list alone. No
durable revocation or merge-consumption claim is made; M4 must implement that
history and exclusive integration. The existing product approval workflow,
hard stop, rulesets and inactive policy remain unchanged. No check is emitted
on the product. Only the administrative PR's ordinary CI is exercised before
installation.
