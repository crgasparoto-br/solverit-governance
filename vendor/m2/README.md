# M2 preparation checkpoint (not an active authority)

These four files are byte-identical copies from
`crgasparoto-br/solverskills@3d33ec49e9a9b0028831a535e22614575cbfb5a3`.
They are held under the administrative candidate revision, not read from the
product PR base. Source paths and expected Git blob SHAs:

- `scripts/run_main_evidence_tests.py`: `c6abef764f9bd06e9fabf5d7b9e0db770858fcf4`
- `requirements.lock.txt`: `f8c7ceac173b8bc19c1b624f06b78629bee8ba68`
- `entregar-issue/requirements-dev.lock.txt`: `2813df8758773e882c5c2e9e6849a80af8138d00`
- `auditar-issue/requirements-dev.lock.txt`: `f004f2b9ab491a5da1381b5f2852de6ff8337274`

The preparation-only CLI in `src/m2_wheelhouse.py` authenticates the copied
blobs, uses the same pinned Linux/amd64 Python image, and stages binary
wheels using all three hash-locked manifests. Only this dependency staging
step requires network; no candidate source or approval credential is mounted.
It checks the resulting wheel digests and refuses missing or extra wheels.
After verification the wheelhouse is readable by UID 65534 and has read-only
file/directory modes; the subsequent sandbox must also mount it read-only.

On the existing non-root VPS checkout, after fetching the pinned image and
this commit, run from the administrative repository root:

```sh
docker pull --platform linux/amd64 docker.io/library/python@sha256:3c3ba8ad4c85eb63b7568f806434f14e33370056985da7fdf2673621cb1d7e93
WHEELHOUSE="$(mktemp -d)/wheels"
python3 src/m2_wheelhouse.py --wheelhouse "$WHEELHOUSE"
printf 'Wheelhouse: %s\n' "$WHEELHOUSE"
```

## Local sandbox checkpoint

`src/m2_sandbox.py` stages a clean shallow checkout of an exact commit and
verifies its tree and checked-out blob bytes before running the pinned sandbox
with the locked wheels. Transformed checkout content and submodules are rejected.
Supply a head and tree obtained independently; a local Git object alone does
not authenticate a PR. The command creates a new output directory containing
the bounded log, JUnit XML, sandbox receipt, and local material manifest.
It uses `sudo -A` for the sandbox's bounded temporary result mount.

```sh
python3 src/m2_sandbox.py \
  --source /absolute/path/to/solverskills \
  --head EXACT_COMMIT_SHA --tree EXACT_TREE_SHA \
  --wheelhouse "$WHEELHOUSE" --evidence /absolute/path/to/new-output
```

These local files are **not** authenticated GitHub Actions evidence, a review,
or an approval. The administrative collector and workflow remain blocked.
This manual staging path is not a hardened remote collector: fetching and
checking out the complete input repository are not resource-bounded.
Before any consumer accepts a package, implement and test authenticated
run/attempt/job/artifact provenance, exact target revalidation, and binding
of the receipt and outputs to that provenance. The product authority must
remain inactive. Existing M1 gates and workflows are unchanged.

## Administrative evidence-only transport (candidate)

`.github/workflows/m2-evidence.yml` introduces a non-authorizing dispatch
from administrative main. The collect job authenticates the live product
identity, stages the pinned runtime, executes the sandbox, and uploads only
five bounded evidence files. A separate read-only job consumes the ZIP
without extracting arbitrary paths and checks the run, attempt, producer job,
Actions check, artifact metadata, archive digest, manifest, receipt, policy
and current product identity. A successful result is EVIDENCE_ONLY, not a
semantic review or an authorization. The fixture tests simulate the external
GitHub responses, not the receipt or ZIP validation.

This workflow has not run on protected administrative main. Its actual
GitHub artifact metadata and containment still require a live pilot; the
admin PR CI alone cannot prove that origin. The original approval workflow,
IndependentCollector hard stop and disabled controller policy remain intact.
The previous local execution does not transfer to this workflow. Candidate
JUnit/logs remain untrusted content, not proof that every requirement passed.
The source fetch has a shallow/time bound and a prechecked tree inventory,
not a proven aggregate transport quota. No approval credentials are used.
