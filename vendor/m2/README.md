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

No execution of the product candidate, evidence transfer, authorization,
or persistent decision occurs in this checkpoint. The copied sandbox is
not yet wired into the administrative workflow. Review/adapt its test lane
and receipt binding in the next M2 increment; enforce no-network execution
with read-only wheelhouse and locks, and authenticate the exact material and
the minimal evidence package before any consumer accepts it. The product
authority must remain inactive. Existing M1 gates and workflows are unchanged.
