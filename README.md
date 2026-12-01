# aisot monitor (GitHub Action)

Watch the [aisourceoftruth.com](https://aisourceoftruth.com) transparency log
from your own repo. The registry promises an append-only log; this action
checks that promise on a schedule, with no registry account and no token. It
follows the design of Sigstore's
[rekor-monitor](https://github.com/sigstore/rekor-monitor).

```yaml
name: aisot log monitor
on:
  schedule:
    - cron: "17 * * * *" # every hour
  workflow_dispatch:

permissions:
  contents: read
  issues: write # for the alert issue

concurrency:
  group: aisot-monitor # never run two monitors on one state at once

jobs:
  monitor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - uses: aisourceoftruth/monitor@v1
        with:
          publishers: acme, my-publisher # optional: whose key events to watch
```

## What each run checks

1. **Log signature.** The latest checkpoint (`GET /log/checkpoint`, a C2SP
   signed note) is signed by a log key in the published policy
   (`GET /log/policy`, C2SP tlog-policy). Pin the key with `vkey:` so a policy
   that swaps the key is an alert too. Where the policy lists the log's
   ML-DSA-44 key (type 0x06) and the runner has Node 24, that signature is
   checked as well.
2. **Witness quorum.** The policy's quorum of independent witnesses co-signed
   the checkpoint. Witnesses co-sign on their own interval, so a new
   checkpoint without them is a note; it becomes an alert when no checkpoint
   has met the quorum for two days (`MONITOR_QUORUM_GRACE_SECONDS`).
3. **Consistency over time.** The new checkpoint extends the one the last
   run stored. The monitor builds the RFC 6962 consistency proof from the C2SP
   tiles under `/log/` (hash tiles and entry bundles) and checks it against
   both signed roots, so it trusts no proof the registry computed. Where tiles
   are not served it checks `GET /v1/proofs/consistency` instead. A smaller
   tree, two roots at one size, or a failed proof fails the run and the issue
   carries both checkpoints: that pair is the evidence of a split view.
4. **Publisher events.** For each publisher in `publishers:`, every new
   `key.rotated` (including a pending rotation), `key.recovered`,
   `key.revoked`, `key.delay_set`, `domain.set` and `identity.verified` event
   on `GET /v1/events` is an alert, with the key that authorized it. The first
   run records where to start and alerts on nothing old.
5. **The registry's own witness.** Every cosignature the registry's witness
   issues is logged at `GET /witness/cosignatures`. Each new row is checked
   (leaf hash, entry, and the witness's Ed25519 signature from `/witness`),
   and two rows for one log and size with different roots are an alert.

An alert fails the job and opens one issue labeled `aisot-monitor`, or
comments on the open one. Close it by hand once you have looked. A check that
could not run (the registry did not answer) fails the job and files the issue
too. The `summary` output and the job summary hold the full result as JSON
and Markdown.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `origin` | `https://aisourceoftruth.com` | Registry to watch. |
| `policy` | `<origin>/log/policy` | Policy URL or file path. |
| `vkey` | none | Pin the log's Ed25519 vkey. |
| `publishers` | none | Publisher ids whose events to watch. |
| `state-mode` | `cache` | `cache` (Actions cache) or `file` (a file in your repo). |
| `state-path` | `.aisot-monitor/state.json` | Where the state file lives. |
| `cache-key` | `aisot-monitor` | Cache key prefix; one per origin. |
| `commit-state` | `false` | With `file`: commit and push the state after each run (needs `contents: write`). |
| `file-issue` | `true` | Open or update the alert issue. |
| `same-operator` | `false` | Only for the registry's own operator: marks the result as not independent. |
| `assess` | none | A list file (by convention `aisot.depends`). When set, the run is the dependency gate below instead of the log checks. |
| `fail-on` | `do_not_rely` | With `assess`: `do_not_rely`, or `check` to fail on `check` too. |
| `assess-output` | `aisot-assess.json` | With `assess`: the JSON file of every receipt. |

## Dependency gate (assess)

A repo that depends on registry records (a model, a dataset, a report it
cites) can fail its build when one of them turns bad, the way an advisory
database fails a build on a bad package. List the records in a file:

```text
# aisot.depends: one record digest or asset:<sha256> per line (shortened here)
3f5a...c91e  # the base model card
asset:9b2d...04aa  # the eval dataset; its latest record
```

Then set `assess`:

```yaml
name: dependency check
on: [push, pull_request]

jobs:
  assess:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - uses: aisourceoftruth/monitor@v1
        with:
          assess: aisot.depends
          # fail-on: check   # fail on check as well as do_not_rely
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: aisot-assess
          path: aisot-assess.json
```

Each line is asked of `GET /v1/model/assess/{digest}` (or
`GET /v1/model/assess?asset=<sha256>` for an `asset:` line) with no token. The
job summary shows one row per line: the verdict, its reasons in plain words,
the receipt hash and the checkpoint it is pinned to (`as_of`). A
`do_not_rely` verdict (sealed, not in the log, signed by a key that was not
live) fails the run; a `check` verdict (an erratum, a record still waiting for
its checkpoint, an upstream that changed) is a warning unless `fail-on: check`.
A line that is not a digest, an `asset:` line or a comment fails the run and
names its line number, before any request. A registry that has not signed a
checkpoint yet fails the run with that message.

Every receipt goes into `aisot-assess.json`, so a later step can keep it as
evidence of what the registry said and when. In this mode the run skips the
log checks, the state file and the issue. The same gate runs anywhere:

```sh
node monitor.mjs --assess aisot.depends --fail-on do_not_rely --assess-output aisot-assess.json
```

GitLab: the `.aisot-assess` job in the
[publish template](../github-action/gitlab-ci-template.yml) runs it.

## State between runs

The state file holds the last checkpoint that passed every check, the event
cursors, and the cosignatures already seen. With `state-mode: cache` it lives
in the Actions cache: GitHub drops a cache entry unused for seven days, and
then the next run starts over from the latest checkpoint (it says so in the
notes). With `state-mode: file` and `commit-state: true`, the state is
committed to your repo after each run, so it lasts and its history is public.

## Run it anywhere

The action is one dependency-free Node script:

```sh
node monitor.mjs --origin https://aisourceoftruth.com --publishers acme --state state.json --json
```

Exit code 0 when every check passed, 1 on an alert, 2 when a check could not
run.

### Before `aisourceoftruth/monitor` exists

The folder stands alone. From a checkout of the source repo, write it into
yours and point `uses:` at the path:

```sh
node scripts/mirror-action.mjs --action monitor --out ../your-repo/.github/actions/aisot-monitor
```

```yaml
- uses: ./.github/actions/aisot-monitor
```

Apache-2.0.
