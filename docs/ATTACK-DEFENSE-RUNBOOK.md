# Fast attack-defense workflow

## Before the game

- Authenticate `gh`, verify push access to every service repository, and record
  the mapping `service → repository → compose service → checker command` in a
  private team note.
- Start DestructiveFarm locally, confirm the jury URL/token with a harmless empty
  submission, remove the own-team address, and run one dummy exploit cycle.
- Deploy monitoring on the vulnbox, add a capture source and service tag per
  service, and verify that traffic appears in the UI.
- Prepare clean Git worktrees and warm Docker/build caches. A build that starts
  for the first time after the vulnerability is found is already too late.
- Assign one owner per service. Use a separate traffic/exploit/patch/reviewer
  split when enough teammates or agents are available.

## During the game

Use a short feedback loop:

```text
checker/source/traffic anomaly
  → minimal reproduction
  → farm-valid exploit
  → parallel regression test + source fix branch
  → exploit fails, checker succeeds, image builds
  → push branch + DevOps handoff
  → monitor score/logs for regression
```

Prioritize vulnerabilities that expose existing flags without destructive state
changes: broken object authorization, predictable/capability tokens, path
traversal, unsafe deserialization, injections, stale object reuse, and protocol
state mistakes. Prefer one robust exploit with live discovery over many brittle
scripts containing captured IDs or sessions.

For each exploit, record a one-line health result per team: success, no flags,
timeout, refused, or parser error. A sudden cross-team drop often means a patch;
do not burn time retrying an obsolete chain. Traffic from other teams is most
valuable when it differs from checker traffic or your known exploits.

## Patching discipline

- Patch the root authorization/state boundary, not the payload string observed in
  one exploit.
- Add the exact exploit payload as a regression test.
- Preserve the checker contract and existing stored data.
- Never deploy from an uncommitted production checkout.
- Push an isolated branch and immutable commit SHA; DevOps deploys that SHA and
  keeps the previous SHA/image as rollback.
- After deploy, repeat health, checker, original exploit, and container restart
  checks. A service that is secure but MUMBLE/DOWN still loses the round.

## What the previous game suggests

The effective pattern was fast conversion of real protocol flaws into farm-ready
scripts, including exploits that discovered targets dynamically and used the
first IP argument correctly. The expensive failure mode was coordination:
patches sometimes went directly to `main`, some production changes remained
uncommitted, and deployment state was not always tied to one commit SHA.

The improved scheme keeps the speed but adds one invariant: every working PoC
immediately creates a regression test and an isolated fix branch, while only
DevOps changes production. Monitoring bundles make traffic-driven discovery a
repeatable input instead of an ad-hoc browser task.

## Useful additions

- A private service inventory with checker commands, ports, data volumes, and
  repository permissions.
- A scoreboard/health bot that alerts on SLA, attack success-rate, queue depth,
  and new source IPs, without auto-deploying.
- Branch protection requiring the regression test and service build.
- A patch ledger containing service, vuln class, branch/SHA, deploy SHA, time,
  checker status, exploit status, and rollback SHA.
- Per-service rate limits and audit logs designed before the game; emergency
  network blocks are temporary containment, never the final patch.
