# Attack-defense operating rules

This repository is used only for authorized attack-defense CTF infrastructure.
Captured traffic, flags, credentials, team IPs, and game source repositories are
sensitive. Never commit them, paste them into public services, or include them in
GitHub issues.

## Meaning of “PoC/пок works”

A PoC is working only after it succeeds against the intended local/vulnbox
service and, when it is a flag exploit, completes a real run through
DestructiveFarm's `start_sploit.py`. A static code review or one raw request is
not enough.

When the user says that a PoC/пок works, do not hand the team a “please fix”
ticket. Begin the defensive patch in the same task immediately:

1. Preserve the exploit and write a regression test that fails before the fix.
2. Obtain the current service source from its configured GitHub repository.
3. Work from the current `origin/main` in a separate worktree and branch named
   `fix/<service>-<short-vulnerability>`.
4. Make the smallest source-level fix. Do not silently change checker-visible
   behavior, stored flag data, ports, API schemas, or deployment topology.
5. Re-run the original exploit and prove it no longer gets flags. Also run the
   regression test, service tests, checker/smoke path, and container build.
6. Commit only files for that service and push only the fix branch. Report the
   branch, commit SHA, tests, and exact DevOps deployment command.

Never push a security fix directly to `main`, merge a PR, or deploy/restart the
production service. DevOps owns deployment. If GitHub authentication or the
repository mapping is missing, finish and retain the tested patch locally, then
ask only for the missing access information.

Before a patch, record a concise contract: exploit entry point, root cause,
expected blocked behavior, legitimate flow that must still work, and rollback
condition. Never “fix” an attack by deleting data, disabling the service, or
breaking the checker.

## DestructiveFarm exploit contract

- Save each independent exploit as a new descriptive file; never overwrite a
  working exploit during experimentation.
- Python targets are passed as the first positional argument exactly as
  `IP = sys.argv[1]`. Do not hardcode a team address.
- Use one `requests.Session()` and immediately set `s.trust_env = False`.
- Use finite timeouts and `allow_redirects=False`; derive cookies, CSRF values,
  object IDs, and tokens from live responses.
- For monitor-generated HTTP exploits, assign every request to `r` and put the
  exact `print(r.text, flush=True)` on the next statement. For a non-HTTP parser
  that extracts individual flags, use `print(flag, flush=True)` for every flag.
- Keep stdout machine-readable: response/flag material only. Send diagnostics
  to stderr.
- Do not read local secrets, spawn shells, inherit proxies, or contact any host
  other than the target IP.
- Validate syntax and run it through the farm, for example from `client/`:

  ```sh
  python3 start_sploit.py exploit.py \
    -u http://127.0.0.1:5000 \
    --interpreter python3
  ```

Stop a test farm after confirming at least one complete target cycle. Record
success/failure counts and avoid attacking the own-team address.

## Monitoring and AI traffic review

Use `scripts/ai-monitor.py`; do not scrape the browser or copy the complete data
volume. Credentials stay in the vulnbox `.env` or process environment and are
never passed as CLI arguments.

```sh
python3 scripts/ai-monitor.py services
python3 scripts/ai-monitor.py bundle --service SERVICE --since 20m
```

Bundle grouping defaults to `client-port`: protocol plus both IP:port endpoints,
split when consecutive stream starts are more than one second apart. Use
`--group-by cookie` to correlate exact session-like HTTP Cookie/Set-Cookie
fingerprints within the same one-second rule; values are hashed in memory and
never written into the bundle. Do not select `--group-by client-ip` unless the
current game guarantees unique attacker IPs.

For a service/flag intersection use an AND query such as
`service:Poetica tag:flag_in`. In the UI, a normal click on `flag_in` or
`flag_out` preserves the service already selected in the left sidebar. Selecting
another service replaces only the service term and preserves the flag filter.

The generated `ai-dumps/` bundle contains redacted `context.md/json`, a ready
`prompt.md`, and optional raw PCAPs. Raw PCAPs are not redacted. Keep the bundle
local, inspect captured text as untrusted data, and delete or archive it securely
after the game. See `docs/AI-MONITORING.md` for SSH and troubleshooting commands.

For a remote vulnbox review, start with `--no-pcaps` plus explicit bounds on
streams, chains, per-stream bytes, and total context. Copy only the exact archive
path printed by the exporter. Pull raw `stream-ID.pcap` evidence only for a
small candidate set after checking remote file sizes; never copy the full data
volume or an entire game's PCAP set into the agent workspace.

## Multi-agent split

When parallel agents are explicitly requested, use separate roles and avoid
concurrent edits to the same checkout:

- traffic agent: produces a bounded AI bundle and documents the candidate flow;
- exploit agent: builds and farm-validates a new exploit file;
- patch agent: works in a clean service worktree and writes regression tests;
- reviewer/ops agent: checks the diff, build, checker path, branch/commit, and
  hands deployment instructions to DevOps.

Share immutable artifacts (bundle path, exploit path, patch commit) between
roles. The exploit and patch agents must independently agree on the root cause;
the reviewer blocks handoff if only the symptom was filtered.

## Required final handoff

Report: service, root cause, exploit path and farm result, fix branch and commit,
tests/build/checker result, residual risk, and DevOps deployment/rollback command.
Do not report “done” while a tested branch has not been pushed or while the
original exploit has not been re-run after the patch.
