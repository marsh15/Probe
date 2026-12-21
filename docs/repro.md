# Reproducing a finding

> **Treat a reproduction bundle as executable input.** Only replay bundles you created
> or have independently reviewed and trust. A bundle can specify a local command,
> destination, profile and environment references. Do not replay an unfamiliar report
> from a CI artifact or attachment. Review the report as data and keep its associated
> files private.

Every finding carries a one-line command in the report:

```text
probe repro report.json --finding 3f9a1c0d5b7e2a64
```

`probe run` writes a bundle for each finding next to the report, at
`<out>/repro/<finding_id>/repro.json` (plus `trace-excerpt.jsonl` when the finding points at
trace records). Keep the `repro/` directory beside `report.json`; the command reads it.

## What a bundle holds

How the target was started (command, URL or image), the scan settings that matter (mode,
seed, era, side effects, timeout scale, conformance image and profile), the wire steps the check
recorded and what it expected. `--secret-env` values are left out (the names are kept
and `probe repro` reads the values you approve from your environment again), and the profile is stored with
its `{secret:NAME}` placeholders unresolved.
Bundles from before the conformance image was recorded use the current Probe version's default image.

## `probe repro`

A replay starts the bundle's target, so it needs `--trust-bundle`; without it `probe repro`
starts nothing and exits 2. `--export-script PATH --no-run` only writes a script and needs no
approval. A bundle cannot grant itself more than you approve at replay time:

| Recorded in the bundle | Replayed only with |
| --- | --- |
| `--i-have-permission` for a remote URL | `--i-have-permission` |
| `--allow-side-effects` | `--allow-side-effects` |
| a `--secret-env NAME` | `--secret-env NAME` (each name, read from your environment) |

Host fixture access requires a fresh `--fixture-root DIR` when replaying a sandbox
profile with file inputs. The report directory grants no access by default.
See [profile path rules](profiles.md).

A local command gets no other host variables: only `PATH`, `HOME` and the temporary
directory variables that locate programs, plus the bundle's and `--target-env` values.
A sandboxed bundle always replays in the sandbox.

Starts a fresh target, runs **only the finding's check** with the same mode, seed, era and
profile, and reports:

| Output | Meaning | Exit |
| --- | --- | --- |
| `REPRODUCED` | the check reported a finding for the same check, tool and case | 0 |
| `NOT REPRODUCED` | the check ran and did not report it | 1 |
| `TARGET UNAVAILABLE` | the target did not start or answer | 3 |
| `INCONCLUSIVE` | the check could not run (not applicable, error, skipped) | 6 |

Exit 2 is a usage error (unknown finding, unreadable report), 4 an internal error, 5 an
unavailable sandbox.

Findings are matched by check, tool and case, not by finding id, because the id includes the
target's identity and a rebuilt or fixed target has a different one. To test a fix, point the
replay at it:

```text
probe repro report.json --finding 3f9a1c0d5b7e2a64 --trust-bundle --image my-server:fixed
probe repro report.json --finding 3f9a1c0d5b7e2a64 --trust-bundle --target-env FEATURE_X=off
```

## `--export-script`

```text
probe repro report.json --finding 3f9a1c0d5b7e2a64 --export-script repro.sh --no-run
```

Writes a POSIX shell script that sends the recorded requests without Probe and prints the
replies, so a maintainer can see the server's answer. stdio targets are fed with `printf`
(for a sandboxed one, `docker run -i --rm` with the scan's limits: no network, UID 10001,
read-only root, no capabilities, and the same memory, CPU and process caps); HTTP targets get
one `curl` per request,
with the session handshake for legacy servers. Modern requests include the `_meta` the
2026-07-28 protocol requires. The script header names the check, the case and what Probe
expected.

The script shows the answer; it cannot judge effects Probe measures on the side (canary hits,
files changed, crashes). A finding that came from watching the whole scan has no recorded
requests, so its script says so. Values from the target are shell-quoted and header text is
cut to one comment line, so a hostile tool name cannot add commands. Only send the requests
to servers you own or may test.
