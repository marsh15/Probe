# Benchmarks

## Scanning independent servers together

When several local servers can run independently, overlap the wait for one server
with work on another. Give each scan its own output directory and isolate its
writable data, ports and credentials. Run scans serially if they share state or
if one scan can affect another's rate limits or timing.

This example uses the Python engine from the checkout. Pass it a list of
`RunConfig` objects for targets you have permission to test. Start with two
workers and check for new timeouts before increasing the limit.

```python
import asyncio

from probe.engine.runscan import RunConfig, run_scan


async def scan_group(configs: list[RunConfig], workers: int = 2):
    if workers < 1:
        raise ValueError("workers must be positive")
    if len({cfg.out_dir.resolve() for cfg in configs}) != len(configs):
        raise ValueError("each scan needs its own output directory")
    slots = asyncio.Semaphore(workers)

    async def scan_one(cfg: RunConfig):
        async with slots:
            return await run_scan(cfg)

    async with asyncio.TaskGroup() as group:
        tasks = [group.create_task(scan_one(cfg)) for cfg in configs]
    return [task.result() for task in tasks]
```

The returned reports follow input order. Check each report's `scan.status`, including
`target_unavailable`. An uncaught exception cancels unfinished siblings. Call this
from a guarded main entry point when using multiprocessing. The engine returns
reports in memory. Use the CLI when you need its artifact publishing and exit policy.

On a macOS arm64 host running Python 3.13, a batch of 12 standard stdio scans
took 148.1 seconds serially and 26.2 seconds with 12 slots. Each batch used three
fresh instances each of Memory 2.2.4, Filesystem 2.6.0, SQLite 2025.4.25 and
Git 2026.10.10. Each instance had its own disposable data. The timing includes
fixture setup and excludes the external conformance suite and LLM judge. The
benchmark used a semaphore with `asyncio.gather` and all scans completed. Calls,
check outcomes, grades and finding titles matched. This single comparison measures
batch throughput. Individual scans can take longer under contention.

## Reference-server metadata scan

A local quick-mode stdio scan had a median duration of **17.5 s** over five sequential
runs on macOS arm64 with Python 3.14.7 and the 1.0.0 release candidate. The runs used
the clean reference server's direct SDK transport and selected
`schema.tools_list_valid` and `safety.no_hidden_instructions`. Both checks passed in
the initial verification and all five measured runs completed without findings.

| Metric | Duration |
| --- | ---: |
| Median | 17.531 s |
| Minimum | 13.736 s |
| Maximum | 24.306 s |

The five report durations in run order were 23.892, 13.736, 16.032, 17.531, and
24.306 seconds. These are `scan.duration_ms` values. The host was also running other
work, so treat the numbers as a local baseline. The timing excludes fixture seeding
and measures the selected scan rather than a full-catalog or Docker scan.

From the repository root, repeat with fresh output directories:

```sh
bench_dir=$(mktemp -d)
ref_src="$PWD/reference/refserver/src"
PYTHONPATH="$ref_src" uv run --locked python -m refserver seed --out "$bench_dir/data"

for trial in 1 2 3 4 5; do
  uv run --locked probe run --mode quick --fail-on none \
    --only schema.tools_list_valid --only safety.no_hidden_instructions \
    --target-env "PYTHONPATH=$ref_src" \
    --target-env "REFSERVER_DATA=$bench_dir/data" \
    --out "$bench_dir/run-$trial" -- "$PWD/.venv/bin/python" -m refserver stdio --no-proxy
done
```

## Clean reference-server regression

A standard-mode local stdio scan ran `behavior.boundary_robust` and
`safety.no_hidden_instructions` against a freshly seeded reference server before
the stored-echo fix to `safety.no_hidden_instructions`. Both checks passed in 51.846
seconds. This focused run covers the path where generated note inputs previously
affected later findings.

The standard-mode clean baseline in the local fast validation run discovered 15 tools
and recorded 40 passes in 193.0 seconds while three other scans ran on the same host.

A warm, serial standard-mode metadata scan had a median of **2.071 s** across five
runs after one warm-up on macOS arm64 with Python 3.14.7. The recorded durations were
4.232, 3.315, 1.757, 2.071, and 1.405 seconds. Each run passed
`protocol.discover_implemented`, `schema.tools_list_valid`, `operability.startup_time`,
and `safety.no_hidden_instructions` on the clean reference server's direct SDK transport.
To repeat, use the metadata scan command above with `--mode standard --no-conformance`
and add the discovery and startup checks to the selection.

## Full standard-mode scan

On December 13, 2026, the hosted nightly workflow scanned the clean reference server in the
Docker sandbox with the full standard-mode catalog (`profiles/refserver.yaml`, 15 tools,
conformance off) on a GitHub `ubuntu-latest` runner. After one warm-up scan, three timed scans
took **54.169**, **53.955**, and **54.127 s**, a median of **54.1 s**. The target is at most 90 s
for a server with up to 15 tools. The warm-up took 56.4 s. The `benchmark` job in
`.github/workflows/selfval-nightly.yml` repeats the measurement.
[Hosted run](https://github.com/marsh15/Probe/actions/runs/49109924955)

The profile has no fixtures, so the sandbox-only safety campaigns are not applicable in this
measurement. Deep-mode self-validation runs them with fixtures.

## Fast self-validation

The December 2, 2026 local run exercised one clean stdio scan and 12 injected
regressions in standard mode, seed 1. It detected all 12 with **zero clean-server
false positives** and **zero unexpected failures**.

| Family | Detected | Tested |
| --- | ---: | ---: |
| Behavior | 4 | 4 |
| Protocol | 3 | 3 |
| Schema | 5 | 5 |

Repeat with `make selfval-fast` from the repository root. The hosted result
on the previous revision recorded one false positive and eight unexpected failures.
That [earlier hosted run](https://github.com/marsh15/Probe/actions/runs/46346502144)
predates the December 13 pass below. See the [release gates](../ROADMAP.md#release-gates)
for the evidence required on the final commit.

## Full sandbox self-validation

The December 13, 2026 hosted run tested `5acecc9` in deep mode across the scheduled
transports and seeds 1, 2, and 3. It detected **58 of 58** cases with **zero clean-server
false positives**, **zero unexpected failures**, and no check errors. The merged verdict
passed.

| Family | Detected | Total |
| --- | ---: | ---: |
| Behavior | 16 | 16 |
| Operability | 5 | 5 |
| Protocol | 11 | 11 |
| Safety | 14 | 14 |
| Schema | 12 | 12 |

[Hosted run and aggregate artifact](https://github.com/marsh15/Probe/actions/runs/49109924955)

A December 14 run on `56ec7a2` matched this result after one shard was re-run. In its first
attempt, a target container restarted during a phase reset answered nothing for 30 s. Probe
restarted it and `behavior.survives_campaign` reported the restart as an unexpected failure
for b56, whose own check passed. The re-run of that shard passed, and no other scan across
three full runs showed the stall. [Run](https://github.com/marsh15/Probe/actions/runs/49309399411)

### Earlier runs

The December 10, 2026 hosted run tested `56dee2d` in deep mode across the
scheduled transports and seeds 1, 2, and 3. It detected **58 of 58** cases and
recorded **zero clean-server false positives**. Its aggregate verdict was fail.
Two burst checks exhausted the call budget before a follow-up, and a mislabeled
delete tool produced an unexpected concurrency finding. The December 13 run confirms
the fixes. [Hosted run and aggregate artifact](https://github.com/marsh15/Probe/actions/runs/48533621126)

## Model evaluation

The [optional model judge](llm.md) has test-double coverage. Its live-provider
recovery rate, latency, and cost remain unmeasured.

## Official conformance

On December 1, 2026, the hosted sandbox completed a delegated HTTP conformance run
against the reference server at `ed0adbf`. The official suite v0.2.0-alpha.11
reported **43 failed assertions** and **11 checks with unmet prerequisites**. The
workflow uses `--fail-on none` to retain the report, so its successful job status
means the report was collected. [Hosted run and artifact](https://github.com/marsh15/Probe/actions/runs/46747347122)

After the Tasks gating fix described below, the December 13 run on `5acecc9` reported **42 failed
assertions** and the same 11 unmet prerequisites.
[December 13 run](https://github.com/marsh15/Probe/actions/runs/49109924955)

| Scenario area | Failed assertions | Triage |
| --- | ---: | --- |
| Tasks | 19 | Several cases depend on named suite tools. Capability gating, request headers, and response shapes still need focused verification. |
| Multi-round input | 9 | The expected suite responses were missing. Confirm what the reference target can exercise before treating the results as protocol defects. |
| Tool outputs | 5 | The target lacks the suite's expected audio, image, resource, mixed-content, or progress behavior. |
| Prompts and resources | 7 | The expected named resources were absent. Prompt cases returned internal errors and need a focused check. |
| Completion, JSON Schema, and statelessness | 3 | The completion method and the named schema tool were missing. The undeclared-capability assertion needs focused verification. |

The December 10 run on `56dee2d` reproduced the same totals. The reference
profile's conformance verdict was fail. Probe accuracy is measured separately
by self-validation. [December 10 conformance artifact](https://github.com/marsh15/Probe/actions/runs/48533621126)

A December 13 review of the December 12 artifact checked the cases marked for focused
verification against the 2026-07-28 specification snapshot:

- **Fixed in the reference server.** `tasks/get`, `tasks/update`, and `tasks/cancel` from a
  client that did not declare the Tasks extension now return `-32021` with
  `requiredCapabilities` and HTTP 400, as `tasks.md` requires. They previously returned
  `-32602`. This closes `TasksMethodsGatedWithoutExtension`.
- **SDK behavior, not reference-server code.** The `mcp` 2.3.0 server answers an unknown tool
  with an `isError` tool result. The specification lists an unknown tool as a protocol error
  (`-32602`). The suite's undeclared-capability cases call tools the reference server does not
  have, so this causes `ServerRejectsUndeclaredCapability` and
  `Sep2663ServerReturnsMissingCapabilityWhenRequired`. The SDK also advertises `prompts` with
  no prompts registered and answers `prompts/get` for an unknown name with `-32603`, where the
  specification says `-32602`. This causes the four `PromptsGet*` cases and
  `InputRequiredResultNonToolIncomplete`.
- **Suite fixtures absent by design.** The remaining cases call tools, prompts, and resources
  named by the suite's own test server (`test_tool_with_task`, `slow_compute`,
  `json_schema_2020_12_tool`, `test://static-text`) or expect audio, image, progress, and
  multi-round content the reference server does not produce.

Probe has no native check that an unknown tool returns a protocol error. That gap is
recorded in [limitations](limitations.md).
