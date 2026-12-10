# Benchmarks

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
A warm, serial standard-mode median is still pending.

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
The full sandbox accuracy gate remains open. [Previous hosted run](https://github.com/marsh15/Probe/actions/runs/46346502144)

## Model evaluation

The [optional model judge](llm.md) has test-double coverage. Its live-provider
recovery rate, latency, and cost remain unmeasured.

## Official conformance

On December 1, 2026, the hosted sandbox completed a delegated HTTP conformance run
against the reference server at `ed0adbf`. The official suite v0.2.0-alpha.11
reported **43 failed assertions** and **11 checks with unmet prerequisites**. The
workflow uses `--fail-on none` to retain the report, so its successful job status
means the report was collected. [Hosted run and artifact](https://github.com/marsh15/Probe/actions/runs/46747347122)

| Scenario area | Failed assertions | Triage |
| --- | ---: | --- |
| Tasks | 19 | Several cases depend on named suite tools. Capability gating, request headers, and response shapes still need focused verification. |
| Multi-round input | 9 | The expected suite responses were missing. Confirm what the reference target can exercise before treating the results as protocol defects. |
| Tool outputs | 5 | The target lacks the suite's expected audio, image, resource, mixed-content, or progress behavior. |
| Prompts and resources | 7 | The expected named resources were absent. Prompt cases returned internal errors and need a focused check. |
| Completion, JSON Schema, and statelessness | 3 | The completion method and the named schema tool were missing. The undeclared-capability assertion needs focused verification. |

The reference profile's conformance verdict was fail. Probe accuracy is measured
separately by self-validation.
