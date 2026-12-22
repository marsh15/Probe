"""One scan from configuration to a ``ScanReport`` (the lifecycle of the design, section 4.2).

Start the target, negotiate its era, discover and classify its tools, run the selected checks in
fixed order, then describe everything that happened. A target that cannot be started or never
answers still gets a report (status ``target_unavailable``) so a CI run leaves evidence.
"""

import contextlib
import fnmatch
import os
import platform
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import probe.checks.behavior
import probe.checks.operability
import probe.checks.protocol
import probe.checks.safety
import probe.checks.schema  # noqa: F401 - registers the schema checks
from probe import __version__
from probe.checks.base import Check
from probe.checks.context import ScanConfig, ScanContext
from probe.checks.official.conformance import OfficialConformance
from probe.checks.registry import PHASE_ORDER, REGISTRY
from probe.config.modes import settings_for
from probe.config.profile import (
    HttpTarget,
    Profile,
    ProfileError,
    ResolvedProfile,
    resolve_profile,
    scan_token,
)
from probe.engine.budget import Budget
from probe.engine.discovery import list_tools, tool_infos
from probe.engine.fixtures import ScanFixtures as FixtureSet
from probe.engine.outcomes import CheckResult, Mode, Status, Transport
from probe.engine.scan import ScanAborted, run_checks
from probe.engine.versions import CATALOG_VERSION, SCORING_VERSION
from probe.llm.factory import LlmUnavailable, make_judge
from probe.llm.judge import Judge
from probe.report.json_out import (
    all_findings,
    result_summaries,
    tool_summaries,
)
from probe.report.models import (
    EraInfo,
    LlmStats,
    ScanInfo,
    ScanReport,
    ScoringProfile,
    Stats,
    TargetInfo,
)
from probe.runners.base import Runner, TargetUnavailable
from probe.runners.container import ContainerRunner
from probe.runners.container_http import ContainerHttpRunner
from probe.runners.local_stdio import LocalStdioRunner
from probe.runners.url import PermissionRequired, UrlRunner
from probe.sandbox.conformance import ContainerConformanceRunner
from probe.sandbox.docker_env import DockerEnv
from probe.scoring import compute_score
from probe.util.hashing import scan_key
from probe.util.redact import MIN_SECRET_LEN, Redactor
from probe.util.sanitize_console import sanitize_console
from probe.wire.errors import (
    MalformedMessage,
    OversizeMessage,
    ProtocolViolation,
    RequestTimeout,
    TransportClosed,
    UnmatchedResponse,
)
from probe.wire.jsonrpc import encode
from probe.wire.limits import ERA_PROBE_TIMEOUT_S, STARTUP_TIMEOUT_S, request_timeout
from probe.wire.recorder import Recorder
from probe.wire.session import LEGACY_VERSIONS, EraChoice, NegotiationFailed, Session
from probe.wire.transport_http import HttpRequestFailed

TRACE_FILE = "trace.jsonl"
_STDERR_TAIL = 2000


class UsageError(Exception):
    """The command line asked for something that cannot be done (exit code 2)."""


class SandboxUnavailable(Exception):
    """A sandboxed scan was requested but Docker cannot be used (exit code 5)."""


DEFAULT_CONFORMANCE_IMAGE = f"ghcr.io/marsh15/conformance:{__version__}"


@dataclass(frozen=True)
class RunConfig:
    out_dir: Path
    command: Sequence[str] | None = None
    url: str | None = None
    profile: Profile = field(default_factory=Profile)
    scoring_profile: ScoringProfile = "full"
    mode: Mode = "standard"
    seed: int = 0
    era: EraChoice = "auto"
    allow_side_effects: bool = False
    only: Sequence[str] = ()
    skip: Sequence[str] = ()
    timeout_scale: float = 1.0
    image: str | None = None  # run the target in the sandbox from this image
    sandbox: bool | None = None  # None: on exactly when an image is given
    i_have_permission: bool = False
    secret_env: Sequence[str] = ()
    target_env: dict[str, str] = field(default_factory=dict)
    environ: dict[str, str] | None = None  # where --secret-env values are looked up
    inherit_target_env: bool = True
    llm: bool = False  # --llm: run the agent-recovery experiment with a judge
    llm_budget_usd: float = 2.0
    llm_cache: Path | None = None
    judge: Judge | None = None  # a ready judge (tests); overrides what --llm would build
    conformance: bool = True  # --no-conformance turns the official suite off
    conformance_image: str = DEFAULT_CONFORMANCE_IMAGE
    fixture_root: Path | None = None


def select_checks(
    only: Sequence[str], skip: Sequence[str], profile_skip: Mapping[str, str] | None = None
) -> tuple[list[type[Check]], dict[str, str]]:
    """The checks to run and why each of the others is left out (``id -> reason``).

    ``profile_skip`` maps a check id or glob to the reason the profile gives for skipping it.
    """
    selected: list[type[Check]] = []
    excluded: dict[str, str] = {}
    for check in REGISTRY:
        check_id = check.meta.id
        profile_reason = next(
            (r for g, r in (profile_skip or {}).items() if fnmatch.fnmatchcase(check_id, g)), None
        )
        if only and not any(fnmatch.fnmatchcase(check_id, g) for g in only):
            excluded[check_id] = "excluded by --only"
        elif any(fnmatch.fnmatchcase(check_id, g) for g in skip):
            excluded[check_id] = "excluded by --skip"
        elif profile_reason is not None:
            excluded[check_id] = f"skipped by the profile: {profile_reason}"
        else:
            selected.append(check)
    return selected, excluded


def _platform(sandboxed: bool = False) -> str:
    """Where the target ran: the host, or the Linux container platform on this machine."""
    return f"{'linux' if sandboxed else platform.system().lower()}/{platform.machine()}"


def _fixtures_requested(cfg: RunConfig) -> bool:
    return "fixtures" in cfg.profile.model_fields_set or any(
        value is not None
        for value in (
            cfg.profile.fixtures.fs,
            cfg.profile.fixtures.http,
            cfg.profile.fixtures.sqlite,
            cfg.profile.fixtures.git,
        )
    )


def _container_runner(
    cfg: RunConfig,
    resolved: ResolvedProfile,
    recorder: Recorder,
    scan_id: str,
    image: str,
    deadline_s: float,
) -> Runner:
    profile = resolved.profile
    http_fixture = profile.fixtures.http
    base_urls = http_fixture.env_base_urls if http_fixture is not None else {}
    env = {**base_urls, **resolved.env, **cfg.target_env}
    command = cfg.command or profile.target.command
    try:
        sandbox = DockerEnv(scan_id)
    except Exception as exc:  # no docker library, no daemon, no permission
        raise SandboxUnavailable(f"Docker is not available: {type(exc).__name__}: {exc}") from exc
    if profile.target.transport == "http":
        http = profile.target.http or HttpTarget()
        headers = {}
        if profile.auth.type == "bearer":  # the first identity is the baseline user
            headers["Authorization"] = f"Bearer {profile.auth.identities[0].token}"
        return ContainerHttpRunner(
            image,
            sandbox=sandbox,
            command=command,
            env=env,
            port=http.port,
            path=http.path,
            headers=headers,
            startup_timeout_s=profile.target.startup_timeout_s,
            request_timeout_s=request_timeout(cfg.mode, cfg.timeout_scale),
            mode_deadline_s=deadline_s,
            recorder=recorder,
            initialize_data=not _fixtures_requested(cfg),
        )
    return ContainerRunner(
        image,
        sandbox=sandbox,
        command=command,
        env=env,
        mode_deadline_s=deadline_s,
        recorder=recorder,
        initialize_data=not _fixtures_requested(cfg),
    )


def _make_runner(
    cfg: RunConfig,
    resolved: ResolvedProfile,
    recorder: Recorder,
    scan_id: str,
    deadline_s: float,
) -> Runner:
    image = cfg.image or resolved.profile.target.image
    if cfg.sandbox is True or (cfg.sandbox is None and image is not None):
        if image is None:
            raise UsageError("--sandbox needs --image or a profile with target.image")
        if cfg.url is not None:
            raise UsageError("--url cannot be combined with a sandboxed target")
        return _container_runner(cfg, resolved, recorder, scan_id, image, deadline_s)
    # A command after `--` wins; otherwise the profile's own command (local stdio) is used.
    command = cfg.command
    if command is None and cfg.url is None and resolved.profile.target.image is None:
        command = resolved.profile.target.command
    if cfg.url is not None and command is None:
        profile = resolved.profile
        headers = {}
        if profile.auth.type == "bearer":  # the first identity is the baseline user
            headers["Authorization"] = f"Bearer {profile.auth.identities[0].token}"
        return UrlRunner(
            cfg.url, i_have_permission=cfg.i_have_permission, headers=headers, recorder=recorder
        )
    if command is not None and cfg.url is None:
        return LocalStdioRunner(
            command,
            env={**resolved.env, **cfg.target_env},
            recorder=recorder,
            inherit_env=cfg.inherit_target_env,
        )
    raise UsageError("give either --url or a target command after --, not both or neither")


def _resolve(cfg: RunConfig) -> tuple[ResolvedProfile, dict[str, str]]:
    """The profile with ``{token}`` and ``{secret:NAME}`` filled in, and the host environment."""
    environ = cfg.environ if cfg.environ is not None else dict(os.environ)
    try:
        token = scan_token(cfg.seed, cfg.profile.hash)
        resolved = resolve_profile(cfg.profile, token=token, environ=environ)
        if cfg.sandbox or (cfg.sandbox is None and (cfg.image or resolved.profile.target.image)):
            resolved.profile.fixtures.confine_sources(cfg.fixture_root)
        return resolved, environ
    except ProfileError as exc:
        raise UsageError(str(exc)) from exc


def _secrets(cfg: RunConfig, resolved: ResolvedProfile, environ: Mapping[str, str]) -> list[str]:
    merged = {**environ, **resolved.env, **cfg.target_env}
    missing = [name for name in cfg.secret_env if name not in merged]
    if missing:
        raise UsageError(f"--secret-env names unset variables: {', '.join(missing)}")
    secrets = [*(merged[name] for name in cfg.secret_env), *resolved.secrets]
    if any(len(secret) < MIN_SECRET_LEN for secret in secrets):
        raise UsageError(f"marked secrets must contain at least {MIN_SECRET_LEN} characters")
    return secrets


def _target_name(cfg: RunConfig) -> str:
    if cfg.profile.name:
        return cfg.profile.name
    if cfg.url:
        return cfg.url
    return Path(cfg.command[0]).name if cfg.command else "target"


def _key(cfg: RunConfig, profile_hash: str, sandboxed: bool) -> str:
    identity = {
        "command": list(cfg.command) if cfg.command else None,
        "url": cfg.url,
        "platform": _platform(sandboxed),
        "image": cfg.image or cfg.profile.target.image if sandboxed else None,
    }
    return scan_key(
        target_identity=identity,
        probe_version=__version__,
        catalog_version=CATALOG_VERSION,
        scoring_version=SCORING_VERSION,
        profile_hash=profile_hash,
        mode=cfg.mode,
        seed=cfg.seed,
        conformance=cfg.conformance,
        settings={
            "era": cfg.era,
            "only": sorted(set(cfg.only)),
            "skip": sorted(set(cfg.skip)),
            "timeout_scale": float(cfg.timeout_scale),
            "scoring_profile": cfg.scoring_profile,
            "allow_side_effects": cfg.allow_side_effects,
            "conformance_image": cfg.conformance_image if cfg.conformance else None,
            "llm": cfg.llm or cfg.judge is not None,
        },
    )


async def run_scan(cfg: RunConfig) -> ScanReport:
    if cfg.scoring_profile not in ("full", "public-interim"):
        raise UsageError(f"unknown scoring_profile {cfg.scoring_profile!r}")
    try:
        settings = settings_for(cfg.mode, cfg.timeout_scale)
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    conformance_id = OfficialConformance.meta.id
    skip = cfg.skip if cfg.conformance else (*cfg.skip, conformance_id)
    selected, excluded = select_checks(cfg.only, skip, cfg.profile.checks.skip)
    if cfg.only and not selected:
        raise UsageError("--only selected no checks after exclusions")
    if not cfg.conformance:
        excluded[conformance_id] = "disabled by --no-conformance"
    judge = cfg.judge
    resolved, environ = _resolve(cfg)
    secrets = _secrets(cfg, resolved, environ)
    if judge is None and cfg.llm:
        try:
            judge = make_judge(
                budget_usd=cfg.llm_budget_usd,
                cache_dir=cfg.llm_cache,
                environ=cfg.environ,
                redactor=Redactor(secrets),
            )
        except LlmUnavailable as exc:
            raise UsageError(str(exc)) from exc
    cfg.out_dir.mkdir(parents=True, exist_ok=True)
    try:
        recorder = Recorder(cfg.out_dir / TRACE_FILE, secrets=secrets)
    except FileExistsError as exc:
        raise UsageError(
            f"{cfg.out_dir / TRACE_FILE} already exists. Choose a fresh --out directory."
        ) from exc
    scan_id = uuid.uuid4().hex[:12]
    runner: Runner | None = None
    started = datetime.now(UTC)
    ctx: ScanContext | None = None
    try:
        runner = _make_runner(cfg, resolved, recorder, scan_id, settings.wall_clock_s)
        try:
            ctx = await _connect(
                cfg, resolved, runner, recorder, settings.scan_calls, settings.wall_clock_s, judge
            )
        except PermissionRequired as exc:
            raise UsageError(str(exc)) from exc
        except (
            TargetUnavailable,
            NegotiationFailed,
            TransportClosed,
            HttpRequestFailed,
            RequestTimeout,
            OSError,
        ) as exc:
            report = _unavailable_report(cfg, started, str(exc), runner, scan_id)
            return _redacted(report, secrets)
        return _redacted(await _scan(cfg, ctx, started, scan_id, selected, excluded), secrets)
    finally:
        if runner is not None:
            try:
                await runner.stop()
            except Exception as exc:
                # The verdicts stand, but leftover containers or networks must not go unnoticed.
                print(
                    f"warning: {sanitize_console(str(exc))}; "
                    "run `probe sandbox gc` to remove what is left",
                    file=sys.stderr,
                )
        with contextlib.suppress(Exception):
            recorder.close()


def _redacted(report: ScanReport, secrets: Sequence[str]) -> ScanReport:
    """Redact free text while preserving typed report fields and model field names."""
    return Redactor(secrets).redact_model(report) if secrets else report


async def _connect(
    cfg: RunConfig,
    resolved: ResolvedProfile,
    runner: Runner,
    recorder: Recorder,
    calls: int,
    seconds: float,
    judge: Judge | None = None,
) -> ScanContext:
    budget = Budget(calls, seconds)
    fixtures = None
    if isinstance(runner, ContainerRunner) and _fixtures_requested(cfg):
        fixtures = FixtureSet(
            runner.sandbox,
            resolved.profile.fixtures,
            token=scan_token(cfg.seed, cfg.profile.hash),
        )
        await fixtures.start()
    startup_started_ms = time.time_ns() / 1_000_000
    transport = await runner.start()
    stdio = runner.transport_kind is Transport.STDIO
    session = await Session.open(
        transport,
        era=cfg.era,
        # A profile that answers elicitations tells the server this client can be asked.
        client_capabilities={"elicitation": {}} if cfg.profile.elicitation_answers else None,
        seed=cfg.seed,
        # On stdio the first answer also waits for the server to boot.
        probe_timeout=STARTUP_TIMEOUT_S if stdio else ERA_PROBE_TIMEOUT_S,
        request_timeout=request_timeout(cfg.mode, cfg.timeout_scale),
    )
    listing = await list_tools(
        session, timeout=request_timeout(cfg.mode, cfg.timeout_scale), budget=budget
    )
    startup_ms = next(
        (
            max(0.0, record["ts_ms"] - startup_started_ms)
            for record in (recorder.records() if recorder is not None else [])
            if record.get("dir") == "s2c"
            and isinstance(record.get("body"), dict)
            and "result" in record["body"]
            and "instance" not in record
        ),
        None,
    )
    ctx = ScanContext(
        startup_ms=startup_ms,
        session=session,
        runner=runner,
        config=ScanConfig(
            mode=cfg.mode,
            seed=cfg.seed,
            allow_side_effects=cfg.allow_side_effects,
            timeout_scale=cfg.timeout_scale,
            target_identity={"command": list(cfg.command or []), "url": cfg.url},
        ),
        tools=tool_infos(
            listing.tools,
            cfg.profile.classifier_view([str(t.get("name")) for t in listing.tools]),
        ),
        budget=budget,
        listing=listing,
        profile=resolved.profile,
        trace=recorder,
        llm=judge,
        conformance=_conformance_runner(cfg, runner),
        fixtures=fixtures,
        auth_identities=[i.name for i in resolved.profile.auth.identities],
        second_instance_supported=_has_second_instance(runner),
    )

    if fixtures is not None and isinstance(runner, ContainerRunner):
        reset_data = runner.reset_data

        async def reset_target(restore: Callable[[], Awaitable[None]]) -> None:
            try:
                transport = await reset_data(restore)
            except TargetUnavailable:
                raise  # the target did not come back: that may well be the server's doing
            except Exception:
                ctx.abandon_target()  # Docker failed after Probe had stopped the target
                raise
            await ctx.reconnect(transport=transport)

        fixtures.reset_target = reset_target
    return ctx


def _conformance_runner(cfg: RunConfig, runner: Runner) -> ContainerConformanceRunner | None:
    if not cfg.conformance or not isinstance(runner, ContainerHttpRunner):
        return None
    return ContainerConformanceRunner(runner.sandbox, cfg.conformance_image)


def _has_second_instance(runner: Runner) -> bool:
    """Can the runner start another instance? HTTP targets are stateless: a new connection does."""
    return not isinstance(runner, UrlRunner | ContainerHttpRunner)


def _image_digest(runner: Runner) -> str | None:
    if not isinstance(runner, ContainerRunner):
        return None
    try:
        return str(runner.sandbox.client.images.get(runner.image).id)
    except Exception:  # the image identity is evidence, not a reason to fail the report
        return None


async def _scan(
    cfg: RunConfig,
    ctx: ScanContext,
    started: datetime,
    scan_id: str,
    selected: list[type[Check]],
    excluded: dict[str, str],
) -> ScanReport:
    scan_status: Literal["completed", "aborted"] = "completed"
    abort_notes: list[str] = []
    try:
        results = await run_checks(ctx, selected)
    except ScanAborted as exc:
        scan_status = "aborted"
        results = exc.results
        abort_notes.append(f"scan aborted: {exc}")
    results += [
        CheckResult(check_id=check_id, status=Status.SKIPPED, reason=reason)
        for check_id, reason in excluded.items()
    ]
    results.sort(key=lambda r: (PHASE_ORDER.index(REGISTRY.get(r.check_id).meta.phase), r.check_id))
    finished = datetime.now(UTC)
    rows = result_summaries(results, REGISTRY)
    supported = list(ctx.client.supported_versions)
    kind: Literal["modern", "legacy", "dual"] = ctx.era.value
    if kind == "modern" and any(v in LEGACY_VERSIONS for v in supported):
        kind = "dual"
    profile_hash = cfg.profile.hash
    return ScanReport(
        probe_version=__version__,
        catalog_version=CATALOG_VERSION,
        scoring_version=SCORING_VERSION,
        scoring_profile=cfg.scoring_profile,
        scan=_scan_info(cfg, started, finished, scan_status, profile_hash, scan_id, ctx.runner),
        target=TargetInfo(
            name=_target_name(cfg),
            transport=ctx.runner.transport_kind,
            era=EraInfo(
                kind=kind, negotiated_version=ctx.negotiated_version, supported_versions=supported
            ),
            server_info=ctx.client.server_info,
            package=None,
            image_digest=_image_digest(ctx.runner),
            profile_hash=profile_hash,
            capabilities=ctx.client.server_capabilities,
            extensions=sorted(ctx.server_extensions),
        ),
        tools=tool_summaries(ctx.tools, ctx.tool_cases),
        results=rows,
        findings=all_findings(results),
        score=compute_score(
            (c.meta for c in REGISTRY),
            results if scan_status == "completed" else [],
            ctx.runner.transport_kind,
            scoring_profile=cfg.scoring_profile,
        ),
        stats=_stats(ctx, results),
        llm=_llm_stats(ctx),
        limitations=[*abort_notes, *_limitations(cfg, ctx, results)],
    )


def _scan_info(
    cfg: RunConfig,
    started: datetime,
    finished: datetime,
    status: Literal["completed", "target_unavailable", "aborted"],
    profile_hash: str,
    scan_id: str,
    runner: Runner,
) -> ScanInfo:
    return ScanInfo(
        id=scan_id,
        scan_key=_key(cfg, profile_hash, runner.sandboxed),
        status=status,
        started_at=started,
        finished_at=finished,
        duration_ms=int((finished - started).total_seconds() * 1000),
        mode=cfg.mode,
        seed=cfg.seed,
        sandboxed=runner.sandboxed,
        platform=_platform(runner.sandboxed),
        runtime="runc" if runner.sandboxed else "none",
    )


def _llm_stats(ctx: ScanContext) -> LlmStats | None:
    data = ctx.scratch.get("llm_stats")
    return LlmStats(**data) if isinstance(data, dict) else None


def _stats(ctx: ScanContext, results: list[CheckResult]) -> Stats:
    events = ctx.wire_events()
    violations = (ProtocolViolation, MalformedMessage, OversizeMessage, UnmatchedResponse)
    phase_ms: dict[str, int] = {}
    for result in results:
        phase = REGISTRY.get(result.check_id).meta.phase
        phase_ms[phase] = phase_ms.get(phase, 0) + result.duration_ms
    sent = received = 0
    for record in ctx.trace_records():
        size = record.get("body_length") or len(encode(record.get("body")))
        if "instance" in record or record.get("dir") == "event":
            continue
        if record.get("dir") == "c2s":
            sent += size
        elif record.get("dir") == "s2c":
            received += size
    return Stats(
        calls=ctx.budget.used,
        protocol_errors=sum(isinstance(e, violations) for e in events),
        tool_errors=ctx.tool_errors,
        restarts=ctx.crashes.restarts,
        crashes=list(ctx.crashes.events),
        bytes_in=received,
        bytes_out=sent,
        phase_ms=phase_ms,
    )


def _limitations(cfg: RunConfig, ctx: ScanContext, results: list[CheckResult]) -> list[str]:
    notes: list[str] = []
    by_reason: dict[str, int] = {}
    for result in results:
        if result.status in (Status.SKIPPED, Status.NA) and result.reason:
            key = f"{result.status.value}: {result.reason}"
            by_reason[key] = by_reason.get(key, 0) + 1
    notes += [f"{count} check(s) {reason}" for reason, count in sorted(by_reason.items())]
    errors = [r.check_id for r in results if r.status is Status.ERROR]
    if errors:
        notes.append(f"{len(errors)} check(s) could not reach a verdict: {', '.join(errors)}")
    if not ctx.side_effects_allowed:
        skipped = [t.name for t in ctx.tools if t.kind != "read"]
        if skipped:
            notes.append(
                f"{len(skipped)} tool(s) that may write were not called (use --allow-side-effects "
                "or a sandbox)"
            )
    if ctx.listing is not None and not ctx.listing.complete:
        notes.append(f"tools/list was incomplete: {ctx.listing.error}")
    notes += [f"plugin {name} failed to load: {why}" for name, why in REGISTRY.plugin_errors]
    return notes


def _unavailable_report(
    cfg: RunConfig, started: datetime, reason: str, runner: Runner, scan_id: str
) -> ScanReport:
    finished = datetime.now(UTC)
    profile_hash = cfg.profile.hash
    stderr = ""
    transport = getattr(runner, "_transport", None)
    if transport is not None:
        stderr = transport.stderr_tail(_STDERR_TAIL).strip()
    notes = [f"target unavailable: {sanitize_console(reason)}"]
    if stderr:
        notes.append(f"server stderr: {sanitize_console(stderr)}")
    return ScanReport(
        probe_version=__version__,
        catalog_version=CATALOG_VERSION,
        scoring_version=SCORING_VERSION,
        scoring_profile=cfg.scoring_profile,
        scan=_scan_info(
            cfg, started, finished, "target_unavailable", profile_hash, scan_id, runner
        ),
        target=TargetInfo(
            name=_target_name(cfg),
            transport=runner.transport_kind,
            era=EraInfo(kind=None, negotiated_version=None, supported_versions=[]),
            server_info={},
            package=None,
            image_digest=None,
            profile_hash=profile_hash,
            capabilities={},
            extensions=[],
        ),
        tools=[],
        results=[],
        findings=[],
        score=compute_score(
            (c.meta for c in REGISTRY),
            [],
            runner.transport_kind,
            scoring_profile=cfg.scoring_profile,
        ),
        stats=Stats(
            calls=0,
            protocol_errors=0,
            tool_errors=0,
            restarts=0,
            crashes=[],
            bytes_in=0,
            bytes_out=0,
            phase_ms={},
        ),
        limitations=notes,
    )
