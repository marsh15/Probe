import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml


def badge_step() -> dict[str, str]:
    action = yaml.safe_load(Path("integrations/github-action/action.yml").read_text())
    return next(s for s in action["runs"]["steps"] if s.get("name") == "Publish the badge")


def test_failed_scan_does_not_consume_artifacts_from_the_workspace(tmp_path: Path):
    action = yaml.safe_load(Path("integrations/github-action/action.yml").read_text())
    script = next(s["run"] for s in action["runs"]["steps"] if s.get("id") == "run")
    stale = tmp_path / "probe-out"
    stale.mkdir()
    (stale / "report.json").write_text('{"score":{"grade":"A","overall":100}}\n')
    (stale / "report.sarif").touch()
    (stale / "badge.json").touch()
    binary = tmp_path / "probe"
    binary.write_text("#!/bin/bash\necho 'report evidence' >&2\nexit 2\n")
    binary.chmod(0o755)
    output = tmp_path / "output"
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(output),
    }
    result = subprocess.run(  # noqa: S603
        ["/bin/bash", "-e", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert values["exit_code"] == "2"
    assert not {"grade", "score", "has_report", "has_sarif", "has_badge"} & values.keys()
    directory = Path(values["report_dir"])
    assert directory.parent == tmp_path and directory != stale
    assert list(directory.iterdir()) == [directory / "console.log"]
    assert (directory / "console.log").read_text() == "report evidence\n"
    assert "report evidence" not in result.stdout + result.stderr


def test_action_gates_all_evidence_publication_on_explicit_opt_in():
    action = yaml.safe_load(Path("integrations/github-action/action.yml").read_text())
    assert action["inputs"]["publish-evidence"]["default"] == "false"
    sinks = (
        "actions/upload-artifact@",
        "github/codeql-action/upload-sarif@",
        "actions/cache/",
    )
    publication = {
        "Summary",
        "Compare with the base branch",
        "Keep this report for the next pull request",
    }
    steps = [
        step
        for step in action["runs"]["steps"]
        if step.get("uses", "").startswith(sinks) or step.get("name") in publication
    ]
    assert len(steps) == 7
    assert all("inputs.publish-evidence == 'true'" in step["if"] for step in steps)


def published_scan(tmp_path: Path) -> list[str]:
    """The console lines of a published scan whose server printed workflow commands."""
    action = yaml.safe_load(Path("integrations/github-action/action.yml").read_text())
    script = next(s["run"] for s in action["runs"]["steps"] if s.get("id") == "run")
    tmp_path.mkdir(exist_ok=True)
    binary = tmp_path / "probe"
    # No final newline: the command that turns processing back on must still start a line.
    binary.write_text(
        "#!/bin/bash\necho '::add-mask::evidence'\necho '::error::forged' >&2\n"
        "printf 'last ::warning::x'\nexit 1\n"
    )
    binary.chmod(0o755)
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "PUBLISH_EVIDENCE": "true",
    }
    result = subprocess.run(  # noqa: S603
        ["/bin/bash", "-e", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    assert "exit_code=1\n" in (tmp_path / "output").read_text()
    # One stream, so no server text can arrive after processing is back on.
    assert result.stderr == ""
    return result.stdout.splitlines()


def test_server_text_cannot_issue_workflow_commands(tmp_path: Path):
    tokens = set()
    for run in ("one", "two"):
        first, *shown, last = published_scan(tmp_path / run)
        token = first.removeprefix("::stop-commands::")
        assert first.startswith("::stop-commands::") and re.fullmatch(r"[0-9a-f]{32}", token)
        assert last == f"::{token}::"
        assert shown == ["::add-mask::evidence", "::error::forged", "last ::warning::x"]
        tokens.add(token)
    assert len(tokens) == 2  # a guessable token would let the server turn commands back on


def test_the_action_installs_the_release_it_belongs_to():
    action = yaml.safe_load(Path("integrations/github-action/action.yml").read_text())
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    assert action["inputs"]["probe-version"]["default"] == project["version"]


def test_every_action_used_is_pinned_to_a_commit():
    files = [
        Path("integrations/github-action/action.yml"),
        *Path(".github/workflows").glob("*.yml"),
    ]
    assert len(files) >= 4
    loose = [
        f"{path}: {line.strip()}"
        for path in files
        for line in path.read_text().splitlines()
        if re.match(r"\s*(- )?uses:", line)
        and not re.search(r"uses: (\./\S+|[\w./-]+@[0-9a-f]{40} # \S+)$", line)
    ]
    assert loose == []


def test_badge_publishing_is_default_branch_only_in_temporary_clone():
    step = badge_step()
    assert (
        "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
        in step["if"]
    )
    script = step["run"]
    assert "mktemp -d" in script and "git clone" in script
    assert script.index('cd "$badge_dir/repo"') < script.index("git add -- badge.json")


@pytest.mark.parametrize("destination", ["probe-badges", "new-badges", "main", "bad..branch"])
def test_publishing_only_updates_the_badge_on_an_allowed_branch(tmp_path: Path, destination: str):
    script = badge_step()["run"]
    source, remote = tmp_path / "source", tmp_path / "remote.git"
    source.mkdir()

    def git(*args: str, cwd: Path = source) -> str:
        return subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=cwd,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "--initial-branch=main")
    (source / "keep.txt").write_text("keep this file\n")
    git("add", "keep.txt")
    git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "seed")
    original = git("rev-parse", "HEAD")
    git("branch", "probe-badges")
    git("clone", "--bare", str(source), str(remote))

    out = tmp_path / "probe-out"
    out.mkdir()
    (out / "badge.json").write_text('{"message":"A"}\n')
    env = {
        **os.environ,
        "BADGE_BRANCH": destination,
        "DEFAULT_BRANCH": "main",
        "GH_TOKEN": "local-fixture",
        "GITHUB_REPOSITORY": "owner/repo",
        "RUNNER_TEMP": str(tmp_path),
        "REPORT_DIR": str(out),
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"url.{remote}.insteadOf",
        "GIT_CONFIG_VALUE_0": "https://x-access-token:local-fixture@github.com/owner/repo.git",
        "GIT_ALLOW_PROTOCOL": "file",
    }
    result = subprocess.run(  # noqa: S603
        ["/bin/bash", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert git("rev-parse", "main", cwd=remote) == original
    if destination in {"main", "bad..branch"}:
        assert result.returncode == 2
        assert git("rev-parse", "probe-badges", cwd=remote) == original
    else:
        assert result.returncode == 0, result.stderr
        assert git("show", f"{destination}:badge.json", cwd=remote) == '{"message":"A"}'
        files = git("ls-tree", "--name-only", destination, cwd=remote).splitlines()
        assert files == (
            ["badge.json", "keep.txt"] if destination == "probe-badges" else ["badge.json"]
        )
