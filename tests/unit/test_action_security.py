import os
import subprocess
from pathlib import Path

import pytest
import yaml


def badge_step() -> dict[str, str]:
    action = yaml.safe_load(Path("integrations/github-action/action.yml").read_text())
    return next(s for s in action["runs"]["steps"] if s.get("name") == "Publish the badge")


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
