from pathlib import Path

import pytest

from harness.skills.loader import (
    Skill,
    discover_skills,
    list_skills,
    run_skill,
    run_skill_async,
)

SYNC_RUNNER = "def run(state):\n    return dict(state, echoed='{name}')\n"
ASYNC_RUNNER = "async def run(state):\n    return dict(state, echoed='{name}')\n"


def _write_skill(root: Path, dirname: str, name: str, entrypoint: str, body: str) -> None:
    """Write a minimal skill (manifest + runner file) under ``root/dirname``."""
    d = root / dirname
    d.mkdir(parents=True)
    (d / "manifest.yaml").write_text(
        f"name: {name}\ndescription: test skill {name}\nentrypoint: {entrypoint}\n"
    )
    filename, _, _attr = entrypoint.partition(":")
    (d / filename).write_text(body)


class TestDiscoverSkills:
    def test_discovers_valid_skill_from_custom_root(self, tmp_path):
        _write_skill(tmp_path, "echo1", "echo1", "runner.py:run", SYNC_RUNNER.format(name="echo1"))
        skills = discover_skills(tmp_path)
        assert list(skills) == ["echo1"]
        assert isinstance(skills["echo1"], Skill)

    def test_empty_root_returns_empty(self, tmp_path):
        assert discover_skills(tmp_path) == {}

    def test_template_dir_is_excluded(self, tmp_path):
        _write_skill(
            tmp_path, "_template", "template", "runner.py:run", SYNC_RUNNER.format(name="template")
        )
        assert discover_skills(tmp_path) == {}

    def test_async_runner_sets_is_async(self, tmp_path):
        _write_skill(
            tmp_path, "aecho", "aecho", "runner.py:run", ASYNC_RUNNER.format(name="aecho")
        )
        skills = discover_skills(tmp_path)
        assert skills["aecho"].is_async is True


class TestListSkills:
    def test_list_returns_sorted_names(self, tmp_path):
        _write_skill(tmp_path, "b", "b", "runner.py:run", SYNC_RUNNER.format(name="b"))
        _write_skill(tmp_path, "a", "a", "runner.py:run", SYNC_RUNNER.format(name="a"))
        skills = discover_skills(tmp_path)
        assert list_skills(skills) == ["a", "b"]


class TestRunSkill:
    def test_runs_sync_skill(self, tmp_path):
        _write_skill(tmp_path, "echo2", "echo2", "runner.py:run", SYNC_RUNNER.format(name="echo2"))
        skills = discover_skills(tmp_path)
        result = run_skill("echo2", {"last_result": "x"}, skills=skills)
        assert result["echoed"] == "echo2"

    def test_unknown_skill_raises_keyerror(self):
        with pytest.raises(KeyError):
            run_skill("definitely-not-a-skill", {}, skills={})


class TestRunSkillAsync:
    async def test_runs_async_skill(self, tmp_path):
        _write_skill(
            tmp_path, "aecho2", "aecho2", "runner.py:run", ASYNC_RUNNER.format(name="aecho2")
        )
        skills = discover_skills(tmp_path)
        result = await run_skill_async("aecho2", {"k": 1}, skills=skills)
        assert result["echoed"] == "aecho2"

    async def test_runs_sync_skill_via_async(self, tmp_path):
        _write_skill(tmp_path, "secho", "secho", "runner.py:run", SYNC_RUNNER.format(name="secho"))
        skills = discover_skills(tmp_path)
        result = await run_skill_async("secho", {"k": 1}, skills=skills)
        assert result["echoed"] == "secho"
