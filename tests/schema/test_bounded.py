"""Validation against server-supplied schemas stays offline and inside its deadline."""

import time
import urllib.request
from typing import Any

import pytest

from probe.schema.bounded import judge, problems


def test_a_valid_value_has_no_problems_and_an_invalid_one_says_where() -> None:
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}
    assert problems(schema, {"n": 1}) == []
    assert problems(schema, {"n": "x"}) == ["n: 'x' is not of type 'integer'"]


def test_a_remote_ref_is_never_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    fetched: list[Any] = []

    def no_network(*args: Any, **kwargs: Any) -> Any:
        fetched.append(args)
        raise AssertionError("validation must not touch the network")

    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    assert problems({"$ref": "http://127.0.0.1:9/schema"}, {}) is None
    assert judge([({"$ref": "https://example.invalid/s", "pattern": "a"}, "a")]) == [None]
    assert fetched == []


def test_local_refs_and_standard_metaschemas_still_resolve() -> None:
    schema = {"$defs": {"n": {"type": "integer"}}, "properties": {"n": {"$ref": "#/$defs/n"}}}
    assert problems(schema, {"n": 1}) == [] and problems(schema, {"n": "x"}) != []
    meta = {"$ref": "https://json-schema.org/draft/2020-12/schema"}
    assert problems(meta, {"type": "string"}) == []


def test_mixed_path_types_sort_instead_of_hiding_the_errors() -> None:
    schema = {
        "type": "object",
        "properties": {"a": {"items": {"type": "string"}}},
        "required": ["b"],
    }
    found = problems(schema, {"a": [1]})
    assert found is not None and len(found) == 2


def test_a_catastrophic_regex_is_cut_off_at_the_deadline() -> None:
    schema = {"type": "string", "pattern": "^(a+)+$"}
    started = time.monotonic()
    assert judge([(schema, "a" * 40 + "!")], deadline_s=1.0) == [None]
    assert time.monotonic() - started < 10  # the worker was killed, not waited out


def test_a_batch_keeps_the_verdicts_judged_before_the_deadline() -> None:
    fine = {"type": "string", "pattern": "^a+$"}
    hostile = {"type": "string", "pattern": "^(a+)+$"}
    results = judge([(fine, "aaa"), (fine, "b"), (hostile, "a" * 40 + "!")], deadline_s=2.0)
    assert results[0] == [] and results[1] and results[2] is None


def _doubling_refs(levels: int) -> dict[str, Any]:
    """Each definition refers to the next twice: 2**levels evaluations, in a few KB."""
    defs: dict[str, Any] = {
        f"d{i}": {"allOf": [{"$ref": f"#/$defs/d{i + 1}"}, {"$ref": f"#/$defs/d{i + 1}"}]}
        for i in range(levels)
    }
    defs[f"d{levels}"] = {"type": "string"}
    return {"$ref": "#/$defs/d0", "$defs": defs}


def test_a_ref_amplification_schema_is_cut_off_at_the_deadline() -> None:
    started = time.monotonic()
    assert judge([(_doubling_refs(40), "ok")], deadline_s=1.0) == [None]
    assert time.monotonic() - started < 10  # judged in the killable worker, not in-process


def test_a_small_ref_schema_is_still_judged() -> None:
    valid, invalid = judge([(_doubling_refs(3), "ok"), (_doubling_refs(3), 5)], deadline_s=30.0)
    assert valid == []
    assert invalid and all("5 is not of type 'string'" in p for p in invalid)
