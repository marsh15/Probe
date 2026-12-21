"""Validate values against schemas a server supplied: offline, and within a deadline.

A server's schema is untrusted. jsonschema's default registry fetches an unknown remote
``$ref`` over the network, which would let a server make Probe's own host send requests, and
a hostile ``pattern`` can backtrack for minutes while holding the GIL. Every validator here gets
an offline registry, and a schema with a regex, uniqueness or reference keyword is validated in
a worker process that is killed at the deadline, as the input generator's is.
"""

import multiprocessing
import time
from collections.abc import Sequence
from multiprocessing.connection import Connection
from typing import Any

from jsonschema.validators import Draft202012Validator, validator_for
from jsonschema_specifications import REGISTRY as STANDARD_RESOURCES
from referencing import Registry

# The standard metaschemas and nothing else: any other $ref outside the schema is unresolvable.
_OFFLINE: Registry[Any] = STANDARD_RESOURCES.combine(Registry())
# Keywords whose cost a server can choose: regexes, pairwise comparison, and references,
# which a few KB of definitions that each refer to the next twice turn into 2**n evaluations.
# A schema without them is judged in time linear in its size and the value's.
_SLOW_KEYWORDS = frozenset(
    {"pattern", "patternProperties", "uniqueItems", "$ref", "$dynamicRef", "$recursiveRef"}
)
_MAX_SCAN_DEPTH = 64
_MAX_PROBLEMS = 3

Judgement = list[str] | None  # problems (empty: valid), or None: the schema could not be used


def problems(schema: Any, value: Any, *, limit: int = _MAX_PROBLEMS) -> Judgement:
    """Why ``value`` does not satisfy ``schema``, in this process and offline.

    Empty if it does; None if the schema cannot be used (an unresolvable or remote ``$ref``,
    an invalid keyword). Use :func:`judge` for a schema that may hold a hostile regex.
    """
    try:
        validator = validator_for(schema, default=Draft202012Validator)(schema, registry=_OFFLINE)
        errors = sorted(
            validator.iter_errors(value), key=lambda e: [str(p) for p in e.absolute_path]
        )
    except Exception:  # an unusable schema is schema.refs_resolvable's finding, not a verdict
        return None
    return [
        f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message[:160]}"
        for e in errors[:limit]
    ]


def _may_be_slow(schema: Any, depth: int = 0) -> bool:
    if depth > _MAX_SCAN_DEPTH:
        return True
    if isinstance(schema, dict):
        return bool(_SLOW_KEYWORDS & schema.keys()) or any(
            _may_be_slow(v, depth + 1) for v in schema.values()
        )
    if isinstance(schema, list):
        return any(_may_be_slow(v, depth + 1) for v in schema)
    return False


def _worker(connection: Connection, items: list[tuple[Any, Any]], limit: int) -> None:
    try:
        for schema, value in items:
            connection.send(problems(schema, value, limit=limit))
    finally:
        connection.close()


def judge(
    items: Sequence[tuple[Any, Any]], *, deadline_s: float = 10.0, limit: int = _MAX_PROBLEMS
) -> list[Judgement]:
    """:func:`problems` for each (schema, value); a pair not judged by the deadline gets None.

    Blocks for at most ``deadline_s``. Schemas without slow keywords are judged in this
    process; otherwise all pairs go to one worker, which is killed at the deadline.
    """
    if not any(_may_be_slow(schema) for schema, _ in items):
        return [problems(schema, value, limit=limit) for schema, value in items]
    methods = multiprocessing.get_all_start_methods()
    context = (
        multiprocessing.get_context("forkserver")
        if "forkserver" in methods
        else multiprocessing.get_context("spawn")
    )
    reader, writer = context.Pipe(duplex=False)
    process = context.Process(target=_worker, args=(writer, list(items), limit))
    results: list[Judgement] = [None] * len(items)
    started = time.monotonic()
    process.start()
    writer.close()
    try:
        for index in range(len(items)):
            remaining = deadline_s - (time.monotonic() - started)
            if remaining <= 0 or not reader.poll(remaining):
                break
            try:
                results[index] = reader.recv()
            except EOFError:
                break
    finally:
        if process.is_alive():
            process.kill()
        process.join()
        process.close()
        reader.close()
    return results
