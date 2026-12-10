"""Shard the nightly self-validation run and merge the shard reports.

python scripts/selfval_shards.py bugs --transport http --part 2 --parts 3
python scripts/selfval_shards.py merge --seeds 1,2,3 --out selfval-out shard-*/
"""

import argparse
import sys
from pathlib import Path

from probe.selfval.expected import load_expected
from probe.selfval.shards import merge, shard_bugs

EXPECTED = Path("tests/selfval/expected.yaml")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected", type=Path, default=EXPECTED)
    sub = parser.add_subparsers(dest="command", required=True)
    bugs = sub.add_parser("bugs", help="print the comma-separated bug ids of one shard")
    bugs.add_argument("--transport", choices=["stdio", "http"], required=True)
    bugs.add_argument("--part", type=int, required=True)
    bugs.add_argument("--parts", type=int, required=True)
    joined = sub.add_parser("merge", help="judge all shard reports against the full plan")
    joined.add_argument("--seeds", default="1,2,3")
    joined.add_argument("--out", type=Path, required=True)
    joined.add_argument("shards", type=Path, nargs="+")
    args = parser.parse_args(argv)

    expected = load_expected(args.expected)
    if args.command == "bugs":
        print(",".join(shard_bugs(expected, args.transport, args.part, args.parts)))
        return 0
    seeds = [int(s) for s in args.seeds.split(",") if s.strip()]
    summary, where = merge(expected, args.shards, seeds, args.out)
    print((where / "report.md").read_text())
    return 0 if summary.passed else 1


if __name__ == "__main__":
    sys.exit(main())
