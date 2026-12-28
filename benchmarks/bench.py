"""Run the loopback benchmark: ``python benchmarks/bench.py [--quick] [--json]``."""

import sys

from punchy.cli import main

if __name__ == "__main__":
    sys.exit(main(["bench", *sys.argv[1:]]))
