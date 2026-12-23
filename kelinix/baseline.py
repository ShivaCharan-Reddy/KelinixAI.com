"""Stand-in for the existing prototype's one lexical DEBUG rule.

The original prototype was not supplied, so this is a reconstruction from its written
description. Swap in the real rule before drawing any conclusion from the comparison.
"""
import re

_DEBUG_LINE = re.compile(r"^\s*DEBUG\s*=\s*True\b")


def baseline_debug_lines(text: str) -> list[int]:
    return [n for n, line in enumerate(text.split("\n"), 1) if _DEBUG_LINE.search(line)]
