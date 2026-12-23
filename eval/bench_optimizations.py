"""Measure the optimizations Kelinix suggests, on this computer. Open it and press Run.

Everything is made up and runs offline. No model is called. Times differ between computers.
"""
import json
import statistics
import sys
import tempfile
import time
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from kelinix_agents.prompt_optimizer import optimize, tokens  # noqa: E402


def timed(work, repeats=5):
    """Middle time of several runs, in milliseconds."""
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        work()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.median(times)


def list_lookup(size):
    items = [f"id-{n}" for n in range(size)]
    wanted = items[::2] + [f"missing-{n}" for n in range(size // 2)]

    def build_and_search():
        known = set(items)
        return sum(w in known for w in wanted)

    return timed(lambda: sum(w in items for w in wanted)), timed(build_and_search)


def repeated_read(times):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "prompt.txt"
        path.write_text("Keep answers short.\n" * 120, encoding="utf-8")

        def read():
            with open(path, encoding="utf-8") as handle:
                return handle.read()

        def kept():
            once = lru_cache(maxsize=1)(read)
            for _ in range(times):
                once()

        return timed(lambda: [read() for _ in range(times)]), timed(kept)


def history(turns, per_turn, keep):
    full = sum(per_turn * n for n in range(turns))
    recent = sum(per_turn * min(n, keep) for n in range(turns))
    return full, recent


def main():
    print("Characters below are exact. Tokens are estimated at 4 characters each.\n")
    print("Searching for as many items as the list holds: list against set, set-up included")
    for size in (10, 100, 1_000, 5_000):
        slow, fast = list_lookup(size)
        print(f"  {size:>5} items: list {slow:9.3f} ms   set {fast:7.3f} ms   {slow / fast:6.1f} times")
    slow, fast = repeated_read(1_000)
    print(f"\nReading a small prompt file 1,000 times: {slow:.1f} ms, or {fast:.2f} ms when kept. "
          f"That is {(slow - fast) / 1000:.3f} ms saved for each call.")
    order = {"id": "A-1", "customer": {"name": "Test Person", "city": "Example Town"},
             "items": [{"sku": f"S-{n}", "qty": n, "price": 9.5} for n in range(1, 11)]}
    wide, normal, tight = (len(json.dumps(order, indent=2)), len(json.dumps(order)),
                           len(json.dumps(order, separators=(",", ":"))))
    print(f"\nOne order as JSON: {wide} characters with indent=2, {normal} without "
          f"({1 - normal / wide:.0%} fewer), {tight} with no spaces at all.")
    print("\nOld messages sent again in one conversation, 500 tokens added by each call")
    for turns in (5, 20, 50):
        full, recent = history(turns, 500, 6)
        print(f"  {turns:>3} calls: {full:>8,} tokens with everything, {recent:>7,} with the last 6 calls")
    text = (Path(__file__).resolve().parent.parent / "samples" / "token_app" / "prompts"
            / "support.txt").read_text(encoding="utf-8")
    print(f"\nTidying the sample prompt: {tokens(len(text))} to "
          f"{tokens(len(optimize(text) or text))} estimated tokens")


if __name__ == "__main__":
    main()
