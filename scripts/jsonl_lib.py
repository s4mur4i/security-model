#!/usr/bin/env python3
"""Shared helpers for Phase 2 converters.

Each converter emits Alpaca-style records {"instruction","input","output"} to
data/processed/<source>.jsonl via ExampleWriter. Writers are atomic (temp file
+ rename) and idempotent (skip when the target exists unless FORCE=1).

Design: stdlib only. Quality rules and the normalized-text hash live here so
every converter and the merge step agree on what counts as a dup or junk.
"""
import hashlib
import json
import os
import re

MIN_OUTPUT_CHARS = 100          # drop thin outputs (README rule)
MIN_INSTRUCTION_CHARS = 12
_WS = re.compile(r"\s+")


def normalize(text):
    """Lowercase, collapse whitespace — for dup detection only (not stored)."""
    return _WS.sub(" ", (text or "").strip().lower())


def text_hash(instruction, output):
    """Stable hash of an example's instruction+output, for dedup."""
    h = hashlib.sha1()
    h.update(normalize(instruction).encode())
    h.update(b"\x00")
    h.update(normalize(output).encode())
    return h.hexdigest()


def is_quality(instruction, output):
    """True if the pair clears the minimum quality bar."""
    if not instruction or not output:
        return False
    if len(output.strip()) < MIN_OUTPUT_CHARS:
        return False
    if len(instruction.strip()) < MIN_INSTRUCTION_CHARS:
        return False
    # Mostly-non-text (binary/garbled) outputs: require enough letters.
    letters = sum(c.isalpha() for c in output)
    if letters < 0.3 * len(output):
        return False
    return True


class ExampleWriter:
    """Collect examples, filter + in-file dedup, write one JSONL atomically.

    Usage:
        w = ExampleWriter(out_path)
        if w.skip(): return          # already built, FORCE unset
        w.add(instruction, output, input="")
        w.close()                    # prints a one-line summary
    """

    def __init__(self, path, source=None):
        self.path = path
        self.source = source or os.path.splitext(os.path.basename(path))[0]
        self._f = None
        self._seen = set()
        self.kept = 0
        self.dropped_quality = 0
        self.dropped_dup = 0

    def skip(self):
        if os.environ.get("FORCE") == "1":
            return False
        if os.path.exists(self.path) and os.path.getsize(self.path) > 0:
            n = sum(1 for _ in open(self.path))
            print(f"  {self.source}: exists ({n} examples) — skip (FORCE=1 to rebuild)", flush=True)
            return True
        return False

    def _open(self):
        if self._f is None:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            self._tmp = self.path + ".tmp"
            self._f = open(self._tmp, "w")

    def add(self, instruction, output, input=""):
        instruction = (instruction or "").strip()
        output = (output or "").strip()
        if not is_quality(instruction, output):
            self.dropped_quality += 1
            return
        hh = text_hash(instruction, output)
        if hh in self._seen:
            self.dropped_dup += 1
            return
        self._seen.add(hh)
        self._open()
        json.dump({"instruction": instruction, "input": input, "output": output},
                  self._f, ensure_ascii=False)
        self._f.write("\n")
        self.kept += 1

    def close(self):
        if self._f is not None:
            self._f.close()
            os.replace(self._tmp, self.path)
        else:
            # No examples passed: write an empty file so the step is marked done.
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            open(self.path, "w").close()
        print(f"  {self.source}: kept {self.kept}  "
              f"(dropped {self.dropped_quality} low-quality, {self.dropped_dup} dup)",
              flush=True)
        return self.kept
