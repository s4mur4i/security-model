#!/usr/bin/env python3
"""Books / guides -> instruction/output JSONL (chunked by heading section).

Usage: python -I convert_books.py <books_dir> <out.jsonl>
  Markdown repos: wstg, hacktricks, PayloadsAllTheThings.
  PDF: nist-sp-800-115.pdf (needs pypdf; skipped with a warning if absent).

Each markdown file is split into sections at '#'/'##'/'###' headings; a section
with enough prose becomes one example (instruction from the heading, output from
the body). Nav/boilerplate files and tiny sections are skipped.

Env: BOOK_CHUNK_MAX (chars per section kept, default 6000),
     BOOK_MIN_SECTION (min body chars to keep a section, default 200).
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jsonl_lib import ExampleWriter  # noqa: E402

HEADING = re.compile(r"^(#{1,3})\s+(.*)$", re.MULTILINE)
SKIP_FILES = re.compile(r"(CODE_OF_CONDUCT|CONTRIBUTING|LICENSE|README|SUMMARY|"
                        r"style_guide|RELEASES|SECURITY|SUPPORT|CHANGELOG|AUTHORS|"
                        r"\.github)", re.IGNORECASE)
# Generic repo boilerplate that isn't security content.
BOILERPLATE = re.compile(r"repository contains documentation|no executable components|"
                         r"this (project|repository) is licensed|table of contents",
                         re.IGNORECASE)
# Markdown noise to strip from bodies for cleaner training text.
IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)")
BADGE = re.compile(r"^\s*\[!\[.*$", re.MULTILINE)
LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")       # [text](url) -> text
FRONTMATTER = re.compile(r"\A---\n.*?\n---\n", re.DOTALL)


def clean(body):
    body = IMG.sub("", body)
    body = BADGE.sub("", body)
    body = LINK.sub(r"\1", body)
    body = re.sub(r"\n{3,}", "\n\n", body)
    return body.strip()


def sections(text):
    """Yield (heading, body) pairs split at markdown headings."""
    text = FRONTMATTER.sub("", text)
    marks = list(HEADING.finditer(text))
    for i, m in enumerate(marks):
        heading = m.group(2).strip()
        start = m.end()
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        yield heading, text[start:end]


def convert_markdown(books_dir, w, chunk_max, min_section):
    for repo in ("wstg", "hacktricks", "PayloadsAllTheThings"):
        root = os.path.join(books_dir, repo)
        for path in glob.glob(os.path.join(root, "**", "*.md"), recursive=True):
            if SKIP_FILES.search(path):
                continue
            try:
                text = open(path, errors="ignore").read()
            except OSError:
                continue
            for heading, body in sections(text):
                body = clean(body)
                if len(body) < min_section or not heading:
                    continue
                # Skip heading-only link menus (mostly bullet lines).
                if body.count("\n- ") > 8 and len(body) < 600:
                    continue
                if BOILERPLATE.search(body):
                    continue
                w.add(f"In the context of {repo} security testing, explain: {heading}",
                      body[:chunk_max])


def convert_pdf(books_dir, w, chunk_max, min_section):
    pdf = os.path.join(books_dir, "nist-sp-800-115.pdf")
    if not os.path.exists(pdf):
        return
    try:
        from pypdf import PdfReader
    except ImportError:
        print("  books: pypdf not installed — skipping NIST PDF "
              "(pip install pypdf)", flush=True)
        return
    reader = PdfReader(pdf)
    # Concatenate pages, then window into ~chunk_max blocks on paragraph breaks.
    full = "\n".join((p.extract_text() or "") for p in reader.pages)
    full = re.sub(r"\n{3,}", "\n\n", full).strip()
    paras, buf = [], ""
    for para in full.split("\n\n"):
        if len(buf) + len(para) > chunk_max and len(buf) >= min_section:
            paras.append(buf.strip())
            buf = ""
        buf += para + "\n\n"
    if len(buf.strip()) >= min_section:
        paras.append(buf.strip())
    for i, chunk in enumerate(paras, 1):
        w.add(f"Summarize this section of NIST SP 800-115 (Technical Guide to "
              f"Information Security Testing), part {i}.", chunk)


def main():
    books_dir, out = sys.argv[1], sys.argv[2]
    chunk_max = int(os.environ.get("BOOK_CHUNK_MAX", "6000"))
    min_section = int(os.environ.get("BOOK_MIN_SECTION", "200"))
    w = ExampleWriter(out, "books")
    if w.skip():
        return
    convert_markdown(books_dir, w, chunk_max, min_section)
    convert_pdf(books_dir, w, chunk_max, min_section)
    w.close()


if __name__ == "__main__":
    main()
