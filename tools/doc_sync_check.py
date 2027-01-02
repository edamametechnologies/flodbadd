#!/usr/bin/env python3
"""Keep flodbadd's public documentation in sync with its code.

The Markdown files at the root of this repository (README.md, ARCHITECTURE.md,
the sensor documents, ...) are what GitHub shows for the crate. They drift
silently: nothing fails when a constant changes, a function is renamed or a
Makefile target goes away. This script makes the mechanical part of that drift
fail.

Two checks:

  stale (default; CI runs it)
      Every code reference in the documentation resolves against the tree:
        - repository paths (`src/...`, `tests/...`, `examples/...`, `tools/...`,
          `ebpf/...`, `.github/...`) exist;
        - `make <target>` names a target of the Makefile;
        - `--features a,b` and `flodbadd = { ... features = [...] }` name
          features of Cargo.toml;
        - Rust names in inline code -- `module::item`, `UPPER_SNAKE`
          constants, `CamelCase` types, `snake_case` items with an underscore
          -- occur somewhere in the sources.
      Sections whose heading marks them as history ("Changes in 2026", "Fixes
      landed", "History") are skipped: they describe code as it was.

  public (default, with stale)
      The repository is public: no document (CHANGELOG.md and history
      sections included), source file, comment, test, workflow or manifest
      carries a marker of internal material -- a false-positive register id,
      an internal signal id, a CI run id, a link or path into a private
      repository, an internal design-document reference, a dogfood or FP-lab
      reference. Generic patterns only, so this script names no internal host
      itself. A file that must name a private repository to work (a manifest,
      a workflow input) is listed in PUBLIC_EXEMPTIONS with the reason.

  changed (--changed [RANGE])
      Lists the source areas a change touched whose documents it did not
      touch (the map is DOC_MAP below). Advisory: a code change does not
      always change what a document says, so this exits 0 unless --strict.
      RANGE defaults to the working tree and the index against HEAD; pass e.g.
      `origin/main..HEAD` to review unpushed commits.

What no script can check is whether a sentence is still true. The rule that
goes with this script (edamame_rules/flodbadd/public-docs-sync.mdc) covers
that: the commit that changes behaviour updates the document that describes it.

Usage:
  tools/doc_sync_check.py                       # stale references; exit 1 on any
  tools/doc_sync_check.py --changed             # areas changed without their docs
  tools/doc_sync_check.py --changed origin/main..HEAD --strict
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The documents GitHub shows for this repository. CHANGELOG.md is history by
# definition; AGENTS.md and CLAUDE.md are generated stubs.
DOCS = sorted(
    p
    for p in list(ROOT.glob("*.md")) + [ROOT / "ebpf/l7_ebpf_program/README.md"]
    if p.exists() and p.name not in {"CHANGELOG.md", "AGENTS.md", "CLAUDE.md"}
)

# Where the code a document describes lives. A change to the left side should
# be read against the documents on the right.
DOC_MAP: list[tuple[list[str], list[str]]] = [
    (["src/l7_es.rs", "src/fim_es.rs", "src/l7_macos.rs", "src/process_args.rs"],
     ["ENDPOINTSECURITY.md"]),
    (["src/l7_etw.rs", "src/etw_*_payload.rs", "src/win_path_normalize.rs",
      "examples/etw_*.rs"],
     ["ETW.md"]),
    (["src/l7_ebpf.rs", "src/dns_ebpf.rs", "src/fim_fanotify.rs", "ebpf/**",
      "build.rs"],
     ["EBPF.md", "ebpf/l7_ebpf_program/README.md"]),
    (["src/credential_opens.rs", "src/process_events.rs", "src/store_writers.rs"],
     ["ARCHITECTURE.md", "ENDPOINTSECURITY.md", "EBPF.md", "ETW.md"]),
    (["src/fim.rs", "src/fim_events.rs", "src/fim_attribution.rs",
      "src/fim_delivery.rs", "src/sensitive_paths.rs", "src/temp_paths.rs",
      "src/own_checks.rs"],
     ["ARCHITECTURE.md"]),
    (["src/l7.rs", "src/l7_endpoints.rs", "src/l7_trait.rs", "src/open_files.rs"],
     ["L7.md"]),
    (["src/analyzer.rs"], ["ANALYZER.md", "README.md"]),
    (["src/whitelists.rs", "src/dns_patterns.rs", "src/blacklists.rs"],
     ["WHITELISTS.md", "CDN.md"]),
    (["src/profiles.rs", "src/device_info.rs"], ["PROFILES.md"]),
    (["src/capture.rs", "src/capture_start.rs", "src/capture_end.rs",
      "src/sessions.rs", "src/session_cursor.rs", "src/packets.rs", "src/dns.rs",
      "src/resolver.rs", "src/sni.rs", "src/lib.rs"],
     ["ARCHITECTURE.md", "README.md"]),
    (["Cargo.toml"], ["README.md", "ARCHITECTURE.md"]),
    (["Makefile", ".github/workflows/*.yml", "tests/*.rs"],
     ["README.md", "EBPF.md", "ENDPOINTSECURITY.md", "ETW.md", "L7.md"]),
]

SOURCE_GLOBS = [
    "src/**/*.rs", "examples/**/*.rs", "tests/**/*.rs", "ebpf/*/src/*.rs",
    "ebpf/*/src/*.c", "ebpf/*/build.rs", "ebpf/*/Makefile", "ebpf/*/Cargo.toml",
    "build.rs", "Cargo.toml", "Makefile",
    ".github/workflows/*.yml", "tools/*", "*.sh",
]


HISTORY_HEADING = re.compile(r"(?i)\b(changes in|fixes landed|history)\b")

# Names the documents legitimately cite that are not this crate's code: OS and
# framework symbols, other crates, other repositories. Each entry says why.
# Never add a name here to silence a reference to code that was renamed or
# removed: fix the document.
EXTERNAL_NAMES: dict[str, str] = {
    "GetExtendedTcpTable": "Windows API, called through the netstat2 crate",
    "GetExtendedUdpTable": "Windows API, called through the netstat2 crate",
    "NtQueryInformationProcess": "Windows API",
    "AuditToken": "endpoint-sec crate type",
    "sock_addr": "kernel BPF context type (struct bpf_sock_addr)",
    "DAC_READ_SEARCH": "Docker cap_add spelling of CAP_DAC_READ_SEARCH",
    "SmartTV": "device type value of the published profiles data",
    "EDAMAME_BUSINESS_RULES_CMD": "environment variable the application reads (edamame_core's business-rules check)",
}

# Families of external names, by pattern.
EXTERNAL_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"^NOTIFY_[A-Z_]+$"), "Endpoint Security event type (ES_EVENT_TYPE_NOTIFY_*)"),
    (re.compile(r"^EVENT_TRACE_FLAG_[A-Z_]+$"), "ETW kernel-logger flag"),
    (re.compile(r"^CAP_[A-Z_]+$"), "Linux capability"),
    (re.compile(r"^CONFIG_[A-Z0-9_]+$"), "Linux kernel build option"),
]

# Repository paths the documents cite that belong to another repository.
EXTERNAL_PATHS: dict[str, str] = {
    "tests/security/run_lineage_gate.py": "edamame_posture's security gate",
}

IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
UPPER_SNAKE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
CAMEL = re.compile(r"^[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+$")
SNAKE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$")
RUST_PATH = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)+[A-Za-z_][A-Za-z0-9_]*$")
FOREIGN_ROOTS = {"std", "core", "alloc", "tokio", "serde", "serde_json", "chrono",
                 "aya", "nix", "libc", "windows", "sysinfo", "notify", "netstat2",
                 "endpoint_sec", "dashmap", "undeadlock", "arc_swap", "once_cell",
                 "edamame_core", "edamame_foundation", "edamame_posture",
                 "threatmodels_rs", "anyhow", "pcap", "Instant", "Duration"}


def source_tokens() -> set[str]:
    tokens: set[str] = set()
    for pattern in SOURCE_GLOBS:
        for path in ROOT.glob(pattern):
            if not path.is_file() or "target" in path.parts:
                continue
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            tokens.update(IDENT.findall(text))
    return tokens


def makefile_targets() -> set[str]:
    text = (ROOT / "Makefile").read_text()
    return set(re.findall(r"^([A-Za-z0-9_.-]+):", text, re.M))


def cargo_features() -> set[str]:
    text = (ROOT / "Cargo.toml").read_text()
    section = re.search(r"^\[features\]\n(.*?)(?=^\[)", text, re.M | re.S)
    names = set(re.findall(r"^([A-Za-z0-9_-]+)\s*=", section.group(1), re.M)) if section else set()
    # An optional dependency is a feature of its own unless only `dep:` names it.
    names.update(re.findall(r"^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*optional\s*=\s*true", text, re.M))
    return names


def doc_lines(path: Path):
    """Yield (line_number, line, in_fence) outside history sections."""
    skip_level = None
    in_fence = False
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        heading = None if in_fence else re.match(r"^(#+)\s+(.*)", line)
        if heading:
            level = len(heading.group(1))
            if skip_level is not None and level <= skip_level:
                skip_level = None
            if skip_level is None and HISTORY_HEADING.search(heading.group(2)):
                skip_level = level
            continue
        if skip_level is None:
            yield number, line, in_fence


def inline_spans(line: str) -> list[str]:
    return re.findall(r"`([^`]+)`", line)


def is_external(name: str) -> bool:
    return name in EXTERNAL_NAMES or any(p.match(name) for p, _ in EXTERNAL_PATTERNS)


def check_name(span: str, tokens: set[str]) -> str | None:
    """The name in `span` that the sources do not contain, if any."""
    name = span.strip()
    name = re.sub(r"\(.*$", "", name)          # foo(bar) -> foo
    name = re.sub(r"[!?.,;:]+$", "", name)
    name = name.lstrip("&*").strip()
    if not name or " " in name or is_external(name):
        return None
    if RUST_PATH.match(name):
        segments = name.split("::")
        if segments[0] in {"crate", "self", "super"}:
            segments = segments[1:]
        if segments and segments[0] in FOREIGN_ROOTS:
            return None
        for segment in segments:
            if segment not in tokens and not is_external(segment):
                return segment
        return None
    if UPPER_SNAKE.match(name) or CAMEL.match(name) or SNAKE.match(name):
        return None if name in tokens else name
    return None


def check_stale() -> list[str]:
    tokens = source_tokens()
    targets = makefile_targets()
    features = cargo_features()
    problems: list[str] = []
    for doc in DOCS:
        rel = doc.relative_to(ROOT)
        for number, line, in_fence in doc_lines(doc):
            where = f"{rel}:{number}"
            # Only code is checked: a fenced line, or the inline code spans.
            code = line if in_fence else " ".join(inline_spans(line))
            for match in re.finditer(r"(?<![\w/.~-])((?:\.github|src|tests|examples|tools|ebpf)/[\w./-]*\w)", code):
                path = match.group(1)
                if any(c in path for c in "*<>{") or path in EXTERNAL_PATHS:
                    continue
                # A path in a nested README may be relative to its directory.
                if not (ROOT / path).exists() and not (doc.parent / path).exists():
                    problems.append(f"{where}: path `{path}` does not exist")
            for match in re.finditer(r"\bmake\s+([A-Za-z0-9_.-]+)", code):
                target = match.group(1)
                if target.startswith("-") or re.search(r"edamame_\w+", line):
                    continue
                if target not in targets:
                    problems.append(f"{where}: `make {target}` is not a Makefile target")
            feature_lists = re.findall(r"--features[ =]([A-Za-z0-9_,-]+)", code)
            if re.match(r"\s*flodbadd\s*=\s*\{", line):
                feature_lists += [",".join(re.findall(r'"([^"]+)"', m))
                                  for m in re.findall(r"features\s*=\s*\[([^\]]*)\]", line)]
            for feature_list in feature_lists:
                for feature in filter(None, feature_list.split(",")):
                    if feature not in features:
                        problems.append(f"{where}: feature `{feature}` is not in Cargo.toml")
            if in_fence:
                continue
            for span in inline_spans(line):
                missing = check_name(span, tokens)
                if missing:
                    problems.append(f"{where}: `{missing}` does not occur in the sources")
    return problems


# Markers of internal material that no file of this repository may carry. Each
# pattern is generic on purpose: listing internal hostnames here would publish
# them.
PRIVATE_LINK = "a link into a private repository"
PRIVATE_PATH = "a path into a private repository"
PUBLIC_MARKERS = [
    (re.compile(r"\bFP-[A-Z]+-\d+\b"), "a false-positive register id"),
    (re.compile(r"\bBS-\d+\b"), "an internal signal id"),
    (re.compile(r"(?i)\bruns?\b[^\n]{0,24}?\b\d{9,}\b|/actions/runs/\d+"), "a CI run id"),
    (re.compile(r"\.\./edamame_(?:core|app)\b|edamametechnologies/edamame_(?:core|app)\b"),
     PRIVATE_LINK),
    (re.compile(r"\bedamame_(?:core|app)/(?:docs|src|tools|\.github)/|\bdocs/ai-security/"),
     PRIVATE_PATH),
    (re.compile(r"\bFLODBADD\d+\b"), "an internal design-document reference"),
    (re.compile(r"(?i)\bdogfood|\bFP[ -]lab\b"), "an internal operations reference"),
]

# The sources, tests, workflows and manifests the public check reads, besides
# the documents. The generated data snapshots (`src/*_db.rs`) carry third-party
# registry text and are skipped.
PUBLIC_SOURCE_GLOBS = SOURCE_GLOBS + ["deny.toml", "ebpf/*/src/*.h", "tests/**/*.json"]

# Files that must name a private repository to work, by (file, marker). Never
# add an entry for prose: rewrite it.
PUBLIC_EXEMPTIONS: dict[tuple[str, str], str] = {
    ("deny.toml", PRIVATE_LINK):
        "cargo-deny's allow-git list names every EDAMAME git source the graph may fetch",
    (".github/workflows/audit.yml", PRIVATE_LINK):
        "the setup step waits until the runner can read a private repository with "
        "the token cargo-deny then fetches with",
    ("tools/cfg_fallback_check.py", PRIVATE_PATH):
        "kept identical across three repositories; its baseline keys files of the "
        "sibling repositories it scans when they are checked out",
}


def public_files() -> list[Path]:
    files = set(DOCS) | {ROOT / "CHANGELOG.md"}
    for pattern in PUBLIC_SOURCE_GLOBS:
        for path in ROOT.glob(pattern):
            if (not path.is_file() or "target" in path.parts
                    or path.name.endswith("_db.rs") or path == Path(__file__).resolve()):
                continue
            files.add(path)
    return sorted(p for p in files if p.exists())


def check_public() -> tuple[list[str], int]:
    problems: list[str] = []
    files = public_files()
    for path in files:
        rel = path.relative_to(ROOT)
        text = path.read_text(errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            for pattern, what in PUBLIC_MARKERS:
                match = pattern.search(line)
                if match and (str(rel), what) not in PUBLIC_EXEMPTIONS:
                    problems.append(f"{rel}:{number}: {what} (`{match.group(0)}`)")
    return problems, len(files)


def changed_files(rng: str | None) -> list[str]:
    if rng:
        cmd = ["git", "diff", "--name-only", rng]
    else:
        cmd = ["git", "diff", "--name-only", "HEAD"]
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line]


def matches(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern)


def check_changed(rng: str | None) -> list[str]:
    files = changed_files(rng)
    changed_docs = {f for f in files if f.endswith(".md")}
    notes: list[str] = []
    for sources, docs in DOC_MAP:
        touched = sorted({f for f in files if any(matches(f, s) for s in sources)})
        if touched and not changed_docs.intersection(docs):
            notes.append(f"{', '.join(touched)} changed; none of {', '.join(docs)} did")
    return notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--changed", nargs="?", const="", metavar="RANGE",
                        help="list source areas changed without their documents")
    parser.add_argument("--strict", action="store_true",
                        help="with --changed: exit 1 when an area changed without its documents")
    args = parser.parse_args()

    if args.changed is not None:
        notes = check_changed(args.changed or None)
        for note in notes:
            print(f"doc-sync: {note}")
        if not notes:
            print("doc-sync: every changed source area has its documents in the change")
        return 1 if notes and args.strict else 0

    problems = check_stale()
    exposures, scanned = check_public()
    for problem in problems + exposures:
        print(problem)
    if problems:
        print(f"\ndoc-sync: {len(problems)} stale reference(s) in the documentation. Fix the document, "
              "or, for a name that is not this crate's code, add it to EXTERNAL_NAMES / "
              "EXTERNAL_PATHS in tools/doc_sync_check.py with the reason.", file=sys.stderr)
    if exposures:
        print(f"\ndoc-sync: {len(exposures)} internal reference(s) in this public repository. Say "
              "what the code does without the internal source (public-docs-sync.mdc).",
              file=sys.stderr)
    if problems or exposures:
        return 1
    print(f"doc-sync: {len(DOCS)} documents, no stale reference; "
          f"{scanned} files, no internal reference")
    return 0


if __name__ == "__main__":
    sys.exit(main())
