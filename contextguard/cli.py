"""Command-line interface for ContextGuard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .budget import analyze_budget
from .config import ContextGuardConfig, load_config
from .graph import GraphAnalyzer
from .opsec import scan_directory, scan_git_push, scan_git_staged
from .refs import verify_refs


PRE_COMMIT_HOOK = """#!/usr/bin/env sh
# Installed by ContextGuard
set -e
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
ROOT="$(git rev-parse --show-toplevel)"
if command -v contextguard >/dev/null 2>&1; then
  exec contextguard opsec --staged --path "$ROOT"
fi
exec python3 -m contextguard opsec --staged --path "$ROOT"
"""

PRE_PUSH_HOOK = """#!/usr/bin/env sh
# Installed by ContextGuard
set -e
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
ROOT="$(git rev-parse --show-toplevel)"
if command -v contextguard >/dev/null 2>&1; then
  exec contextguard opsec --push --path "$ROOT"
fi
exec python3 -m contextguard opsec --push --path "$ROOT"
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="contextguard",
        description="Zero-dependency linter for AI context repos, Markdown graphs, token budgets, and OPSEC.",
    )
    parser.add_argument("--version", action="version", version=f"contextguard {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_text in (
        ("check", "Run all checks (graph, budget, refs, opsec)"),
        ("graph", "Lint Markdown/WikiLinks, canvases, orphans, and frontmatter"),
        ("budget", "Audit CLAUDE.md/AGENTS.md/SKILL.md context footprint & staleness"),
        ("refs", "Verify repo-relative paths referenced inside instruction files"),
    ):
        p = sub.add_parser(cmd_name, help=help_text)
        p.add_argument("--path", default=".", help="Repository or vault root path")
        p.add_argument("--config", default=None, help="Optional path to .contextguard.json")
        p.add_argument("--strict", action="store_true", help="Fail on orphans/unindexed/budget warnings")
        p.add_argument("--json", action="store_true", help="Output machine-readable JSON")
        if cmd_name in ("check", "refs"):
            p.add_argument("--fix", action="store_true", help="Auto-fix unambiguous dead repo-relative references")

    p_opsec = sub.add_parser("opsec", help="Scan for secrets, private keys, IPv4 addresses, and emails")
    p_opsec.add_argument("--path", default=".", help="Repository or vault root path")
    p_opsec.add_argument("--config", default=None, help="Optional path to .contextguard.json")
    p_opsec.add_argument("--staged", action="store_true", help="Scan only staged git diff")
    p_opsec.add_argument("--push", action="store_true", help="Scan outgoing git push refs from stdin")
    p_opsec.add_argument("--tracked", action="store_true", help="Scan only git-tracked files")
    p_opsec.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_init = sub.add_parser("init", help="Create a starter .contextguard.json config file")
    p_init.add_argument("--path", default=".", help="Repository root path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config")

    p_hooks = sub.add_parser("install-hooks", help="Install git pre-commit and pre-push OPSEC hooks")
    p_hooks.add_argument("--path", default=".", help="Git repository root path")

    return parser


def _print_text_summary(results: dict) -> None:
    if "graph" in results:
        g = results["graph"]
        print(
            f"[graph] notes={g['notes_count']} resources={g['resources_count']} "
            f"broken={len(g['broken_links'])} orphans={len(g['orphans'])} "
            f"unindexed={len(g['unindexed'])} schema_errors={len(g['schema_errors'])} "
            f"traversal={len(g['traversal_errors'])}"
        )
        for item in g["broken_links"][:10]:
            print(f"  - BROKEN {item['type']} at {item['source']}:{item['line']} -> {item['raw']}")
        for item in g["traversal_errors"][:10]:
            print(f"  - TRAVERSAL {item}")
        for item in g["schema_errors"][:10]:
            print(f"  - SCHEMA {item}")

    if "budget" in results:
        b = results["budget"]
        print(
            f"[budget] files={len(b['files'])} always_loaded_tokens~={b['total_always_loaded_tokens']} "
            f"on_demand_tokens~={b['total_on_demand_tokens']}"
        )
        for w in b["warnings"]:
            print(f"  - WARN {w}")
        for fstat in b["files"]:
            for w in fstat["warnings"]:
                print(f"  - WARN {fstat['rel_path']}: {w}")

    if "refs" in results:
        r = results["refs"]
        print(
            f"[refs] checked_files={r['checked_files']} checked_refs={r['checked_refs']} "
            f"fixed={r['fixed_count']} issues={len(r['issues'])}"
        )
        for issue in r["issues"][:10]:
            tag = "FIXED" if issue["fixed"] else "REF"
            sug = f" -> `{issue['suggestion']}`" if issue["suggestion"] and not issue["fixed"] else ""
            print(f"  - {tag} {issue['source']}:{issue['line']} `{issue['reference']}` ({issue['reason']}){sug}")

    if "opsec" in results:
        o = results["opsec"]
        print(f"[opsec] mode={o['mode']} findings={o['findings_count']}")
        for f in o["findings"][:15]:
            loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
            print(f"  - OPSEC {loc}: {f['message']}")


def _cmd_init(root: Path, force: bool) -> int:
    cfg_file = root.resolve() / ".contextguard.json"
    if cfg_file.exists() and not force:
        print(f"Config already exists at {cfg_file} (use --force to overwrite)", file=sys.stderr)
        return 1
    starter = {
        "index_file": "README.md",
        "required_frontmatter": [],
        "always_loaded_warn_tokens": 2500,
        "total_always_loaded_warn_tokens": 5000,
        "skill_warn_tokens": 1500,
        "stale_days": 180,
    }
    cfg_file.write_text(json.dumps(starter, indent=2) + "\n", encoding="utf-8")
    print(f"Created {cfg_file}")
    return 0


def _cmd_install_hooks(root: Path) -> int:
    hooks_dir = root.resolve() / ".git" / "hooks"
    if not hooks_dir.is_dir():
        print(f"Git hooks directory not found at {hooks_dir}", file=sys.stderr)
        return 1
    for name, script in (("pre-commit", PRE_COMMIT_HOOK), ("pre-push", PRE_PUSH_HOOK)):
        hook_path = hooks_dir / name
        hook_path.write_text(script, encoding="utf-8")
        hook_path.chmod(0o755)
        print(f"Installed {name} hook at {hook_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    root = Path(args.path)

    if args.command == "init":
        return _cmd_init(root, args.force)
    if args.command == "install-hooks":
        return _cmd_install_hooks(root)

    cfg_path = Path(args.config) if args.config else None
    cfg: ContextGuardConfig = load_config(root, cfg_path)

    results: dict = {}
    failed = False

    if args.command in ("check", "graph"):
        g_rep = GraphAnalyzer(cfg).scan()
        results["graph"] = g_rep.to_dict()
        if g_rep.has_errors(strict=args.strict):
            failed = True

    if args.command in ("check", "budget"):
        b_rep = analyze_budget(cfg)
        results["budget"] = b_rep.to_dict()
        if args.strict and b_rep.has_warnings():
            failed = True

    if args.command in ("check", "refs"):
        r_rep = verify_refs(cfg, apply_fix=getattr(args, "fix", False))
        results["refs"] = r_rep.to_dict()
        if r_rep.has_errors():
            failed = True

    if args.command in ("check", "opsec"):
        if getattr(args, "staged", False):
            o_rep = scan_git_staged(cfg)
        elif getattr(args, "push", False):
            push_lines = sys.stdin.read().splitlines() if not sys.stdin.isatty() else []
            o_rep = scan_git_push(cfg, push_lines)
        else:
            tracked = getattr(args, "tracked", False) or (cfg.root / ".git").is_dir() and args.command == "check"
            o_rep = scan_directory(cfg, tracked_only=tracked)
        results["opsec"] = o_rep.to_dict()
        if o_rep.has_errors():
            failed = True

    if getattr(args, "json", False):
        print(json.dumps(results, indent=2))
    else:
        _print_text_summary(results)

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
