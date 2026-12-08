"""Unit and adversarial tests for ContextGuard."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from contextguard.cli import main
from contextguard.config import load_config
from contextguard.graph import GraphAnalyzer
from contextguard.opsec import scan_directory
from contextguard.refs import verify_refs


class ContextGuardTests(unittest.TestCase):
    def test_graph_links_canvas_and_frontmatter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".contextguard.json").write_text(
                json.dumps(
                    {
                        "index_file": "INDEX.md",
                        "required_frontmatter": ["title", "status"],
                    }
                ),
                encoding="utf-8",
            )
            (root / "INDEX.md").write_text(
                "---\ntitle: Index\nstatus: active\n---\n\n- [[guide#Setup]]\n- [[board.canvas]]\n",
                encoding="utf-8",
            )
            (root / "guide.md").write_text(
                "---\ntitle: Guide\nstatus: active\n---\n\n# Setup\nOK\n",
                encoding="utf-8",
            )
            (root / "board.canvas").write_text(
                json.dumps({"nodes": [{"type": "file", "file": "guide.md"}]}),
                encoding="utf-8",
            )

            cfg = load_config(root)
            rep = GraphAnalyzer(cfg).scan()
            self.assertFalse(rep.has_errors(strict=True), rep.to_dict())

    def test_hostile_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as tmp:
            outside_secret = Path(outer) / "outside.md"
            outside_secret.write_text("# Secret\n", encoding="utf-8")

            root = Path(tmp)
            (root / "README.md").write_text(
                "See [escape](../../outside.md) and `../outside.md`.\n",
                encoding="utf-8",
            )
            (root / "CLAUDE.md").write_text("Run `../outside.md` now.\n", encoding="utf-8")

            sym = root / "evil_link.md"
            os.symlink(outside_secret, sym)

            cfg = load_config(root)
            g_rep = GraphAnalyzer(cfg).scan()
            self.assertTrue(g_rep.traversal_errors, "Expected traversal error for ../ link")
            self.assertNotIn("evil_link.md", [p for p in g_rep.orphans], "Symlinks outside root must be skipped")

            r_rep = verify_refs(cfg)
            self.assertTrue(any("traversal" in i.reason for i in r_rep.issues))

    def test_refs_verifier_flags_dead_repo_paths_but_ignores_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "scripts" / "real.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "CLAUDE.md").write_text(
                "Use `scripts/real.py` and `https://example.com/a/b.py` and `application/json`.\n"
                "Do not call `scripts/missing.py`.\n",
                encoding="utf-8",
            )
            cfg = load_config(root)
            rep = verify_refs(cfg)
            self.assertEqual(rep.checked_refs, 2)
            self.assertEqual(len(rep.issues), 1)
            self.assertEqual(rep.issues[0].reference, "scripts/missing.py")

    def test_budget_flags_always_loaded_bloat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".contextguard.json").write_text(
                json.dumps({"always_loaded_warn_tokens": 50, "total_always_loaded_warn_tokens": 80}),
                encoding="utf-8",
            )
            (root / "CLAUDE.md").write_text("rule\n" * 80, encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = main(["budget", "--path", str(root), "--strict", "--json"])
            self.assertEqual(rc, 1)

    def test_opsec_detects_secrets_and_respects_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_sk = "sk-" + ("A1b2C3d4E5" * 3)
            fake_ip = "10.99." + "88.77"
            doc_ip = "203.0.113." + "10"
            (root / ".env.example").write_text("API_KEY=your_api_key_here\n", encoding="utf-8")
            (root / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00" + b"user" + b"@corp.internal")
            (root / "notes.md").write_text(
                f"token={fake_sk}\n"
                f"server={fake_ip}\n"
                f"doc_ip={doc_ip}\n"
                f"safe_ip={fake_ip} # opsec-ignore\n"
                "placeholder=sk-your_api_key_placeholder_1234567890\n",
                encoding="utf-8",
            )
            cfg = load_config(root)
            rep = scan_directory(cfg)
            msgs = [f.message for f in rep.findings]
            self.assertEqual(len(msgs), 2, msgs)
            self.assertTrue(any("OpenAI / Anthropic" in m for m in msgs))
            self.assertTrue(any("IPv4" in m for m in msgs))

    def test_refs_fix_only_rewrites_unambiguous_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src" / "a").mkdir(parents=True)
            (root / "src" / "b").mkdir(parents=True)
            (root / "src" / "unique_tool.py").write_text("print(1)\n", encoding="utf-8")
            (root / "src" / "a" / "dup.py").write_text("print(2)\n", encoding="utf-8")
            (root / "src" / "b" / "dup.py").write_text("print(3)\n", encoding="utf-8")
            (root / "CLAUDE.md").write_text(
                "Run `old/unique_tool.py` or `old/dup.py`.\n",
                encoding="utf-8",
            )
            cfg = load_config(root)
            (root / "CLAUDE.md").write_text(
                "Run `a/dup.py` and `missing/none.py`.\n",
                encoding="utf-8",
            )
            rep = verify_refs(cfg, apply_fix=True)
            self.assertEqual(rep.fixed_count, 1)
            self.assertIn("`src/a/dup.py`", (root / "CLAUDE.md").read_text(encoding="utf-8"))
            self.assertTrue(rep.has_errors())  # missing/none.py still unresolved

    def test_budget_detects_duplicate_headings_and_home_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_path = "/Users/" + "alice/repo/run.sh"
            (root / "CLAUDE.md").write_text(
                f"# Rules\nDo X.\n\n## Rules\nDuplicate heading.\nRun `{home_path}`\n",
                encoding="utf-8",
            )
            cfg = load_config(root)
            from contextguard.budget import analyze_budget

            rep = analyze_budget(cfg)
            self.assertEqual(len(rep.files), 1)
            warnings = rep.files[0].warnings
            self.assertTrue(any("duplicate heading" in w for w in warnings), warnings)
            self.assertTrue(any("machine-specific home path" in w for w in warnings), warnings)

    def test_install_hooks_prefers_contextguard_cli_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git" / "hooks").mkdir(parents=True)
            from contextguard.cli import main

            rc = main(["install-hooks", "--path", str(root)])
            self.assertEqual(rc, 0)
            pre_commit = (root / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
            pre_push = (root / ".git" / "hooks" / "pre-push").read_text(encoding="utf-8")
            self.assertIn("command -v contextguard", pre_commit)
            self.assertIn("--staged", pre_commit)
            self.assertIn("command -v contextguard", pre_push)
            self.assertIn("--push", pre_push)


if __name__ == "__main__":
    unittest.main()
