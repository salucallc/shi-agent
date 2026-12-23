"""Regenerate llms-full.txt: the README, SETUP.md, AGENTS.md and CLAIMS.md, then every module's docstring."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
parts = ["# shi-agent, full context for language models\n"]
for name in ("README.md", "SETUP.md", "AGENTS.md", "CLAIMS.md"):
    parts.append(f"\n\n===== {name} =====\n\n" + (ROOT / name).read_text(encoding="utf-8"))
parts.append("\n\n===== Module docstrings =====\n")
for f in sorted((ROOT / "shi_agent").glob("*.py")):
    doc = ast.get_docstring(ast.parse(f.read_text(encoding="utf-8")))
    if doc:
        parts.append(f"\n--- shi_agent/{f.name} ---\n{doc}\n")
(ROOT / "llms-full.txt").write_text("".join(parts), encoding="utf-8", newline="\n")
print("llms-full.txt", sum(len(p) for p in parts), "chars")
