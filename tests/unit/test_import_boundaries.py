"""Module-boundary assertions: python-jose enters the package through one module only.

``src/iam/tokens/jose.py`` is the single python-jose boundary, so no other module under
``src/iam`` may import ``jose``. The reading is taken from the syntax tree rather than from the
text, so a mention of the library in a docstring or comment is not mistaken for an import.
"""

from __future__ import annotations

import ast
from pathlib import Path

SOURCE_ROOT = Path(__file__).resolve().parents[2] / "src" / "iam"
JOSE_BOUNDARY = SOURCE_ROOT / "tokens" / "jose.py"


def _imported_roots(path: Path) -> set[str]:
    """Return the top-level module name of every import statement in ``path``."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_source_tree_is_present() -> None:
    assert JOSE_BOUNDARY.is_file()
    assert list(SOURCE_ROOT.rglob("*.py"))


def test_only_tokens_jose_imports_python_jose() -> None:
    importers = sorted(
        path.relative_to(SOURCE_ROOT).as_posix()
        for path in SOURCE_ROOT.rglob("*.py")
        if "jose" in _imported_roots(path)
    )
    assert importers == ["tokens/jose.py"]


def test_tokens_jose_does_not_import_other_iam_modules() -> None:
    """The JOSE wrapper stays a leaf, so key custody can build JWK documents without a cycle."""
    assert "iam" not in _imported_roots(JOSE_BOUNDARY)
