"""Every package marker of ``iam`` imports cleanly and re-exports nothing.

The markers exist so each package is importable by its full module path and so a marker never
pulls a framework, driver or key material into a leaf import. Importing them here also keeps
each marker in the measured source tree.
"""

from __future__ import annotations

import importlib

import pytest

PACKAGE_NAMES: tuple[str, ...] = (
    "iam",
    "iam.admin",
    "iam.api",
    "iam.audit",
    "iam.auth",
    "iam.core",
    "iam.db",
    "iam.oauth",
    "iam.rbac",
    "iam.saml",
    "iam.schemas",
    "iam.tokens",
)


@pytest.mark.parametrize("name", PACKAGE_NAMES)
def test_package_marker_imports_and_documents_its_package(name: str) -> None:
    module = importlib.import_module(name)
    assert isinstance(module.__doc__, str)
    assert module.__doc__.strip()


@pytest.mark.parametrize("name", PACKAGE_NAMES)
def test_package_marker_reexports_no_names(name: str) -> None:
    module = importlib.import_module(name)
    assert list(getattr(module, "__all__", [])) == []
