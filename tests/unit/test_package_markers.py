"""Every package marker of ``iam`` imports cleanly, and only ``iam.schemas`` re-exports names.

The markers exist so each package is importable by its full module path and so a marker never
pulls a framework, driver or key material into a leaf import. ``iam.schemas`` is the one
deliberate exception: its marker is the single import point for the request and response
models, so it carries the re-export list while every other marker exports nothing. Importing
them here also keeps each marker in the measured source tree.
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

#: The one marker whose package is an import surface rather than a bare package marker.
REEXPORTING_PACKAGE_NAMES: tuple[str, ...] = ("iam.schemas",)

NO_REEXPORT_PACKAGE_NAMES: tuple[str, ...] = tuple(
    name for name in PACKAGE_NAMES if name not in REEXPORTING_PACKAGE_NAMES
)

#: The sibling modules whose public names ``iam.schemas`` gathers.
SCHEMA_SOURCE_MODULES: tuple[str, ...] = (
    "iam.schemas.audit",
    "iam.schemas.auth",
    "iam.schemas.oauth",
    "iam.schemas.role",
    "iam.schemas.saml",
    "iam.schemas.session",
    "iam.schemas.settings",
    "iam.schemas.user",
)


@pytest.mark.parametrize("name", PACKAGE_NAMES)
def test_package_marker_imports_and_documents_its_package(name: str) -> None:
    module = importlib.import_module(name)
    assert isinstance(module.__doc__, str)
    assert module.__doc__.strip()


@pytest.mark.parametrize("name", NO_REEXPORT_PACKAGE_NAMES)
def test_package_marker_reexports_no_names(name: str) -> None:
    module = importlib.import_module(name)
    assert list(getattr(module, "__all__", [])) == []


@pytest.mark.parametrize("name", REEXPORTING_PACKAGE_NAMES)
def test_reexporting_marker_lists_unique_resolvable_names(name: str) -> None:
    module = importlib.import_module(name)
    exported = list(module.__all__)
    assert exported
    assert len(set(exported)) == len(exported)
    assert [item for item in exported if not hasattr(module, item)] == []


@pytest.mark.parametrize("name", REEXPORTING_PACKAGE_NAMES)
def test_reexporting_marker_re_exports_only_its_sibling_modules(name: str) -> None:
    module = importlib.import_module(name)
    siblings = [importlib.import_module(source) for source in SCHEMA_SOURCE_MODULES]
    exported = list(module.__all__)

    foreign = [
        item
        for item in exported
        if not any(getattr(sibling, item, None) is getattr(module, item) for sibling in siblings)
    ]
    assert foreign == []

    for source, sibling in zip(SCHEMA_SOURCE_MODULES, siblings, strict=True):
        contributed = [item for item in sibling.__all__ if item in exported]
        assert contributed, f"{name} re-exports none of {source}'s public names"
