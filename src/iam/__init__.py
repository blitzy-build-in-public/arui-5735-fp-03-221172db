"""The multi-tenant identity and access management portal.

The application package: ``iam.main`` builds the FastAPI application and ``iam.config`` holds the
typed settings, with one subpackage per bounded area — ``iam.core``, ``iam.db``, ``iam.models``,
``iam.schemas``, ``iam.auth``, ``iam.tokens``, ``iam.oauth``, ``iam.saml``, ``iam.rbac``,
``iam.audit``, ``iam.mail``, ``iam.api`` and ``iam.admin``. Subpackages are imported by their
module path (``from iam.core.crypto import encrypt``); nothing is re-exported here, so importing
``iam`` loads no framework, driver or key material.
"""

__all__: list[str] = []
