"""Tenant-scoped role-based access control for the IAM portal.

This package delivers the fixed twelve-name permission catalogue, the four seeded system
roles, role CRUD, the single-parent role hierarchy with cycle rejection, effective-permission
resolution as the union along the ancestor chain, and the FastAPI ``require_permission``
dependency, as the Agent Action Plan specifies in sections 0.6.1 row 14, 0.7.9, 0.8.3 and
the 0.11 package tree. Its sibling modules are ``permissions`` (the catalogue), ``service``
(role and hierarchy logic, permission resolution) and ``deps`` (the route guard). This
marker re-exports nothing on purpose, so ``permissions`` stays importable without pulling
SQLAlchemy and ``deps`` without pulling the audit service; import the sibling modules by
their module path.
"""

__all__: list[str] = []
