"""Tamper-evident audit trail: one hash-chained event log per tenant.

``iam.audit.service.append_event`` appends an entry inside the calling transaction, extending the
tenant's chain, so an audited change cannot commit without its record. ``iam.audit.verify``
recomputes that chain from the stored rows and reports the first entry that does not match.

Import nothing here: callers import ``iam.audit.service`` or ``iam.audit.verify`` by module path,
so importing this package never pulls SQLAlchemy, asyncpg or redis-py in.
"""

__all__: list[str] = []
