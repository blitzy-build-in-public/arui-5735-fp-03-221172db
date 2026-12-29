"""Data access and tenancy: async engine, session factory and tenant context.

Holds the SQLAlchemy 2.1.10 async engine and session factory over asyncpg, the declarative
base that Alembic uses as ``target_metadata``, and the tenant-scoped transaction that sets
``app.tenant_id`` and calls the five tenant resolvers.
"""

__all__: list[str] = []
