"""JSON HTTP surface: shared request dependencies and the versioned routers.

``iam.api.deps`` carries the shared request dependencies and ``iam.api.v1`` the ten routers
mounted at ``/api/v1``, including the two unauthenticated health endpoints. Routers
translate HTTP into a service call and never touch an ORM model, a Redis key or a SQL
statement. Consumers import submodules by module path; nothing is re-exported here.
"""
