"""Leaf utility layer of the ``iam`` package.

``iam.core`` holds the single clock, the AES-256-GCM envelope and hashing helpers, the
authoritative error-code set and the one error envelope, signing-key custody and rotation,
JSON structured logging with the request identifier, and the Redis sliding-window
rate limiter. It is the one folder in ``iam`` that imports nothing else from the package
except ``iam.config``, so every other folder may depend on it without a cycle. This package
exports no names: consumers import the module they need by full path, as in
``from iam.core.crypto import encrypt``.
"""

__all__: list[str] = []
