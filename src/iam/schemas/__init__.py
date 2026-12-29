"""Pydantic request and response models, one module per bounded area.

``auth``, ``user``, ``role``, ``oauth``, ``session``, ``saml``, ``audit`` and ``settings`` carry
the wire shapes of the JSON API and the console forms plus the two tenant policy documents. A
model validates and normalises its input and serialises its output; it holds no session, makes no
policy decision and performs no I/O — policy evaluation lives in ``iam.auth.policy`` and
``iam.auth.bruteforce``, key custody in ``iam.core.keys``. Consumers import the module they need
by full path (``from iam.schemas.auth import LoginRequest``); nothing is re-exported here.
"""

__all__: list[str] = []
