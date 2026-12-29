"""Administration console: tenant administrator screens served as HTML.

The server-rendered console under ``/admin``, served by the same FastAPI application as the API
and authenticated by the same ``__Host-iam_session`` cookie the browser sign-in issues, so one
authentication pipeline covers both surfaces. Eleven routes: the dashboard at ``/admin``,
``/admin/users`` with ``/admin/users/new`` and ``/admin/users/{user_id}``, ``/admin/roles`` with
``/admin/roles/new`` and ``/admin/roles/{role_id}``, ``/admin/sso/sp-clients``,
``/admin/sso/idp-providers``, ``/admin/audit`` and ``/admin/settings``. The sibling modules
``routes``, ``forms`` and ``session`` are imported by module path, so importing this package
loads no framework or application module.
"""

__all__: list[str] = []
