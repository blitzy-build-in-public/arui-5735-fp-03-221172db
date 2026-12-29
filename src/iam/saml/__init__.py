"""SAML 2.0 federation: the tenant Identity Provider and the tenant Service Provider.

This package is the SAML 2.0 Identity Provider for relying parties a tenant registers and the
SAML 2.0 Service Provider for upstream identity providers a tenant configures. Both halves
share one trust layer (`trust.py`), one assertion layer (`security.py`), one key custody service
(`iam.core.keys`, purpose `saml`) and one login pipeline (`iam.auth.service`); plan §0.4.2, §0.7.5.
"""
