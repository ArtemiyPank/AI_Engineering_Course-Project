"""End-to-end tests of the Vulnerability Analyzer Platform.

The tests in this package validate the **entire** microservice chain of
the platform:

    collector (OSV) -> enrichment (NVD/GHSA/KEV/ExploitDB) -> priority
    (rule + claude) -> exposure (Trivy) -> REST API gateway

External HTTP is mocked via ``respx`` and ``AsyncMock`` sources; Postgres
and Redis are brought up as real services via :mod:`testcontainers`. The
Docker daemon is required; without it the tests skip silently.
"""
