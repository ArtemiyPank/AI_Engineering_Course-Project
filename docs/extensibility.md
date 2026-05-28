# Extensibility

The platform is designed to allow adding new modules without touching the
core. Below are three typical extension scenarios: a new enrichment source,
a new priority provider, and a new DB migration.

## Adding a new enrichment source

`EnrichmentSource` is a `Protocol` in `libs/common/enrichment/sources.py`:

```python
from typing import Protocol, runtime_checkable

@runtime_checkable
class EnrichmentSource(Protocol):
    name: str

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        ...
```

`SourceResult` is a normalized DTO (`source`, `raw`, optional `cvss`,
`kev`, `exploits`). `EnrichmentContext` carries the vulnerability id and
its aliases; it provides helper methods `first_cve()` / `first_ghsa()`.

### 1. Implement the class

```python
# libs/common/enrichment/sources.py (or a separate plugin module)

class MySource:
    """Thin adapter over a client for the new source."""

    name = "my_source"

    def __init__(self, client: MyClient) -> None:
        self._client = client

    async def fetch(self, ctx: EnrichmentContext) -> SourceResult | None:
        # Pick a suitable id (CVE, GHSA, or your own format)
        cve_id = ctx.first_cve()
        if cve_id is None:
            return None  # the source does not apply to this vulnerability

        item = await self._client.lookup(cve_id)
        if item is None:
            return None  # the external API responded "not found"

        return SourceResult(
            source=self.name,
            raw=item.model_dump(mode="json"),
            # optional: cvss=[...], kev=KevData(...), exploits=[...]
        )
```

### 2. Register it in the default bundle

In `libs/common/enrichment/sources.py::register_default_sources` add a new
field to `SourceClients` and a conditional registration:

```python
@dataclass(slots=True)
class SourceClients:
    nvd: NVDClient | None = None
    ghsa: GHSAClient | None = None
    kev: KEVClient | None = None
    exploitdb: ExploitDBClient | None = None
    my_source: MyClient | None = None   # ← added

def register_default_sources(clients: SourceClients) -> list[EnrichmentSource]:
    sources: list[EnrichmentSource] = []
    ...
    if clients.my_source is not None:
        sources.append(MySource(clients.my_source))
    return sources
```

### 3. Wire up the client in the worker

In `services/worker/main.py::startup` create the client and put it into the
bundle:

```python
my_client = MyClient(api_key=settings.my_source_api_key)
ctx["my_source_client"] = my_client

ctx["enrichment_sources"] = register_default_sources(
    SourceClients(
        nvd=nvd_client,
        ghsa=ghsa_client,
        kev=kev_client,
        exploitdb=exploitdb_client,
        my_source=my_client,                 # ← added
    )
)
```

Don't forget to close the client in `shutdown` (it will be picked up by the
common loop if you use a naming convention like `*_client`).

### 4. Tests

Add a unit test for the source itself (mock the client with `respx` — the
pattern is already used for existing sources; see `tests/`).

## Adding a new PriorityProvider

`PriorityProvider` is an abstract class in `libs/common/priority/base.py`:

```python
class PriorityProvider(abc.ABC):
    name: ClassVar[str]

    @classmethod
    def from_settings(cls, settings: Settings) -> PriorityProvider:
        return cls()

    @abc.abstractmethod
    async def score(self, ctx: PriorityContext) -> PriorityResult:
        ...
```

### 1. Implement the class

```python
# libs/common/priority/my_provider.py
from typing import ClassVar
from libs.common.priority.base import (
    PriorityContext, PriorityProvider, PriorityResult,
)

class MyPriorityProvider(PriorityProvider):
    """My custom prioritization provider."""

    name: ClassVar[str] = "my_provider"

    def __init__(self, threshold: float) -> None:
        self._threshold = threshold

    @classmethod
    def from_settings(cls, settings) -> "MyPriorityProvider":
        # Pulls parameters from the global Settings — this simplifies
        # instantiation via the registry without exposing the details.
        return cls(threshold=getattr(settings, "my_threshold", 7.0))

    async def score(self, ctx: PriorityContext) -> PriorityResult:
        base = max((c.base_score for c in ctx.cvss_scores), default=5.0)
        return PriorityResult(
            score=round(base, 2),
            factors={"base_cvss": base, "threshold": self._threshold},
            reasoning=f"my logic, base={base}",
        )
```

### 2. Register it in `libs/common/priority/__init__.py`

```python
from libs.common.priority.my_provider import MyPriorityProvider

register(RulePriorityProvider)
register(ClaudePriorityProvider)
register(MyPriorityProvider)               # ← added
```

Registration stores the *type*; the instance is created via `from_settings`
only on `get_provider("my_provider")`. This lets you import the package in
environments that, for instance, lack API keys for a specific provider.

### 3. Use it

* Run it manually: `POST /v1/score/{vuln_id}?provider=my_provider`
  (the `provider` value is validated at the FastAPI layer — add the new
  name to the `Literal[...]` in `routers/score.py` and
  `routers/vulnerabilities.py`).
* Set it as default: `PRIORITY_PROVIDER=my_provider` in `.env` (you also
  need to add the value to the `PriorityProvider = Literal[...]` in
  `libs/common/config.py`).

### 4. Tests

Add a unit test for the determinism of the scoring and an integration test
through `services.worker.main.score_vuln`. Use `RulePriorityProvider` as a
template.

## Adding an Alembic migration

Standard Alembic flow, nothing exotic.

```bash
# 1. Create a new revision file
alembic revision -m "add my_table"
# → migrations/versions/0005_add_my_table.py

# 2. Fill in upgrade() / downgrade() (by hand; autogenerate is intentionally
#    not used in this repository — migrations are written explicitly).

# 3. Apply locally
alembic upgrade head

# 4. Check the downgrade
alembic downgrade -1
alembic upgrade head
```

Template revision file (see existing `0001…0004` for examples):

```python
"""<descriptive title>

Revision ID: 0005_add_my_table
Revises: 0004_projects_exposure
Create Date: 2026-05-27
"""
from __future__ import annotations
from collections.abc import Sequence
import sqlalchemy as sa
from alembic import op

revision: str = "0005_add_my_table"
down_revision: str | Sequence[str] | None = "0004_projects_exposure"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "my_table",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("payload", sa.dialects.postgresql.JSONB(), nullable=False),
        sa.ForeignKeyConstraint(
            ["vuln_id"], ["vulnerabilities.id"],
            name=op.f("fk_my_table_vuln_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_my_table")),
    )


def downgrade() -> None:
    op.drop_table("my_table")
```

Don't forget to update the ORM model in `libs/common/db/models.py` and any
relationships in the existing models that need to reference the new table.

In the docker environment, migrations are applied automatically by the
one-shot `migrate` container on every `docker compose up`.
