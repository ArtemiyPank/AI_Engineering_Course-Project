"""Pydantic schemas for the CISA KEV (Known Exploited Vulnerabilities) feed.

Source: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

CISA publishes a single large JSON file with a vulnerabilities array; it
is updated ~daily. There are few fields per record, but CISA periodically
adds new ones (for example, ``cwes`` appeared in 2023) — therefore both
models use ``extra="allow"``: parsing will not break on recent records.
"""
from __future__ import annotations

from datetime import date, datetime

from pydantic import BaseModel, ConfigDict


class KevEntry(BaseModel):
    """A single KEV catalog record.

    Only ``cveID`` and ``dateAdded`` are required: in early versions of
    the catalog some records lacked ``vendorProject``/``product``, and
    ``cwes`` appeared later than the other fields.
    """

    model_config = ConfigDict(extra="allow")

    cveID: str
    vendorProject: str | None = None
    product: str | None = None
    vulnerabilityName: str | None = None
    dateAdded: date
    shortDescription: str | None = None
    requiredAction: str | None = None
    dueDate: date | None = None
    knownRansomwareCampaignUse: str | None = None  # "Known" | "Unknown" | None
    notes: str | None = None
    cwes: list[str] = []

    @property
    def is_ransomware_use(self) -> bool:
        """True if CISA marked use in ransomware campaigns.

        The ``knownRansomwareCampaignUse`` field takes values ``"Known"`` /
        ``"Unknown"`` / absent. The comparison is case-insensitive — feeds
        have historically had occasional case discrepancies.
        """
        return (self.knownRansomwareCampaignUse or "").lower() == "known"


class KevCatalog(BaseModel):
    """The full CISA KEV catalog: metadata + list of entries."""

    model_config = ConfigDict(extra="allow")

    title: str | None = None
    catalogVersion: str | None = None
    dateReleased: datetime | None = None
    count: int
    vulnerabilities: list[KevEntry] = []

    def index_by_cve(self) -> dict[str, KevEntry]:
        """Build a dict ``{cveID: KevEntry}`` for O(1) lookups.

        If duplicate ``cveID`` values appear in the feed (in practice CISA
        does not allow this), the last one is kept — standard
        dict-comprehension semantics.
        """
        return {e.cveID: e for e in self.vulnerabilities}
