"""Pydantic schemas for the NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities).

The minimum required set of fields for the Vulnerability Analyzer platform:
- identification (id, dates);
- descriptions (descriptions, multi-language);
- CVSS metrics (V4.0, V3.1, V3.0, V2);
- references / weaknesses / configurations.

The NVD format is actively evolving (the new cvssMetricV40 fields appeared
in 2024, others will be added down the line). To keep parsing from breaking
on recent records, the models use ``extra="allow"``.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class NvdCvssData(BaseModel):
    """Body of a CVSS metric: version, vector, base score, and optional sub-components.

    Fits V2 (vectorString like ``AV:N/AC:L/...``) as well as V3/V4
    (``CVSS:3.1/...``). Additional NVD fields (attackVector, scope, etc.)
    are allowed via ``extra="allow"``.
    """

    model_config = ConfigDict(extra="allow")

    version: str
    vectorString: str
    baseScore: float
    baseSeverity: str | None = None
    exploitabilityScore: float | None = None
    impactScore: float | None = None


class NvdCvssMetric(BaseModel):
    """One element of a ``cvssMetricVxx`` list: source metadata + cvssData."""

    model_config = ConfigDict(extra="allow")

    source: str | None = None
    type: str | None = None
    cvssData: NvdCvssData


class NvdCvssMetrics(BaseModel):
    """The ``metrics`` block from the NVD payload.

    Contains lists of metrics for different CVSS versions. NVD often
    stores multiple records (Primary + Secondary), so each field is a
    list. An empty list means there is no metric for that version.
    """

    model_config = ConfigDict(extra="allow")

    cvssMetricV40: list[NvdCvssMetric] = []
    cvssMetricV31: list[NvdCvssMetric] = []
    cvssMetricV30: list[NvdCvssMetric] = []
    cvssMetricV2: list[NvdCvssMetric] = []


class NvdReference(BaseModel):
    """A link from the ``references`` block: url + optional source and tags."""

    model_config = ConfigDict(extra="allow")

    url: str
    source: str | None = None
    tags: list[str] = []


class NvdCveDescription(BaseModel):
    """Localized CVE description (lang + value)."""

    model_config = ConfigDict(extra="allow")

    lang: str
    value: str


class NvdCveItem(BaseModel):
    """A single CVE record from NVD (the contents of ``vulnerabilities[i].cve``)."""

    model_config = ConfigDict(extra="allow")

    id: str
    published: datetime
    lastModified: datetime
    descriptions: list[NvdCveDescription] = []
    metrics: NvdCvssMetrics = NvdCvssMetrics()
    references: list[NvdReference] = []
    weaknesses: list[dict[str, Any]] = []
    configurations: list[dict[str, Any]] = []

    @property
    def english_description(self) -> str | None:
        """The first description with ``lang == 'en'`` or ``None``."""
        for desc in self.descriptions:
            if desc.lang == "en":
                return desc.value
        return None

    @property
    def primary_cvss(self) -> NvdCvssData | None:
        """Return CVSS data with priority V4.0 -> V3.1 -> V3.0 -> V2.

        Takes the first element of the corresponding list. If no metrics
        exist at all — returns ``None``.
        """
        for metrics_list in (
            self.metrics.cvssMetricV40,
            self.metrics.cvssMetricV31,
            self.metrics.cvssMetricV30,
            self.metrics.cvssMetricV2,
        ):
            if metrics_list:
                return metrics_list[0].cvssData
        return None


class NvdCveResponse(BaseModel):
    """Root NVD CVE API 2.0 response.

    Format: ``{ resultsPerPage, startIndex, totalResults, vulnerabilities: [...] }``.
    Every ``vulnerabilities`` item is a wrapper ``{"cve": {...}}``. Here we
    keep them as ``list[dict]`` and unpack on demand via :meth:`first_cve`.
    """

    model_config = ConfigDict(extra="allow")

    resultsPerPage: int
    startIndex: int
    totalResults: int
    vulnerabilities: list[dict[str, Any]] = []

    def first_cve(self) -> NvdCveItem | None:
        """Parse and return the first CVE from the response, or ``None``."""
        if not self.vulnerabilities:
            return None
        first = self.vulnerabilities[0]
        cve_payload = first.get("cve") if isinstance(first, dict) else None
        if cve_payload is None:
            return None
        return NvdCveItem.model_validate(cve_payload)
