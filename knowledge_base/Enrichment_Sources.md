# Enrichment Sources

External data sources the platform queries to enrich raw OSV records.
Each source is implemented as an `EnrichmentSource` plugin in
`libs/common/enrichment/sources.py` and wired into the worker via
`register_default_sources` in `services/worker/main.py`.

For the protocol contract and how to add a new source, see
`../docs/extensibility.md`. This note records the *operational* facts
(auth, rate limits, content-hash strategy, gotchas) that decay fast
and live outside the docs.

## Source registry — current state

| Source | Client | Auth | Rate limit | Cache | Enabled by default? |
|---|---|---|---|---|---|
| OSV | `libs/common/clients/osv.py` | none | none | per-ecosystem checkpoint in Redis | yes |
| NVD | `libs/common/clients/nvd.py` | optional `apiKey` header (env `NVD_API_KEY`) | 5/30s anon → 50/30s with key | tenacity backoff | yes |
| GHSA | `libs/common/clients/ghsa.py` | **required** Bearer token (env `GITHUB_TOKEN`) | 5000 pts/h (GraphQL) | tenacity backoff | only if `GITHUB_TOKEN` is set |
| KEV | `libs/common/clients/kev.py` | none | none (daily JSON file) | Redis `kev:catalog` (raw JSON, 6h TTL) + in-memory parsed index | yes |
| Exploit-DB | `libs/common/clients/exploitdb.py` | none | none (GitLab CSV dump) | Redis `exploitdb:catalog` (raw CSV bytes, 24h TTL) + in-memory parsed index | yes |

## Per-source notes

### OSV (`libs/common/clients/osv.py`)

- **Endpoints used:**
  - `GET https://api.osv.dev/v1/vulns/{id}` — single vuln by id.
  - `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`
    — per-ecosystem bulk dump. Each entry inside the zip is a single
    OSV-schema JSON file. We stream and yield `OsvVulnerability`
    objects one by one.
- **Pagination:** none for the bulk download. For individual queries
  the OSV API has cursor-based pagination, but we don't use it.
- **Content-hash strategy:** sha256 of the canonicalized JSON
  (`json.dumps(payload, sort_keys=True, separators=(',', ':'),
  default=str)`). Stored on each `vulnerability_history` row. New
  syncs upsert the parent `vulnerabilities` row only when the hash
  differs from the most recent history snapshot.
- **Gotchas:**
  - The `modified` field is required by OSV but `published` is
    optional. Our `Vulnerability.modified_at` is required (NOT NULL,
    indexed) — we fall back to `now()` if OSV omits it. Has never
    actually happened in practice.
  - Ecosystem names are case-sensitive in URL paths: `PyPI`, `npm`,
    `Go`, `crates.io`. The collector cron currently only pulls
    `PyPI`.

### NVD (`libs/common/clients/nvd.py`)

- **Endpoint:** `GET https://services.nvd.nist.gov/rest/json/cves/2.0`
  with `?cveId=CVE-...`.
- **Auth:** `apiKey: <key>` header if `NVD_API_KEY` is set. No header
  otherwise.
- **Rate limit:**
  - Anon: 5 requests / 30 seconds (hard-enforced by NVD).
  - With key: 50 / 30 seconds.
  - We mitigate via tenacity exp-backoff retries (3 attempts, 1–30 s).
    The `libs/common/ratelimit.py` token bucket exists but is NOT
    wired into the NVD path — adding it would help under sustained
    load but the current cadence (one `enrich_vuln` per new OSV
    record, max ~30k/day) is below the limit.
- **Output:** `NvdCveItem` Pydantic schema. `primary_cvss` property
  walks V40 → V31 → V30 → V2 and returns the first non-empty entry.
- **Gotchas:**
  - NVD's API returns a 200 with `totalResults: 0` for unknown CVEs
    (instead of a 404). The client converts both into `None`.
  - The `cvssMetricV40` field exists in the schema but is rarely
    populated as of 2026-05. We accept either and prefer V40 when
    present.

### GHSA (`libs/common/clients/ghsa.py`)

- **Endpoint:** `POST https://api.github.com/graphql` with a single
  parameterized query for `securityAdvisory(ghsaId: $ghsaId)`.
- **Auth:** `Authorization: Bearer <token>` is mandatory; GitHub's
  GraphQL API refuses unauthenticated requests even for public
  advisories. `GHSAClient(token=None)` raises `ValueError` in the
  constructor (fail-fast).
- **Rate limit:** GitHub's GraphQL "points" system — 5000 pts/hour
  for personal tokens. A single advisory query costs 1 point. We
  don't rate-limit ourselves; backoff handles 429s.
- **Output:** `GhsaAdvisory` with flattened `cwes_nodes` and
  `vulnerabilities_nodes` (we unwrap the GraphQL `.nodes` connection
  manually in `GhsaAdvisory.from_graphql`).
- **Gotchas:**
  - GitHub returns HTTP 200 even on GraphQL errors (errors live in
    the body under `errors: []`). The client raises `RuntimeError`
    when `errors` is non-empty.
  - `data.securityAdvisory == null` is a valid "not found" response
    → `get_advisory` returns `None`.
  - Without `GITHUB_TOKEN`, `register_default_sources` skips
    `GhsaSource` and logs a single warning at worker startup.

### CISA KEV (`libs/common/clients/kev.py`)

- **Endpoint:** `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (~1 MB JSON, updated daily).
- **Auth:** none.
- **Cache:** two-tier.
  1. In-memory parsed `KevCatalog` on the client instance (lifetime
     of the worker process).
  2. Optional Redis raw-bytes cache at key `kev:catalog`, TTL = 6h.
     `KEVClient.lookup(cve_id)` triggers `fetch_catalog()` lazily;
     `refresh()` bypasses both tiers.
- **Output:** `KevEntry` Pydantic schema. `is_ransomware_use` returns
  True iff `knownRansomwareCampaignUse.lower() == "known"`.

### Exploit-DB (`libs/common/clients/exploitdb.py`)

- **Endpoint:** `GET https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv`.
- **Auth:** none.
- **Cache:** Redis raw CSV bytes at key `exploitdb:catalog`, TTL = 24h
  + in-memory parsed `{cve_id: [ExploitEntry, ...]}` index.
- **Parsing notes:**
  - The `codes` column carries semi-/comma-separated identifiers.
    We filter for valid CVEs via regex `^CVE-\d{4}-\d+$` (case
    insensitive). Non-CVE identifiers (OSVDB-..., EDB-...) are
    dropped from the index — they are unsearchable in our pipeline.
  - Rows with invalid dates or empty `id` are skipped with a warning
    log; one bad row does not fail the entire parse.
  - The `verified` column accepts `1/0/true/false/yes/no/y/t`
    (case-insensitive); anything else → `False`.

## How a source is wired into the worker

In `services/worker/main.py:startup`:

```python
nvd      = NVDClient(api_key=settings.nvd_api_key)
ghsa     = GHSAClient(token=settings.github_token) if settings.github_token else None
kev      = KEVClient(redis=ctx["redis"])
exploit  = ExploitDBClient(redis=ctx["redis"])

ctx["enrichment_sources"] = register_default_sources(SourceClients(
    nvd=nvd, ghsa=ghsa, kev=kev, exploitdb=exploit,
))
```

`enrich_vulnerability(session, vuln_id, sources)` then fans out across
all registered sources with `asyncio.gather(..., return_exceptions=
True)`. A single source failing only increments `sources_failed` —
it does not block the others.

## Adding a new source

See `../docs/extensibility.md` for the full guide. tl;dr:

1. Implement an async client in `libs/common/clients/<name>.py`.
2. Implement an `EnrichmentSource` (Protocol — runtime_checkable).
3. Wire it into `SourceClients` + `register_default_sources`.
4. Instantiate in `services.worker.main.startup`.
5. Update this file with the new row in the table at the top, plus a
   dedicated section under "Per-source notes".
