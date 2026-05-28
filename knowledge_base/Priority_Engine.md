# Priority Engine

Documents the priority-scoring layer: provider contract, rule weights
(append-only history), and Claude-provider prompt state. Schema-level
details for `priority_scores` live in `../docs/data_model.md` and the
plugin-extension how-to is in `../docs/extensibility.md`.

## Contract

`libs/common/priority/base.py` defines:

```python
class PriorityProvider(abc.ABC):
    name: ClassVar[str]

    @classmethod
    def from_settings(cls, settings: Settings) -> "PriorityProvider":
        return cls()

    @abc.abstractmethod
    async def score(self, ctx: PriorityContext) -> PriorityResult: ...
```

- `PriorityContext` carries: CVSS scores (all versions), KEV flag,
  `exploit_count`, `has_public_poc`, `modified_at`, `published_at`,
  summary, aliases, `priority_bump_until` (reserved, unused for now).
- `PriorityResult` = `(score: float, factors: dict, reasoning: str)`.

Registry in `libs/common/priority/registry.py` maps `name → type`;
the type is lazily instantiated via `from_settings()` so importing
the package does not require any external secret.

Current registered providers:

| `name` | Class | Module | Notes |
|---|---|---|---|
| `rule` | `RulePriorityProvider` | `libs/common/priority/rule.py` | Deterministic, default |
| `claude` | `ClaudePriorityProvider` | `libs/common/priority/claude.py` | AI; requires `ANTHROPIC_API_KEY` |

## Rule provider weights — append-only history

The current formula is below. **When you change a weight, add a new
section "v2 (date)" rather than editing v1.**

### v1 — 2026-05-27 (current)

```
base       = highest CVSS base_score across V4 → V3.1 → V3.0 → V2.
             default 5.0 if no CVSS data.

multiplier = 1.0
            × 1.5   if vuln is in KEV
            × 1.2   if KEV present AND KEV.ransomware_use is True
            × 1.2   if exploit_count > 0
            × 1.1   elif has_public_poc      (mutually exclusive with the above)
            × 1.1   if modified_at within the last 7 days

score      = round(min(10.0, base × multiplier), 2)
```

`factors` dict that the rule provider writes to `priority_scores`:

| Key | Type | Notes |
|---|---|---|
| `base_cvss` | float | The CVSS score used as `base`. |
| `base_cvss_version` | str | Which version (`"3.1"`, etc) or omitted if default. |
| `multiplier` | float | Product of all applied multipliers. |
| `kev_known_exploited` | bool | Optional — present only if true. |
| `ransomware_use` | bool | Optional — present only if true. |
| `public_exploit` | bool | Optional. |
| `public_poc` | bool | Optional. |
| `recently_modified` | bool | Optional. |
| `clamped` | bool | True if `base × multiplier > 10.0`. |

### Coefficient rationale

- **KEV (×1.5)** — strongest signal: confirmed active exploitation in
  the wild outweighs any CVSS argument.
- **Ransomware (×1.2 on top of KEV)** — composes with KEV; jumps a
  MEDIUM CVSS (5.0) to ~9.0 (HIGH/CRITICAL range).
- **Public exploit (×1.2)** — present in Exploit-DB. Weaker than KEV
  because exploitation in the wild is still uncertain.
- **Public PoC (×1.1)** — exclusive with `public exploit` via `elif`
  in code; PoC is implied by exploit_count>0.
- **Recency (×1.1)** — mild boost; freshly-modified records get
  attention but don't override impact.

Theoretical worst-case clamp: `5.0 × 1.5 × 1.2 × 1.2 × 1.1 = 11.88`,
clamped to `10.0`. Verified in `tests/unit/test_priority_rule.py`.

## Claude provider state

`libs/common/priority/claude.py`.

| Item | Value |
|---|---|
| Anthropic model | `claude-opus-4-7` |
| `max_tokens` | 1024 |
| `temperature` | 0.2 |
| Prompt-cache strategy | `cache_control: ephemeral` on the system prompt |
| Output mechanism | Tool use — single tool `submit_score` forced via `tool_choice` |
| Output schema | `{score: number 0..10, factors: object, reasoning: string}` |
| Clamp behavior | Out-of-range `score` → clamp to `[0, 10]`; record `factors["raw_score"]` and `factors["clamped"] = True` |
| Auth | `ANTHROPIC_API_KEY` (env). Without it, `from_settings` raises `ValueError` — the registry holds the *type* without instantiating, so absence of the key does NOT break import. |

### Prompt — v1 (2026-05-28)

Current system prompt (truncated; full text in
`libs/common/priority/claude.py:ClaudePriorityProvider.SYSTEM_PROMPT`):

> You are a security analyst on a vulnerability analysis platform.
> Given the context of a single CVE/GHSA vulnerability, assess its
> priority from 0 to 10 (10 = critical, must be patched immediately).
>
> Consider: CVSS base score (main signal of impact); presence in the
> CISA KEV catalog → active exploitation, +1.5 to severity; known
> exploits / PoC in Exploit-DB → +1 to severity; ransomware-campaign
> use → +0.5; recency (modified in the last 7 days) — small bonus.
>
> Explain your decision in `reasoning` (3–5 sentences). Fill
> `factors` with every signal you applied.
>
> IMPORTANT: Always call the `submit_score` tool with a numeric
> `score` in the 0..10 range.

**Why these numbers in the prompt:** they roughly mirror the rule
provider's multipliers expressed as additive offsets, so an
out-of-the-box Claude run produces scores in the same ballpark as
`rule`. This was deliberate — the two providers should be comparable
when an operator switches `provider=rule` ↔ `provider=ai` in the UI.

### Token / cost notes

- The system prompt + tool schema is ~1.5k tokens. With prompt
  caching, repeated `score_vuln` calls within a 5-minute window hit
  the cache and pay ~0.1× input cost.
- A typical user message (CVSS list + KEV row + exploit count +
  summary) is ~300–800 tokens.
- Output via tool use is bounded by `max_tokens=1024` and is
  typically 200–400 tokens.
- We do NOT call Claude in the request path — only from
  `worker.score_vuln`, gated by the `provider` argument. Default
  provider for newly-ingested vulns is `"rule"` (cheap).

## How the providers chain together

```
collector.sync_ecosystem
   └── on insert/update → enqueue enrich_vuln(vuln_id)
        └── worker.enrich_vuln
             └── on success → enqueue score_vuln(vuln_id, "rule")
                  └── worker.score_vuln
                       └── get_provider(provider_name) → provider.score(ctx)
                            └── upsert into priority_scores
                                 ON CONFLICT (vuln_id, computed_by) DO UPDATE
```

`score_vuln` can be re-invoked for the same vuln with a different
provider — the composite PK keeps both rows side by side. The API
gateway then picks one via `?provider=` on the listing endpoint.
