# Threat-intelligence coverage, measured offline (2026-12-07)

Purpose: replace "coverage NOT MEASURED" in panel claim C4 ("Enriches IOCs with threat intelligence") with a number, and check again that threat intelligence never changes a verdict. Threat intelligence is reference context about an indicator, never observed evidence (ADR-011); this measurement does not change that.

## Method
- Tool: `backend/evaluation_tools/ti_coverage_eval.py` (new). No network, no model, no database. No external provider (AbuseIPDB, OTX, VirusTotal, MISP) is constructed or called.
- Feeds: the offline directory the app loads (`data/feeds`, `LOCAL_TI_FEED_DIR`) with the default freshness limit of 24 hours. At the run it held **Feodo Tracker: 5 IPs** and **Tor exit nodes: 1,299 IPs**, both retrieved 2026-11-20, so both were **stale** (any match would have been reported as a stale match).
- Extraction: the product's own pipeline (`correlation.workflow.analyze`), not a separate extractor.
- Two product paths are measured, because they look up different things:
  - **Engine path** (case and investigation services): `InvestigationQueryService.enrich_entities_with_threat_intel` with `LocalThreatIntelEngine` over each incident's context entities of type `ip`, `domain`, `file_hash`. Offline the entities come from `analyze()`; the running app reads the stored extracted entities, so this is the closest offline proxy, not the identical input.
  - **Multi-source path**: `analyze(..., indicators=LocalFeedIndicatorProvider)`, which enriches entities on canonical observations (public IPs, domains, hashes; private and reserved addresses are never looked up; URLs are not looked up by the local provider).
- Counting: distinct indicator values per corpus (lower-cased), split into public IP, private-or-reserved IP, domain, file hash and URL; an indicator "has a hit" if at least one local feed lists it. Incidents with at least one hit are counted per path.
- Verdict invariance: per incident, verdict, reason codes, assessment SHA-256 and ATT&CK techniques with TI off versus on. Engine path: the same incident context evaluated by `evaluate_sufficiency` with and without the TI findings. Each path is checked twice: with the real feeds, and with a **planted control** that lists every extracted indicator as malicious (in memory only), so the check is not passed merely because nothing matched.
- Data: (a) synthetic: the 20 hand-authored ground-truth scenarios plus the three evidence-domain scenarios (23 units, 47 records); (b) the 80 readable OTRF Security-Datasets captures used in `Real_Format_Ingestion_Result.md` (96 listed, 16 unreadable on this host, 538,326 records, 534,539 accepted).
- Unit tests for the counting logic: `backend/tests/unit/test_ti_coverage_eval.py` (includes an end-to-end case where an in-memory Tor list containing a scenario's address is counted as a hit on both paths without changing anything).

## Results
Raw output: `D:\AISOP-Backups\AISOP_Dev_Logs\ti_coverage_eval_20261207.json` (outside the repository).

| Corpus / path | Distinct indicators | Public IP | Private/reserved IP | Domain | File hash | URL | With any TI hit | Incidents | Incidents with hit |
|---|---|---|---|---|---|---|---|---|---|
| Synthetic, engine | 16 | 2 | 5 | 2 | 7 | 0 | **0 (0%)** | 32 | 0 |
| Synthetic, multi-source | 9 | 2 | 2 | 2 | 2 | 1 | **0 (0%)** | 32 | 0 |
| OTRF 80 captures, engine | 1,425 | 114 | 64 | 60 | 1,187 | 0 | **0 (0%)** | 3,313 | 0 |
| OTRF 80 captures, multi-source | 0 | 0 | 0 | 0 | 0 | 0 | n/a | 3,313 | 0 |

Hits per feed: Feodo Tracker 0, Tor exit nodes 0, on every corpus and path.

Verdict invariance (incidents compared, changes):

| Check | Synthetic | OTRF |
|---|---|---|
| Engine path, real feeds | 32, 0 changed | 3,313, 0 changed |
| Engine path, planted control (every indicator listed as malicious) | 32, 0 changed | 3,313, 0 changed |
| Multi-source path, real feeds | 32, 0 changed | 3,313, 0 changed |
| Multi-source path, planted control | 32, 0 changed (8 planted enrichments) | 3,313, 0 changed (0 planted enrichments: vacuous) |

Run time about 25 minutes for the OTRF corpus (three pipeline passes per capture).

## Interpretation
- **Coverage on this data is zero, and that is the expected, honest result.** The local feeds are tiny (1,304 IPs, no domains, no hashes, no URLs) and are a 2026 snapshot; the OTRF captures are lab simulations from about 2019 to 2020 whose attacker infrastructure was never on these lists, and the synthetic scenarios use invented values and documentation address ranges. No local feed can match a file hash or a domain, and 1,247 of the 1,425 OTRF indicators are hashes or domains. A non-zero number here would have been suspicious.
- **The mechanism works when an indicator is listed.** The unit test shows a listed address counted as a hit on both paths, and the planted control produced enrichments on the evidence-domain scenarios.
- **TI never changed a verdict, reason code, assessment digest or ATT&CK mapping**, including when every indicator was presented as malicious (engine path on 3,313 + 32 incidents; multi-source path on the 32 synthetic incidents that had observation entities). This is the ADR-011 property, now measured at scale rather than only in a unit test.
- **Finding: the multi-source path sees no indicators on Sysmon or Windows Security data.** The canonical observations built for these sources carry no entities, so on the OTRF captures that path had nothing to look up (and its planted control is vacuous there). Enrichment for this data comes from the engine path only. The multi-source path enriches `aisop.evidence/1` envelopes (the evidence-domain scenarios). Not changed here. **Fixed later on 2026-12-07; see "After the fix" below.**

## After the fix (2026-12-07, later)
What changed: Sysmon and Windows Security events now carry validated, context-only `indicators` (`CorrelationEvent.indicators`, filled in `backend/app/modules/correlation/normalize.py`), which `evidence_domains.ti.enrich` looks up on the multi-source path next to the observation entities (`workflow.analyze`, `enrich(..., events=...)`).
- Sources: Sysmon `DestinationIp` and `DestinationHostname` (event 3), `QueryName` (22), `Hashes`/`Hash` (MD5, SHA-1 and SHA-256; IMPHASH is not a file hash and is skipped), Windows `IpAddress` (4624/4625 and any event carrying it), plus the event's existing `ip` and `file_hash` entities. Domains come only from the raw typed fields.
- Validation: the threat-intelligence observable rules (IP syntax, FQDN syntax with at least two labels, hash length and hex matching the stated algorithm). Values must be printable ASCII without `%`, at most 1,000 characters; an invalid value is dropped, never repaired or truncated. IPv6 zone ids are rejected (also in `threatintel.validation.validate_ipv6`). IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is looked up as the IPv4 address it is. At most 32 indicators per event. Private and reserved addresses are kept in the list but never looked up (`_eligible`, unchanged).
- Not a link: `indicators` is not an entity, so the correlator, independence rules, sufficiency gate and ATT&CK rules never see it. MD5 and SHA-1 values therefore create no correlation link (unit test). The only downstream effect beyond the enrichment table is the existing, capped TI factor in the triage priority (`priority.py`), which now also counts these enrichments.
- Flat records that name their provider (see `ATTACK_Mapping_Improvement_2026-12-07.md`, "Normaliser fix") now keep their typed fields, which is why the synthetic Sysmon DNS names appear.
- Tests: `backend/tests/unit/test_typed_field_indicators.py` (valid, malformed, oversized, zone-id, bidi, control-character and Kelvin-sign values; no link from a shared MD5; enrichment without assessment change; ground-truth verdicts pinned).

Raw output: `D:\AISOP-Backups\AISOP_Dev_Logs\ti_coverage_eval_20261207_v2.json` (`..._v2_presecfix.json` is an earlier run of the same day before the ASCII, zone-id and IPv4-mapped refinements; same zero hits and invariance).

| Corpus / path | Distinct indicators | Public IP | Private/reserved IP | Domain | File hash | URL | With any TI hit | Incidents with hit |
|---|---|---|---|---|---|---|---|---|
| Synthetic, multi-source, before | 9 | 2 | 2 | 2 | 2 | 1 | 0 | 0 of 32 |
| Synthetic, multi-source, after | 22 | 3 | 5 | 5 | 8 | 1 | **0** | 0 of 32 |
| Synthetic, engine, after | 20 | 3 | 5 | 5 | 7 | 0 | 0 | 0 of 32 |
| OTRF 80, multi-source, before | 0 | 0 | 0 | 0 | 0 | 0 | n/a | 0 of 3,313 |
| OTRF 80, multi-source, after | 3,762 | 95 | 48 | 52 | 3,567 | 0 | **0** | 0 of 3,313 |
| OTRF 80, engine (unchanged) | 1,425 | 114 | 64 | 60 | 1,187 | 0 | 0 | 0 of 3,313 |

The engine synthetic row moved from 16 to 20 because the flat Sysmon records now yield their DNS names and answers. Multi-source differs from engine because it adds MD5 and SHA-1 (about three hashes per SHA-256), drops values that fail validation (single-label host names such as `wpad`, `-`, SRV names with `_`), and folds IPv4-mapped addresses into their IPv4 form.

Verdict invariance after the fix (incidents compared, changed): multi-source real feeds 32 / 0 and 3,313 / 0; multi-source **planted control 32 / 0 (21 planted enrichments) and 3,313 / 0 (6,949 planted enrichments, no longer vacuous)**; engine real and planted 32 / 0 and 3,313 / 0. TI still never changed a verdict, reason code, assessment digest or ATT&CK technique, and it now has something to look up on Sysmon and Windows Security data. Coverage is still 0%: the feeds are the same two small, stale, IP-only lists.

## Feeds: abuse.ch MalwareBazaar and URLhaus parsers (2026-12-07, later)
Two offline parsers were added (`feeds/parsers.py`: `MalwareBazaarParser`, `URLhausParser`), routed by file name in `LocalFeedManager.load_feeds_from_directory` (`bazaar`, `urlhaus`; matched before the `tor`/`exit` rule). The files are owner-downloaded exports; the application never downloads them. Coverage above was **not** re-measured with them (it was later the same day; see "Re-measured with all four feeds" below): it needs the files installed in `data/feeds` and a new run.
- **MalwareBazaar** (`malwarebazaar`): one SHA-256, MD5 and SHA-1 indicator per sample, MALICIOUS, category `malware_sample`; `malware_family` from `signature` only when it is at most 64 printable ASCII characters and not a formula lead. File names, reporters, ClamAV, imphash, ssdeep and TLSH are never stored (file names are attacker-chosen, often with homoglyph or right-to-left tricks).
- **URLhaus** (`urlhaus`): host-level only. AISOP has no URL observable type and the local lookup path cannot match URLs, so exact-URL indicators are not emitted. A validated public IP host is MALICIOUS, `malware_distribution_ip`; a domain host is SUSPICIOUS (never MALICIOUS), `urlhaus_listed_host`. Hosts on `URLHAUS_SHARED_PLATFORM_DOMAINS` (code hosting, file sharing, chat CDNs, paste sites, shared cloud object storage, IPFS gateways) or their subdomains are excluded, because one malicious path does not make the shared host malicious. All listings in the file count (it holds recent additions only; `offline` means the payload was taken down, not that the host is clean); first seen, last seen and the online-listing count are kept. Only up to 5 identifier-like tags of at most 32 characters are kept; URL text, reporter and URLhaus link are not stored.
- Untrusted input: lines over 8,192 characters, URLs over 2,048 characters, non-ASCII, whitespace or control characters, non-http(s) schemes, `%` in the host (zone ids, encoded hosts), bad ports, non-public IPs and invalid FQDNs are skipped and counted. No regex runs on raw feed fields.
- Run on the 2026-12-07 exports (`D:\AISOP-Backups\feed_staging_20261207`): MalwareBazaar 1,844 rows, 5,532 indicators (1,844 each SHA-256, MD5, SHA-1; all MALICIOUS; 1,246 samples with a family), 0 malformed, 0 duplicates, 0.16 s. URLhaus 71,162 rows, 7,139 indicators (6,175 IPv4 MALICIOUS, 964 domains SUSPICIOUS), 46,721 rows excluded as shared platforms (82 distinct hosts), 17 malformed (7 non-public IPs, 10 non-http(s) schemes), 17,285 duplicates (all host merges; 0 repeated URLs), about 5 s on this host.
- Licence metadata: `abuse.ch Terms of Use (CC0 data; fair use)` with the public documentation pages as source (`https://urlhaus.abuse.ch/api/`, `https://bazaar.abuse.ch/export/`), never the keyed export URL. The file headers only point to the terms pages (`https://urlhaus.abuse.ch/api/`, `https://bazaar.abuse.ch/faq/#tos`); the CC0 wording was not confirmed from the files, and the registry records `terms_status=unverified`.
- Threat intelligence stays context only: `test_feed_parsers_abusech.py` checks that matches from both feeds do not change any verdict, assessment digest or ATT&CK technique.

## Limits
- Coverage is measured against two small, stale, IP-only offline feeds; it says nothing about what a current commercial or community feed would return. The external connectors were not called (by design: no live API calls).
- No ground truth: a hit would show that a feed lists an indicator, not that the indicator was malicious in the incident.
- The engine path offline reads indicators from `analyze()` incident contexts, not from the database-stored extracted entities the running app uses.
- 16 of 96 OTRF captures were unreadable on this host and are excluded, as in the earlier measurements.
- Distinct counts are per corpus; the same value in two captures counts once.

## Reproduce
From the repository root:
```
.venv\Scripts\python.exe backend\evaluation_tools\ti_coverage_eval.py --out D:\AISOP-Backups\AISOP_Dev_Logs\ti_coverage_eval_20261207.json
.venv\Scripts\python.exe -m pytest backend\tests\unit\test_ti_coverage_eval.py -q
```
`--synthetic-only` skips the OTRF captures (seconds instead of about 25 minutes).

### Re-measured with all four feeds (2026-12-07, evening)
Run: `ti_coverage_eval.py --out D:\AISOP-Backups\AISOP_Dev_Logs\ti_coverage_eval_20261207_abusech.json`, feeds installed in `data/feeds`: Feodo Tracker 5, Tor exit nodes 1,281, MalwareBazaar 5,532, URLhaus 7,139 indicators (13,957 in total; none stale at run time). No external provider called.
- Hits: **0** on both corpora and both paths (engine and multi-source), for every observable type, including 3,567 distinct file hashes on the OTRF captures. 0 of 3,313 multi-source incidents had a hit.
- Planted controls still hit on both paths and the invariant held (no verdict, digest or technique changed), so the 0 is a measured absence, not a loading failure.
- Why still 0: the OTRF captures are public lab recordings from 2019-2020 using lab hosts and tools, and the synthetic corpus uses documentation address ranges; the abuse.ch exports list samples and hosts seen in recent days. A recent-feed hit on years-old lab data is not expected. Real-world coverage needs current telemetry, which this project does not have.
- Conclusion unchanged: threat intelligence is wired, validated and context-only; its coverage on the evaluation data is 0 and is reported as 0.
