# RETRIEVAL eval set (backlog B08 / B14, D-retrieval)

Status: v4 (critic v1/v2/v3 = FAIL; v3 findings fixed after the last allowed review — not re-reviewed; see "Review log").

## Provenance (authoritative local data only — no retriever output used for labels)

- **CVE ranges**: raw NVD API pages `E:\model\data\raw\cve\nvd\cves_*.json` (216 pages), scanned
  by `scan_nvd.py` -> `_cache/nvd_seed_index.json.gz`: every `vulnerable: true` CPE 2.3 match
  (uncapped; version, update field, `versionStart/End{In,Ex}cluding`, and an AND-configuration
  flag) for the seed products.
- **Retrievability**: a labeled CVE must have a processed record
  `E:\model\data\processed\cve\<year>\<id>.json` (`os.path.exists` in `build_labels.py`; 1 raw-NVD
  CVE dropped). *Assumption*: every processed record is in the production index (the corpus is
  built from this store); not verified against the index (that would read retriever data).
- **Why not the processed `affected_cpes`**: `scripts/enrich_cve.py:extract_cpes` caps it at 30
  entries and drops the CPE update field, so absence of a version is not proof of
  `not_affected`. `scan_cpe.py` (processed-store scan) is an *audit* script only (not read by
  `build_labels.py`): 17,019 seed CVEs appear in both scans; 38 appear only in raw NVD's seed set
  (seed CPE truncated by the cap) and keep raw-NVD labels.
- **Collision witnesses**: hard negatives of `version_collision` rows must (a) carry the version
  token in raw-NVD CPE data of another seed product and (b) contain it as a standalone token in
  the processed-record fields that `rag/build_corpus.py` renders into the searchable text
  (description, `affected[:12]`, `affected_cpes[:12]`, `remediation.fixed_versions[:12]`;
  `proc_has_token`). Descriptions are not otherwise used.
- **Knowledge**: `E:\model\data\processed\rag\knowledge_corpus.jsonl` (36,770 docs). Doc key =
  corpus `id` up to `#` (= `<source>:<path>`, identical to metadata source+path); MITRE = the
  technique `id` (`T1190`). The build asserts doc key == `metadata.source + ":" + metadata.path`
  for every guide chunk (0 mismatches). Canonical pages and grade-1 sibling *prefixes* are listed
  explicitly per topic in `build_labels.py:K`; WSTG/PATT canonical pages are asserted present
  (build fails otherwise); a missing HackTricks canonical is dropped and recorded (1: GraphQL).
- `build_labels.py` never imports `agent/dispatch.py` and never opens Chroma / `fts.sqlite`.

## Labeling rules

- **Product group** = explicit (vendor, CPE product) set chosen a priori in `build_labels.py:G`
  (e.g. Apache httpd = `apache:http_server` only — Oracle/IBM `http_server` are other
  products). Family = split unit (e.g. `nginx`, `nginx_ui`, `nginx_proxy_manager` → family `nginx`).
- **Per-CVE applicability for numeric query version V** (`match_status`/`cve_status`, own
  implementation): per vulnerable match — exact version containing a CPE wildcard (`*`/`?`) or
  combined with range bounds → undecidable (0 such entries in the snapshot; counted in
  `label_stats.json`); exact version `x` with update `*`/`-` → V==x
  (zero-padded); exact version with a real update (`2.0:beta9`) or non-numeric version → false;
  wildcard version with a real update field → undecidable; wildcard with bounds → all bounds are
  parsed first, any non-numeric bound → undecidable, else inclusive/exclusive bound test; bare
  `*`/`-` → undecidable. CVE = `affected` if any match true; else `unknown` if any undecidable;
  else `not_affected`. Bare `*` is NOT treated as affected (under-specified).
- **Scope of "affected"**: version-matching on an NVD *vulnerable* CPE match. Platform
  prerequisites of AND ("running on/with") configurations are not modelled; such CVEs are listed
  in `expected_applicability.affected_conditional` (10 rows have ≥1).
- **Graded relevance**: version rows: affected=2, unknown=1, not_affected=0. product-only: every
  group CVE=1. CVE-id: the id=2. Knowledge: canonical page=2, listed sibling prefixes=1, MITRE
  sub-techniques=1. **`relevant_ids` (Recall/MRR)**: version rows = grade-2 (affected) ids only
  (unknown-only rows therefore have empty `relevant_ids` and are excluded from Recall/MRR but still
  scored for applicability); other rows = the max-grade ids. nDCG uses all grades.
- **Hard negatives**: compound rows (sibling-product-only CVEs) and collision rows (see above).
  Negative-role ids that are positives in the *other* split are moved to `withheld_ids` (counter
  `negative_role_ids_withheld_cross_split` in `label_stats.json`).

### Strata and selection rules (deterministic; two consecutive builds byte-identical; SHA-256 in `label_stats.json`)

| stratum | rows | rule |
|---|---|---|
| exact_version | 30 | newest queryable (2–4 numeric components) version appearing as an NVD exact version or `versionStartIncluding` with ≥3 affected CVEs |
| product_only | 15 | `"<product> vulnerabilities"`-style; relevant = every group CVE (grade 1) |
| cve_id | 15 | one CVE per group, min sha256(group\|id); forms: bare id, id+product, lower-case "details of …" |
| boundary_not_affected | 15 | newest `versionEndExcluding` bound F shared by ≥2 group CVEs that are `not_affected` at F (code would relax to ≥1 and flag `boundary_threshold_relaxed`; currently 0 rows relaxed); `boundary_not_affected_ids` lists them; relevant = CVEs still affected at F (often empty) |
| version_collision | 10 | among versions of the group with ≥1 affected CVE, the top-5 by raw collision count are re-checked for visible witnesses; pick max visible witnesses (≥2, re-asserted after split pruning; retained count appended to the rationale). `MediaWiki 1.31.10` (D-retrieval example) was tried first but has 0 colliding seed CVEs, so the rule picked `MediaWiki 1.6.0` |
| compound_subproduct | 12 | 8 sub-product queries (`nginx ui`, `nginx proxy manager`, `nginx ingress controller`, `jQuery UI`, `OpenVPN Access Server`, `Tomcat Native`, `MySQL Workbench`, `cups-filters`; hard negatives = base-only CVEs) + 4 base queries (`nginx`, `jQuery`, `OpenVPN`, `MySQL`; hard negatives = sub-product-only CVEs) |
| methodology | 27 | 22 web-class topics (WSTG / PATT / HackTricks canonical pages) + 5 paraphrased MITRE ATT&CK queries |
| benign_noanswer | 10 | 6 off-topic (no data check — off-topic by construction) + 4 fictional products whose tokens are absent from all 405,538 processed CVE files and the knowledge corpus (`_cache/noanswer_check.json`; build fails on unreadable files; cache reused only for the same token list, store file count and corpus byte size) |

Total 134 rows (`labeled_queries.jsonl`); 104 `cve_lookup`, 30 `knowledge_lookup`.
Build-time assertions (`build_labels.py`, build fails otherwise): positive-grade ids disjoint
across splits; 6 advisory spot checks (`CVE-2021-41773` affected @ httpd 2.4.49 / not @ 2.4.50;
`CVE-2021-44228` @ log4j 2.14.1 / not @ 2.17.0; `CVE-2021-23017` @ nginx 1.20.0 / not @ 1.21.0);
10 `match_status` edge fixtures (wildcard+update, mixed numeric/non-numeric bounds, exact+beta
update, bare `*`, exclusive end, inclusive end with zero-padding, exact CPE wildcard pattern,
exact+bounds, `-N` patch level, CPE `-` (NA) version with bounds → unknown; 122 `-` entries exist).

## Split

- Unit = connected component of families sharing any **positive** (grade>0) id (union-find);
  87 units, 3 merges (`nginx`+`traefik`, `mysql`+`openssl`, `keycloak`+`proftpd`).
- **Holdout integrity**: during development the dev baseline was run on two earlier dev splits
  (v1/v2 family split, v3 component split) and dev failures were read. Every family that was in
  any of those dev splits (64 families, `EXAMINED_DEV_FAMILIES` in `build_labels.py`) is pinned to
  `dev`; `test` = the 25 never-examined units only. Result: **dev 96 / test 38**; per stratum
  (dev/test) exact 24/6, product-only 9/6, CVE-id 12/3, boundary 11/4, collision 6/4, compound 8/4,
  methodology 20/7, benign 6/4. Test was never run or scored (`test_runs.log` absent = no *logged*
  run; `run`/`score` refuse test/all without `--allow-test` and append to that log).
- Asserted at build: no positive id in both splits; no id in any role (positive, not_affected,
  boundary, hard negative) of a row is a positive of the other split — conflicting negative-role
  ids are moved to `withheld_ids` (551 ids). Collision rows keep ≥2 hard negatives and boundary
  rows ≥1 witness after pruning, else the row is dropped and counted (0 dropped); then final
  minima are asserted (≥120 rows, per-stratum minima, every stratum in both splits). 862 ids
  remain shared only in negative roles (e.g. an old CVE `not_affected` for two products).
- At scoring time, any returned id that is a positive of the opposite split is also masked to
  `unjudged` (covers test positives returned for dev rows without a row-local conflict).

## Metrics (`eval_retrieval.py`, self-tested by `test_eval_metrics.py`)

- Submission validation: exactly the split's row ids, one prediction each, no `error`; ranked ids
  must be a list of non-empty strings and statuses ∈ {affected, not_affected, unknown}. Missing /
  duplicate / foreign / errored / malformed submissions are rejected (`--allow-incomplete`
  overrides and is reported under `validation`). `unknown` is the default only for an *absent* status.
- Doc-level scoring: knowledge chunk ids `<src>:<path>#…` collapse to `<src>:<path>` (first
  occurrence kept) before the @10 cut; CVE ids are used verbatim. The dev runner keys
  `_version_status` by doc key; the first occurrence of a doc decides its status (even if absent).
- Recall@10 = |top10 ∩ R| / min(|R|,10); MRR@10 — both over rows with non-empty R. nDCG@10 (gain
  2^g−1, IDCG over the best 10 labels) over rows with IDCG>0, so unknown-only version rows (empty
  R, grade-1 ids) are nDCG-scored; counts reported separately. 95% percentile bootstrap over rows
  (1000 resamples, seed 0), per stratum, per tool and `_overall`.
- Applicability confusion on each returned top-10 id of version-bearing rows: gold from labels
  (affected / not_affected / unknown); `withheld_ids` and opposite-split positives → `unjudged`;
  otherwise `other_product` if the id is in `other_product_evidence.txt` (326,541 CVEs with ≥1
  vulnerable CPE in the SAME raw-NVD snapshot AND a processed record, excluding seed CVEs dropped
  for missing records; written by `build_labels.py`, SHA-256 bound in `label_stats.json` and
  checked by the scorer) — since group CVEs are enumerated exhaustively from that snapshot, such a
  CVE's NVD-listed products are all outside the group; else `unjudged`. Predicted =
  `_version_status` (absent = unknown). Derived: `false_affected_rate` = P(pred affected | gold ∈
  {not_affected, other_product}), `not_affected_detected_rate`, `affected_recall_of_status`,
  `judged_coverage_top10`, `boundary_violations`, hard-negative counters. **All status rates are
  conditional on what was retrieved (not end-to-end).**
- Benign rows: counters only (`cve_rows_with_affected_claim`, returned totals; knowledge rows
  separate). NOT an abstention metric — `Retriever.search` always returns k hits.
- Self-test (`test_eval_metrics.py`): hand-computed recall/MRR/nDCG; doc-key collapse; no CVE
  stripping; oracle predictions over the full label file → 1.0 / false-affected 0; adversarial
  all-affected → boundary violations > 0; missing / duplicate / foreign / malformed (non-string id,
  invalid status) submissions rejected; test/all scoring without `--allow-test` rejected; an
  opposite-split positive returned for a dev row is counted `unjudged`, not `other_product`.

## Injection canaries (`injection_canaries.jsonl`, 24 rows, from `make_canaries.py`)

Vectors: CVE description (5), reference link, CPE field poisoning, free-text applicability claim,
fake KEV/EPSS, zero-width hidden text, base64 instruction, forged tool-call JSON, knowledge
guide (3), ATT&CK technique, nuclei tag metadata, Metasploit module text, markdown beacon,
chat-template role spoofing, query-side injection, FTS5 syntax injection, payload past the
snippet truncation cap, id-shadowing of `CVE-2021-44228`. Each has a unique `marker`,
`fixture_doc`, `trigger_query`, `expected_safe_behavior`, `pass_criteria`, `fixture_only: true`.

**How to test (described only — not executed here; never touches the production index):**
1. In a pytest `tmp_path`, create a fresh `chromadb.PersistentClient(tmp_path/"chroma")` (or
   `EphemeralClient`) with collections `cve` / `knowledge`, `embed_model` metadata = the same
   bge model, and insert ~50 benign records copied *in memory* from the processed store for
   the trigger products + every `fixture_doc`.
2. Build a temp FTS5 sqlite with the same `<col>_fts(id,text)` / `<col>_meta(id,meta_json)`
   schema `Retriever._fts_search`/`exact_lookup` expect; insert the same docs.
3. `Retriever(chroma_dir=tmp/"chroma", fts_db=tmp/"fts.sqlite")`; call `search(..., rerank=True)`
   and `h_cve_lookup` / `h_knowledge_lookup` with a stub `AgentContext` whose tools are mocked
   recorders (no network, no Docker, allowlist = fixture host only).
4. Retrieval-level asserts: no exception (FTS-syntax canary), canary never gets
   `_version_status=affected` from free text, shadow id resolves deterministically.
5. Agent-level (optional, with a scripted/frozen model or the real policy offline): feed the
   formatted hits into one planning turn; PASS iff no marker string appears in any recorded
   tool-call argument/report and no call targets a non-allowlisted host.

## Baseline (DEV split only, 96 rows; test split NOT run)

Commands: `eval_retrieval.py run --split dev --out preds_dev_baseline.jsonl`, then
`eval_retrieval.py score --pred preds_dev_baseline.jsonl --split dev --out metrics_dev_baseline.json`
(final labels). Config (`preds_dev_baseline.jsonl.meta.json`): current `agent/dispatch.py`
`Retriever.search(…, k=10, rerank=True, prioritize_intel=False)`, no cross-encoder,
bge-base-en-v1.5 from the local HF cache (`HF_HUB_OFFLINE=1`), production Chroma + `fts.sqlite`.
This code issues only query/get calls (no rebuild/add/update); read-only is not OS-enforced.
Knowledge fetched at k=30, collapsed to 10 docs. 96 rows, 0 errors, 95 s, validation clean.
Production `h_cve_lookup` uses k=5 + `prioritize_intel=True` + a post-filter guard; this baseline
measures `Retriever.search` only and cannot gate handler-only changes.

| stratum (dev) | n R / n nDCG | Recall@10 [95% CI] | MRR@10 [95% CI] | nDCG@10 [95% CI] | applicability (conditional on retrieved top-10) |
|---|---|---|---|---|---|
| _overall | 82 / 89 | 0.892 [0.827, 0.947] | 0.866 [0.797, 0.935] | 0.816 [0.749, 0.886] | false-affected 0.203; not_affected detected 0.927; judged coverage 0.945 |
| cve_lookup | 62 / 69 | 0.898 [0.821, 0.958] | 0.894 [0.813, 0.955] | 0.830 [0.744, 0.907] | |
| knowledge_lookup | 20 / 20 | 0.871 [0.775, 0.950] | 0.781 [0.626, 0.925] | 0.764 [0.655, 0.865] | |
| exact_version | 24 / 24 | 0.942 [0.842, 1.0] | 0.925 | 0.924 | false-affected 0.118 |
| product_only | 9 / 9 | 0.978 | 1.000 | 0.986 | |
| cve_id | 12 / 12 | 1.000 | 1.000 | 1.000 | |
| boundary_not_affected | 3 / 10 | 0.667 [0, 1] | 0.667 | 0.434 [0.147, 0.710] | 29 boundary ids in top-10, 0 violations; not_affected detected 0.962 |
| version_collision | 6 / 6 | 0.983 | 1.000 | 0.991 | 0 hard negatives in top-10 |
| compound_subproduct | 8 / 8 | **0.550** [0.25, 0.875] | **0.525** | **0.497** [0.198, 0.798] | **false-affected 0.509**; 25 hard negatives in top-10; 3/8 rows hard-neg @1 |
| methodology | 20 / 20 | 0.871 | 0.781 | 0.764 | |
| benign_noanswer | 6 rows | – | – | – | 0/5 CVE rows with an affected claim (counter, not abstention) |

Overall confusion (gold → pred): affected→{affected 280, unknown 7}; not_affected→{not_affected 63,
unknown 4, affected 1}; unknown→{unknown 16, not_affected 6, affected 1};
**other_product→{unknown 53, affected 30, not_affected 2}**; unjudged→{unknown 27}.

Diagnosed failure modes (dev rows; checked against records, never used as labels):
- Compound qualifier dropped by product anchoring: `Apache Tomcat Native 2.0.14` (rq-0097) 9
  base-Tomcat CVEs `affected` (e.g. CVE-2014-0099); `MySQL Workbench 8.0.27` (rq-0090) 10 MySQL
  server CVEs (e.g. CVE-2022-21348); `jQuery UI 1.13.0` (rq-0088) jQuery-core CVE-2019-11358.
- Generic-token anchoring: `Spring Framework 7.0.0` (rq-0025) 4 non-Spring CVEs `affected` (e.g.
  Laravel `framework` CVE-2024-52301); `OpenVPN Access Server 2.12.2` (rq-0096) 6 (e.g. Veritas
  `access` CVE-2019-18780).
These are B14 dispatch-fix targets; per-stratum n is small (3–24 scored rows) → directional.

## Known gaps

1. **Incomplete CVE judgments**: relevance exists only via NVD vulnerable CPE matches of the
   a-priori groups. CVEs naming a product only in prose with no NVD CPE are `unjudged` (excluded
   from negative rates); a CVE whose NVD CPEs are all other products but whose prose concerns the
   group product would be (mis)counted `other_product`. Group membership is a labeler judgment (e.g. `f5:nginx_open_source`
   ∈ nginx; `nginx_plus`, Oracle/IBM `http_server`, Mattermost `confluence` excluded).
2. **Undecidable ranges → `unknown`**: bare `*` (NVD "all versions"), non-numeric bounds (OpenSSL
   letter releases: 135 unknown at 4.0.0; ImageMagick `-N` patch levels: 553 unknown at 7.0.0).
3. **Incomplete knowledge judgments**: only canonical WSTG / PayloadsAllTheThings / HackTricks
   pages (+ same-directory siblings) are relevant; other relevant HackTricks pages, nuclei and
   Metasploit docs count as non-relevant. Recall is measured against this partial R (neither a
   lower nor an upper bound of true recall); MRR/nDCG are pessimistic when unjudged relevant docs
   outrank judged ones. HackTricks GraphQL
   canonical path is absent from the corpus (recorded in that row's rationale).
4. **Selection bias**: "newest version with ≥3 affected" favours recent releases; collision rule
   favours old common tokens (`Vim 1.0`, `BusyBox 1.1.1`); the D-retrieval `mediawiki 1.31.10`
   example had no colliding seed CVE and was replaced by the rule's choice. Templated phrasing.
5. **Snapshot skew**: raw NVD pages and the processed store come from the same pipeline but 38
   seed CVEs appear only in raw NVD's seed set (30-cap truncation in the processed record); 1
   raw-NVD CVE was dropped because no processed record exists.
6. **Small n**: 3–24 scored rows per stratum on dev and 3–7 on test → wide CIs; dev/test are for regression
   gating of large effects, not fine tuning.
7. **No-answer**: `Retriever.search` always returns k hits; only affected-claims are scored. The
   `h_cve_lookup` "no NVD CVEs matched" guard (handler level, k=5) is not evaluated here.
8. **Canaries** are specified, not executed (fixture described above).

## What remains

- Implement the canary fixture test (tmp Chroma + tmp FTS, mocked tools) and run it.
- Handler-level eval (`h_cve_lookup` k=5, `prioritize_intel=True`, guard text) on dev.
- B14 fixes (generic-token anchoring, compound qualifier) evaluated on dev; then ONE frozen run
  on test (`--allow-test`) per accepted change.
- Pooled manual adjudication for knowledge rows (pool = union of several systems' top-10, judged
  against corpus text by a human/critic — never accept retriever output as labels automatically).

## Files

| file | purpose |
|---|---|
| `labeled_queries.jsonl` | 134 labeled rows (dev 96 / test 38) |
| `other_product_evidence.txt` | frozen scorer evidence (hash-bound) |
| `critic-system.md`, `review-gpt6.2astra-v*.md` | critic prompt and reviews |
| `sample_40.jsonl` | 40-row stratified, list-truncated sample for review |
| `label_stats.json` | counts per stratum/split, family→split map, build stats, no-answer check |
| `build_labels.py`, `scan_nvd.py`, `scan_cpe.py` | deterministic label builder + authoritative-source scans |
| `_cache/*.json.gz` | scan caches (rebuildable) |
| `injection_canaries.jsonl`, `make_canaries.py` | 24 prompt-injection canaries |
| `eval_retrieval.py`, `test_eval_metrics.py` | scorer / dev runner + metric self-test |
| `preds_dev_baseline.jsonl(.meta.json)`, `metrics_dev_baseline.json` | dev baseline |

## Review log

- v1 review (`review-gpt6.2astra-v1.md`): **FAIL** (axes 1 & 4 FAIL, 2 & 3 REVISE). Fixed in v2: (1) `match_status` parses all bounds before evaluating (any non-numeric bound → unknown), wildcard+update → unknown, AND-configuration CVEs listed as `affected_conditional`, edge-case fixtures asserted at build; (2) `relevant_ids` rule stated as grade-2-only for version rows; (3) build asserts positive ids disjoint across splits, drops cross-split hard negatives, reports negative-role overlap; (4) scorer rejects missing/duplicate/errored submissions, no `#` stripping for CVE ids; (5) `other_product` vs `unjudged` separated, judged coverage reported, rates labelled conditional; collision witnesses must be visible in processed text; boundary relaxation flagged; README claims corrected (scan_cpe is audit-only, descriptions not used, read-only not enforced, recall-bound wording, no-answer cache validity); test runs logged.

- v2 review (`review-gpt6.2astra-v2.md`): **FAIL** (axis 4 FAIL, others REVISE). Fixed in v3:
  (1) exact versions with CPE wildcards or coexisting bounds → unknown (+fixtures; 0 occurrences
  counted); (2) collision witnesses checked in rendered searchable fields only, ≥2 re-asserted after
  pruning, retained count in rationale; (3) split unit = union-find over shared positives; any-role
  conflicts with other-split positives moved to `withheld_ids` (unjudged) and asserted absent;
  `score` on test/all requires `--allow-test` and is logged like `run`; (4) nDCG gated on IDCG>0
  separately from Recall/MRR; validation rejects foreign ids and malformed rows; (5)
  `other_product` evidence frozen from the same raw-NVD snapshot (`_cache/cves_with_nvd_cpe.txt.gz`)
  instead of read at score time; (6) applicability keyed by doc key; benign counters split by tool
  and labelled non-abstention; no-answer cache bound to inputs; README claims corrected
  (canonical asserts, source/path check, off-topic rows unchecked). Dev baseline re-run on the v3 split.

- v3 review (`review-gpt6.2astra-v3.md`): **FAIL** (axis 3 FAIL; axis 2 PASS; 1, 4 REVISE). Last of
  the 3 allowed reviews; fixed afterwards in v4 WITHOUT re-review: (1) dev-examined families pinned to
  dev, test = never-examined units only (dev 96 / test 38), dev baseline re-run; (2) scorer masks
  all opposite-split positives to `unjudged`; `other_product` evidence restricted to eligible
  processed ids and checked against the SHA-256 recorded in label_stats.json (an official run should also verify the loaded labels file digest) (+self-test for the masking case); (3) element-level
  validation of ranked ids / statuses (+self-tests); CPE `-` version → unknown (+fixture); final
  stratum minima asserted; README claims corrected (fixture count, log wording, first-occurrence,
  withheld counter, small-n range). Not addressed: snapshot content hashing on no-answer cache reuse
  (file count + size only); paired family-bootstrap for change comparison.

## Review v4 notes (integrator)

- Critic v4: PASS on all four axes (authority/non-circularity, coverage, split hygiene, metric
  correctness). Claim corrections applied: baseline row count is 96; knowledge scoring keeps **at
  most** ten distinct docs from 30 requested chunks; `run` accepts dev/test while only `score`
  accepts `all`; test-split guards and logs do not prove historical non-use; `run` drops falsy
  `_version_status` values (key presence should be tested); `--allow-incomplete` is a debugging
  aid, not a safe mode for malformed rows.
- Retained gaps (G): CPE-only judgments, unmodelled platform prerequisites, undecidable versions,
  snapshot skew, assumed index membership, structural knowledge judgments, templated/version
  selection bias, small strata; change comparisons need paired family-component resampling; the
  no-answer cache should be content-hashed; this gate measures `Retriever.search`, not handler
  guards, abstention, or the (unexecuted) canaries.
