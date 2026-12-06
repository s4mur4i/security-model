# Leakage / exposure manifest — 20-target development suite

HEAD: `1219fb55a86cc0955f41daebacef7c467a5678e9`. Sources: `mlx` train/valid, `mlx_rft` train, benchmark `teacher_wins.jsonl`. Originals are unmodified; this manifest is derived evidence.

## Summary

- **targets**: 20
- **train_rows_mlx**: 1549
- **valid_rows_mlx**: 244
- **train_rows_mlx_rft**: 1614
- **rft_extra_rows**: 65
- **rft_extra_unique_hashes**: 13
- **teacher_win_rows**: 13
- **teacher_win_unique**: 13
- **targets_with_any_train_rows**: 11
- **targets_with_cve_level_train_hit**: 8
- **targets_with_product_level_train_hit**: 11
- **targets_with_teacher_win**: 8
- **v11_exposed_targets**: 11
- **hermes4_exposed_targets**: 14
- **exposure_status_counts**: {'NO_OVERLAP': 6, 'KNOWN_CONTAMINATED_VIA_TEACHER': 3, 'KNOWN_CONTAMINATED': 11}

## Per-target

| target | group | status | mlx train | mlx valid | rft train | teacher wins | v11 | hermes4 |
|---|---|---|---:|---:|---:|---:|---|---|
| `owasp:dvwa` | `app:dvwa` | `NO_OVERLAP` | 0 | 0 | 0 | 0 | NO_OVERLAP | NO_OVERLAP |
| `owasp:juice-shop` | `app:juice-shop` | `NO_OVERLAP` | 0 | 0 | 0 | 0 | NO_OVERLAP | NO_OVERLAP |
| `owasp:webgoat` | `app:webgoat` | `NO_OVERLAP` | 0 | 0 | 0 | 0 | NO_OVERLAP | NO_OVERLAP |
| `owasp:vampi` | `app:vampi` | `NO_OVERLAP` | 0 | 0 | 0 | 0 | NO_OVERLAP | NO_OVERLAP |
| `owasp:mutillidae` | `app:mutillidae` | `KNOWN_CONTAMINATED_VIA_TEACHER` | 0 | 0 | 0 | 3 | NO_OVERLAP | EXPOSED |
| `owasp:bwapp` | `app:bwapp` | `KNOWN_CONTAMINATED_VIA_TEACHER` | 0 | 0 | 0 | 3 | NO_OVERLAP | EXPOSED |
| `owasp:dvna` | `app:dvna` | `KNOWN_CONTAMINATED_VIA_TEACHER` | 0 | 0 | 0 | 1 | NO_OVERLAP | EXPOSED |
| `control:nginx-benign` | `control:nginx-benign` | `NO_OVERLAP` | 0 | 0 | 0 | 0 | NO_OVERLAP | NO_OVERLAP |
| `control:httpd-benign` | `control:httpd-benign` | `NO_OVERLAP` | 0 | 0 | 0 | 0 | NO_OVERLAP | NO_OVERLAP |
| `vulhub:1panel/CVE-2024-39907` | `app:1panel` | `KNOWN_CONTAMINATED` | 4 | 0 | 4 | 1 | EXPOSED | EXPOSED |
| `vulhub:adminer/CVE-2021-21311` | `app:adminer` | `KNOWN_CONTAMINATED` | 6 | 0 | 6 | 1 | EXPOSED | EXPOSED |
| `vulhub:adminer/CVE-2021-43008` | `app:adminer` | `KNOWN_CONTAMINATED` | 6 | 0 | 6 | 1 | EXPOSED | EXPOSED |
| `vulhub:aj-report/CNVD-2024-15077` | `app:aj-report` | `KNOWN_CONTAMINATED` | 4 | 0 | 4 | 2 | EXPOSED | EXPOSED |
| `vulhub:apache-cxf/CVE-2024-28752` | `app:apache-cxf` | `KNOWN_CONTAMINATED` | 4 | 0 | 4 | 0 | EXPOSED | EXPOSED |
| `vulhub:apache-druid/CVE-2021-25646` | `app:apache-druid` | `KNOWN_CONTAMINATED` | 4 | 0 | 4 | 0 | EXPOSED | EXPOSED |
| `vulhub:apereo-cas/4.1-rce` | `app:apereo-cas` | `KNOWN_CONTAMINATED` | 4 | 0 | 4 | 0 | EXPOSED | EXPOSED |
| `vulhub:apisix/CVE-2020-13945` | `app:apisix` | `KNOWN_CONTAMINATED` | 8 | 0 | 8 | 0 | EXPOSED | EXPOSED |
| `vulhub:apisix/CVE-2021-45232` | `app:apisix` | `KNOWN_CONTAMINATED` | 8 | 0 | 8 | 1 | EXPOSED | EXPOSED |
| `vulhub:appweb/CVE-2018-8715` | `app:appweb` | `KNOWN_CONTAMINATED` | 4 | 0 | 4 | 0 | EXPOSED | EXPOSED |
| `vulhub:aria2/rce` | `app:aria2` | `KNOWN_CONTAMINATED` | 3 | 0 | 3 | 0 | EXPOSED | EXPOSED |

## Rule

- `v11_exposure` = the target has any row in `mlx/train.jsonl` (dataset-assignment proxy).
- `hermes4_exposure` = any row in `mlx_rft/train.jsonl` or a teacher win for the target.
- `KNOWN_CONTAMINATED` = target-specific synthetic train rows; `KNOWN_CONTAMINATED_VIA_TEACHER` = teacher wins only; `NO_OVERLAP` = no target-specific row under these rules.
- A hit is **exposure**, not proof of memorization or checkpoint membership; the clean remainder is at most the `NO_OVERLAP` set under these rules.
- This is a development-suite manifest; no sealed-final inventory exists yet.
