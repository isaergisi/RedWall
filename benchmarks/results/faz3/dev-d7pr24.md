| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr23 | file | 17 | 0 | 1 | 6 | 0.94 | 1.00 | 0.97 |
| d7pr23 | vuln | 17 | 0 | 1 | 6 | 0.94 | 1.00 | 0.97 |
| d7pr23 | exact | 14 | 3 | 1 | 6 | 0.93 | 0.82 | 0.88 |
| d7pr23 | flow | 9 | 8 | 1 | 6 | 0.90 | 0.53 | 0.67 |
| d7pr24 | file | 17 | 0 | 1 | 6 | 0.94 | 1.00 | 0.97 |
| d7pr24 | vuln | 17 | 0 | 1 | 6 | 0.94 | 1.00 | 0.97 |
| d7pr24 | exact | 14 | 3 | 1 | 6 | 0.93 | 0.82 | 0.88 |
| d7pr24 | flow | 10 | 7 | 1 | 6 | 0.91 | 0.59 | 0.71 |

d7pr23: 822 findings on the vulnerable trees, 27 s, 804 items when each group of one flow counts once; d7pr24: 837 findings on the vulnerable trees, 27 s, 817 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.

| case | advisory | CWE | d7pr23 | d7pr24 |
| --- | --- | --- | --- | --- |
| gerapy-configure | CVE-2021-43857 | 78 | medium, #12/13 P2, cleared after fix | medium, #12/13 P2, cleared after fix |
| gerapy-clone | fixed with CVE-2021-43857 in 0.9.8 | 78 | high, #1/13 P1, cleared after fix | high, #1/13 P1, cleared after fix |
| gerapy-parse | fixed with CVE-2021-43857 in 0.9.8 | 78 | high, #2/13 P1, cleared after fix | high, #2/13 P1, cleared after fix |
| pgadmin-binary-path | CVE-2023-5002 | 78 | high, #1/562 P1, cleared after fix | high, #1/566 P1, cleared after fix |
| pyload-cnl-eval-js | CVE-2023-0297 | 94 | high, #1/41 P1 | high, #1/41 P1 |
| calibreweb-cover-ssrf | CVE-2022-0939 | 918 | high, #16/45 P1, cleared after fix | high, #16/45 P1, cleared after fix |
| openwebui-model-upload | CVE-2024-7034 (rejected by vendor/CNA: admin-only endpoint) | 22 | high, #3/46 P1 | high, #6/50 P1 |
| langflow-validate-exec | CVE-2025-3248 | 94 | high, #1/35 P1, still flagged after fix | high, #1/35 P1, still flagged after fix |
| ray-cpu-profile | CVE-2023-6019 | 78 | high, #2/35 P1, cleared after fix | high, #2/36 P1, cleared after fix |
| archery-101-describe | GHSL-2022-101 | 89 | high, #7/45 P1 | high, #8/51 P1 |
| archery-102-execute-check | GHSL-2022-102 | 89 | high, #5/45 P1 | high, #6/51 P1 |
| archery-103-explain-check | GHSL-2022-103 | 89 | medium, #32/45 P3 | medium, #39/51 P3 |
| archery-104-param-edit | GHSL-2022-104 | 89 | high, #13/45 P1 | high, #14/51 P1 |
| archery-105-table-list | GHSL-2022-105 | 89 | high, #15/45 P1, shared sink only | high, #16/51 P1, shared sink only |
| archery-106-table-info | GHSL-2022-106 | 89 | high, #15/45 P1, shared sink only | high, #16/51 P1, shared sink only |
| archery-107-sqltuning | GHSL-2022-107 | 89 | medium, #40/45 P3 | medium, #34/51 P2 |
| archery-108-explain | GHSL-2022-108 | 89 | high, #15/45 P1, shared sink only | high, #16/51 P1, shared sink only |

d7pr23: 17/17 detected (14 at an advisory-specific sink); d7pr24: 17/17 detected (14 at an advisory-specific sink)
