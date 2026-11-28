| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| d5 | file | 15 | 2 | 1 | 6 | 0.94 | 0.88 | 0.91 |
| d5 | vuln | 15 | 2 | 1 | 6 | 0.94 | 0.88 | 0.91 |
| d5 | exact | 12 | 5 | 1 | 6 | 0.92 | 0.71 | 0.80 |
| d5 | flow | 8 | 9 | 1 | 6 | 0.89 | 0.47 | 0.61 |
| d6pr1-a | file | 15 | 2 | 1 | 6 | 0.94 | 0.88 | 0.91 |
| d6pr1-a | vuln | 15 | 2 | 1 | 6 | 0.94 | 0.88 | 0.91 |
| d6pr1-a | exact | 12 | 5 | 1 | 6 | 0.92 | 0.71 | 0.80 |
| d6pr1-a | flow | 8 | 9 | 1 | 6 | 0.89 | 0.47 | 0.61 |
| d6pr1-b | file | 15 | 2 | 1 | 6 | 0.94 | 0.88 | 0.91 |
| d6pr1-b | vuln | 15 | 2 | 1 | 6 | 0.94 | 0.88 | 0.91 |
| d6pr1-b | exact | 12 | 5 | 1 | 6 | 0.92 | 0.71 | 0.80 |
| d6pr1-b | flow | 8 | 9 | 1 | 6 | 0.89 | 0.47 | 0.61 |

d5: 826 findings on the vulnerable trees, 23 s; d6pr1-a: 826 findings on the vulnerable trees, 23 s; d6pr1-b: 826 findings on the vulnerable trees, 25 s
FP/TN come from the fixed trees: precision here is case-level against the fixed release.

| case | advisory | CWE | d5 | d6pr1-a | d6pr1-b |
|---|---|---|---|---|---|
| gerapy-configure | CVE-2021-43857 | 78 | medium, #13/14 P2, cleared after fix | medium, #13/14 P2, cleared after fix | medium, #13/14 P2, cleared after fix |
| gerapy-clone | fixed with CVE-2021-43857 in 0.9.8 | 78 | high, #1/14 P1, cleared after fix | high, #1/14 P1, cleared after fix | high, #1/14 P1, cleared after fix |
| gerapy-parse | fixed with CVE-2021-43857 in 0.9.8 | 78 | high, #2/14 P1, cleared after fix | high, #2/14 P1, cleared after fix | high, #2/14 P1, cleared after fix |
| pgadmin-binary-path | CVE-2023-5002 | 78 | high, #1/569 P1, cleared after fix | high, #1/569 P1, cleared after fix | high, #1/569 P1, cleared after fix |
| pyload-cnl-eval-js | CVE-2023-0297 | 94 | missed | missed | missed |
| calibreweb-cover-ssrf | CVE-2022-0939 | 918 | high, #26/45 P1, cleared after fix | high, #13/45 P1, cleared after fix | high, #13/45 P1, cleared after fix |
| openwebui-model-upload | CVE-2024-7034 (rejected by vendor/CNA: admin-only endpoint) | 22 | high, #4/47 P1 | high, #3/47 P1 | high, #3/47 P1 |
| langflow-validate-exec | CVE-2025-3248 | 94 | high, #1/35 P1, still flagged after fix | high, #1/35 P1, still flagged after fix | high, #1/35 P1, still flagged after fix |
| ray-cpu-profile | CVE-2023-6019 | 78 | missed | missed | missed |
| archery-101-describe | GHSL-2022-101 | 89 | medium, #13/49 P1 | medium, #19/49 P2 | high, #8/49 P1 |
| archery-102-execute-check | GHSL-2022-102 | 89 | medium, #11/49 P1 | medium, #17/49 P2 | high, #6/49 P1 |
| archery-103-explain-check | GHSL-2022-103 | 89 | medium, #36/49 P3 | medium, #36/49 P3 | medium, #36/49 P3 |
| archery-104-param-edit | GHSL-2022-104 | 89 | medium, #20/49 P1 | medium, #26/49 P2 | high, #16/49 P1 |
| archery-105-table-list | GHSL-2022-105 | 89 | medium, #22/49 P1, shared sink only | medium, #28/49 P2, shared sink only | high, #18/49 P1, shared sink only |
| archery-106-table-info | GHSL-2022-106 | 89 | medium, #22/49 P1, shared sink only | medium, #28/49 P2, shared sink only | high, #18/49 P1, shared sink only |
| archery-107-sqltuning | GHSL-2022-107 | 89 | medium, #44/49 P3 | medium, #44/49 P3 | medium, #44/49 P3 |
| archery-108-explain | GHSL-2022-108 | 89 | medium, #22/49 P1, shared sink only | medium, #28/49 P2, shared sink only | high, #18/49 P1, shared sink only |

d5: 15/17 detected (12 at an advisory-specific sink); d6pr1-a: 15/17 detected (12 at an advisory-specific sink); d6pr1-b: 15/17 detected (12 at an advisory-specific sink)
