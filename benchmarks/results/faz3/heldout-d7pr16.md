held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr15 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr15 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d7pr15 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d7pr15 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |
| d7pr16 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr16 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d7pr16 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d7pr16 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |

d7pr15: 402 findings on the vulnerable trees, 50 s, 392 items when each group of one flow counts once; d7pr16: 403 findings on the vulnerable trees, 49 s, 393 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
