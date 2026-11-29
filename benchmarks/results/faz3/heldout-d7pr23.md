held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr22 | file | 7 | 6 | 7 | 6 | 0.50 | 0.54 | 0.52 |
| d7pr22 | vuln | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr22 | exact | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr22 | flow | 4 | 9 | 3 | 10 | 0.57 | 0.31 | 0.40 |
| d7pr23 | file | 7 | 6 | 7 | 6 | 0.50 | 0.54 | 0.52 |
| d7pr23 | vuln | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr23 | exact | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr23 | flow | 4 | 9 | 3 | 10 | 0.57 | 0.31 | 0.40 |

d7pr22: 400 findings on the vulnerable trees, 51 s, 387 items when each group of one flow counts once; d7pr23: 406 findings on the vulnerable trees, 53 s, 393 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
