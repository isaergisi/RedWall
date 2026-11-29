held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr23 | file | 7 | 6 | 7 | 6 | 0.50 | 0.54 | 0.52 |
| d7pr23 | vuln | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr23 | exact | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d7pr23 | flow | 4 | 9 | 3 | 10 | 0.57 | 0.31 | 0.40 |
| d7pr24 | file | 8 | 5 | 8 | 5 | 0.50 | 0.61 | 0.55 |
| d7pr24 | vuln | 6 | 7 | 6 | 7 | 0.50 | 0.46 | 0.48 |
| d7pr24 | exact | 6 | 7 | 6 | 7 | 0.50 | 0.46 | 0.48 |
| d7pr24 | flow | 5 | 8 | 4 | 9 | 0.56 | 0.39 | 0.46 |

d7pr23: 406 findings on the vulnerable trees, 53 s, 393 items when each group of one flow counts once; d7pr24: 414 findings on the vulnerable trees, 55 s, 398 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
