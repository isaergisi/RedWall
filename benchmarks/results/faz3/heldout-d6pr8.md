held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| d6pr7 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr7 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr7 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr7 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |
| d6pr8 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr8 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr8 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr8 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |

d6pr7: 401 findings on the vulnerable trees, 49 s, 391 items when each group of one flow counts once; d6pr8: 401 findings on the vulnerable trees, 47 s, 391 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
