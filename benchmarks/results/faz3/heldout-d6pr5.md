held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| d6pr4 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr4 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr4 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr4 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |
| d6pr5 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr5 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr5 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr5 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |

d6pr4: 446 findings on the vulnerable trees, 42 s, 430 items when each group of one flow counts once; d6pr5: 403 findings on the vulnerable trees, 43 s, 393 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
