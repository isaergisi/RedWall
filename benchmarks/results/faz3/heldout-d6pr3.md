held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| d6pr2 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr2 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr2 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr2 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |
| d6pr3 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr3 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr3 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr3 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |

d6pr2: 447 findings on the vulnerable trees, 48 s, 431 items when each group of one flow counts once; d6pr3: 446 findings on the vulnerable trees, 42 s, 430 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
