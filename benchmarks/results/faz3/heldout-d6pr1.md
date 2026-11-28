held-out set, seal verified

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| d5 | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d5 | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d5 | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d5 | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |
| d6pr1-a | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr1-a | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr1-a | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr1-a | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |
| d6pr1-b | file | 5 | 8 | 5 | 8 | 0.50 | 0.39 | 0.43 |
| d6pr1-b | vuln | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr1-b | exact | 4 | 9 | 4 | 9 | 0.50 | 0.31 | 0.38 |
| d6pr1-b | flow | 3 | 10 | 2 | 11 | 0.60 | 0.23 | 0.33 |

d5: 447 findings on the vulnerable trees, 46 s; d6pr1-a: 447 findings on the vulnerable trees, 41 s; d6pr1-b: 447 findings on the vulnerable trees, 41 s
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
