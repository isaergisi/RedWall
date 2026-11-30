| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr29 | file | 20 | 13 | 8 | 20 | 0.71 | 0.61 | 0.66 |
| d7pr29 | vuln | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d7pr29 | exact | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d7pr29 | flow | 13 | 20 | 2 | 26 | 0.87 | 0.39 | 0.54 |
| d8pr30 | file | 20 | 13 | 8 | 20 | 0.71 | 0.61 | 0.66 |
| d8pr30 | vuln | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d8pr30 | exact | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d8pr30 | flow | 13 | 20 | 2 | 26 | 0.87 | 0.39 | 0.54 |

d7pr29: 672 findings on the vulnerable trees, 110 s, 636 items when each group of one flow counts once; d8pr30: 669 findings on the vulnerable trees, 111 s, 633 items when each group of one flow counts once
FP/TN come from the fixed trees: precision here is case-level against the fixed release.
