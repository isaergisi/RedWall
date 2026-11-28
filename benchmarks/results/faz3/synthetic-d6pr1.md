| scenario | d5 vuln (file/vuln/exact/flow) | d5 safe | d6pr1-a vuln (file/vuln/exact/flow) | d6pr1-a safe | d6pr1-b vuln (file/vuln/exact/flow) | d6pr1-b safe |
|---|---|---|---|---|---|---|
| s01_three_files | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s02_relative_imports | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s03_src_layout | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s04_init_reexport | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s05_factory | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s06_inheritance | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s07_self_method | xxxx | FLAGGED | xxxx | FLAGGED | xxxx | FLAGGED |
| s08_sanitizer_other_file | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s09_validator_helper | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s10_cyclic_import | xxxx | FLAGGED | xxxx | FLAGGED | xxxx | FLAGGED |
| s11_recursion | xxxx | quiet | xxxx | quiet | xxxx | quiet |
| s13_fastapi_typed_param | xxxx | FLAGGED | xxxx | FLAGGED | xxxx | FLAGGED |
| s14_grpc_servicer | xxx. | quiet | xxx. | quiet | xxx. | quiet |
| s15_syntax_error_file | xxxx | quiet | xxxx | quiet | xxxx | quiet |

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| d5 | file | 14 | 0 | 3 | 11 | 0.82 | 1.00 | 0.90 |
| d5 | vuln | 14 | 0 | 3 | 11 | 0.82 | 1.00 | 0.90 |
| d5 | exact | 14 | 0 | 1 | 13 | 0.93 | 1.00 | 0.97 |
| d5 | flow | 13 | 1 | 1 | 13 | 0.93 | 0.93 | 0.93 |
| d6pr1-a | file | 14 | 0 | 3 | 11 | 0.82 | 1.00 | 0.90 |
| d6pr1-a | vuln | 14 | 0 | 3 | 11 | 0.82 | 1.00 | 0.90 |
| d6pr1-a | exact | 14 | 0 | 1 | 13 | 0.93 | 1.00 | 0.97 |
| d6pr1-a | flow | 13 | 1 | 1 | 13 | 0.93 | 0.93 | 0.93 |
| d6pr1-b | file | 14 | 0 | 3 | 11 | 0.82 | 1.00 | 0.90 |
| d6pr1-b | vuln | 14 | 0 | 3 | 11 | 0.82 | 1.00 | 0.90 |
| d6pr1-b | exact | 14 | 0 | 1 | 13 | 0.93 | 1.00 | 0.97 |
| d6pr1-b | flow | 13 | 1 | 1 | 13 | 0.93 | 0.93 | 0.93 |

s12_getattr_dispatch (d5): reported without certainty; safe twin flagged

s12_getattr_dispatch (d6pr1-a): reported without certainty; safe twin flagged

s12_getattr_dispatch (d6pr1-b): reported without certainty; safe twin flagged
