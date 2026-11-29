| scenario | d7pr15 vuln (file/vuln/exact/flow) | d7pr15 safe | d7pr16 vuln (file/vuln/exact/flow) | d7pr16 safe |
| --- | --- | --- | --- | --- |
| s01_three_files | xxxx | quiet | xxxx | quiet |
| s02_relative_imports | xxxx | quiet | xxxx | quiet |
| s03_src_layout | xxxx | quiet | xxxx | quiet |
| s04_init_reexport | xxxx | quiet | xxxx | quiet |
| s05_factory | xxxx | quiet | xxxx | quiet |
| s06_inheritance | xxxx | quiet | xxxx | quiet |
| s07_self_method | xxxx | FLAGGED | xxxx | FLAGGED |
| s08_sanitizer_other_file | xxxx | quiet | xxxx | quiet |
| s09_validator_helper | xxxx | quiet | xxxx | quiet |
| s10_cyclic_import | xxxx | FLAGGED | xxxx | FLAGGED |
| s11_recursion | xxxx | quiet | xxxx | quiet |
| s13_fastapi_typed_param | xxxx | quiet | xxxx | quiet |
| s14_grpc_servicer | xxxx | quiet | xxxx | quiet |
| s15_syntax_error_file | xxxx | quiet | xxxx | quiet |

| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr15 | file | 14 | 0 | 2 | 12 | 0.88 | 1.00 | 0.93 |
| d7pr15 | vuln | 14 | 0 | 2 | 12 | 0.88 | 1.00 | 0.93 |
| d7pr15 | exact | 14 | 0 | 0 | 14 | 1.00 | 1.00 | 1.00 |
| d7pr15 | flow | 14 | 0 | 0 | 14 | 1.00 | 1.00 | 1.00 |
| d7pr16 | file | 14 | 0 | 2 | 12 | 0.88 | 1.00 | 0.93 |
| d7pr16 | vuln | 14 | 0 | 2 | 12 | 0.88 | 1.00 | 0.93 |
| d7pr16 | exact | 14 | 0 | 0 | 14 | 1.00 | 1.00 | 1.00 |
| d7pr16 | flow | 14 | 0 | 0 | 14 | 1.00 | 1.00 | 1.00 |


s12_getattr_dispatch (d7pr15): reported without certainty; safe twin flagged

s12_getattr_dispatch (d7pr16): reported without certainty; safe twin flagged


