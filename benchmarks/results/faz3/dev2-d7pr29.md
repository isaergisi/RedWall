| tool | level | TP | FN | FP | TN | precision | recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| d7pr28 | file | 20 | 13 | 8 | 20 | 0.71 | 0.61 | 0.66 |
| d7pr28 | vuln | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d7pr28 | exact | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d7pr28 | flow | 13 | 20 | 2 | 26 | 0.87 | 0.39 | 0.54 |
| d7pr29 | file | 20 | 13 | 8 | 20 | 0.71 | 0.61 | 0.66 |
| d7pr29 | vuln | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d7pr29 | exact | 20 | 13 | 7 | 21 | 0.74 | 0.61 | 0.67 |
| d7pr29 | flow | 13 | 20 | 2 | 26 | 0.87 | 0.39 | 0.54 |

d7pr28: 672 findings on the vulnerable trees, 83 s; d7pr29: 672 findings on the vulnerable trees, 85 s
FP/TN come from the fixed trees: precision here is case-level against the fixed release.

| case | advisory | CWE | d7pr28 | d7pr29 |
| --- | --- | --- | --- | --- |
| aitgui-script | GHSA-jrjx-9jjw-747m | 22 | high, #1/2 P2, cleared after fix | high, #1/2 P2, cleared after fix |
| rembg-sam-model | GHSA-qr6x-7v33-6qmg | 22 | missed | missed |
| rembg-url | GHSA-55v6-g8pm-pw4c | 918 | high, #1/1 P1, still flagged after fix | high, #1/1 P1, still flagged after fix |
| khoj-home | GHSA-62mm-xwmv-crhg | 22 | high, #1/34 P1, cleared after fix | high, #1/34 P1, cleared after fix |
| opencve-webhook | GHSA-ch3g-4xvr-674q | 918 | missed | missed |
| chainlit-mcp-stdio | GHSA-w3fx-mc44-mf6j | 78 | high, #1/8 P1, still flagged after fix | high, #1/8 P1, still flagged after fix |
| chainlit-mcp-http | GHSA-hvfh-5mj3-5f3j | 918 | high, #4/8 P1, still flagged after fix | high, #4/8 P1, still flagged after fix |
| contextforge-ssti | GHSA-vwf3-4xxj-qg6h | 1336 | missed | missed |
| atomicagents-dashboard | GHSA-rm43-82j9-r4mj | 22 | high, #1/19 P1, cleared after fix | high, #1/19 P1, cleared after fix |
| flyto-callback | GHSA-jx74-cqjv-2c67 | 918 | high, #3/48 P1, still flagged after fix | high, #3/48 P1, still flagged after fix |
| changedetection-watch-url | GHSA-3c45-4pj5-ch7m | 918 | missed | missed |
| astrbot-post-file | GHSA-f63h-wc26-pmvc | 22 | high, #6/102 P1, cleared after fix | high, #6/102 P1, cleared after fix |
| pipecat-files | GHSA-3363-2ph6-35wh | 22 | high, #1/3 P1, cleared after fix | high, #1/3 P1, cleared after fix |
| firefighter-jira-bot | GHSA-fqvv-jvhr-g5jc | 918 | high, #1/4 P1, still flagged after fix | high, #1/4 P1, still flagged after fix |
| pygeoapi-stac-path | GHSA-f6pr-83pg-ghh6 | 22 | missed | missed |
| pygeoapi-subscriber | GHSA-jgvc-94c8-3chc | 918 | medium, #2/20 P2, still flagged after fix | medium, #2/20 P2, still flagged after fix |
| gramps-zip-slip | GHSA-m5gr-86j6-99jp | 22 | missed | missed |
| mesop-exec-py | GHSA-gjgx-rvqr-6w6v | 94 | missed | missed |
| bentoml-pickle-body | GHSA-33xw-247w-6hmc | 502 | high, #1/22 P1 | high, #1/22 P1 |
| bentoml-url-download | GHSA-mrmq-3q62-6cc8 | 918 | high, #4/22 P1, still flagged after fix | high, #4/22 P1, still flagged after fix |
| datasette-slash-redirect | GHSA-w832-gg5g-x44m | 601 | missed | missed |
| docmerge-ssti | GHSA-v5gf-r78h-55q6 | 1336 | missed | missed |
| fugue-rpc-pickle | GHSA-xv5p-fjw5-vrj6 | 502 | high, #1/9 P1 | high, #1/9 P1 |
| llamafactory-train-cmd | GHSA-hj3w-wrh4-44vp | 78 | medium, #5/16 P2, cleared after fix | medium, #5/16 P2, cleared after fix |
| lightrag-upload | GHSA-v9w6-9hq9-33ch | 22 | high, #1/18 P1, cleared after fix | high, #1/18 P1, cleared after fix |
| dbgpt-doc-upload | GHSA-j9g7-mqhh-9hxf | 22 | high, #1/3 P1, cleared after fix | high, #1/3 P1, cleared after fix |
| astrbot-get-file | GHSA-cq37-g2qp-3c2p | 22 | high, #2/38 P1, cleared after fix | high, #2/38 P1, cleared after fix |
| rdiffweb-static | GHSA-hrrm-895h-xh34 | 22 | high, #1/19 P1, cleared after fix | high, #1/19 P1, cleared after fix |
| dtale-web-upload | GHSA-7hfx-h3j3-rwq4 | 918 | missed | missed |
| arches-dropdown-sql | GHSA-gmpq-xrxj-xh8m | 89 | high, #1/17 P1, cleared after fix | high, #1/17 P1, cleared after fix |
| scancodeio-docker-fetch | GHSA-2ggp-cmvm-f62f | 77 | missed | missed |
| consoleme-git-checkout | GHSA-3783-62vc-jr7x | 77 | missed | missed |
| dbgpt-chart-sql | GHSA-7gj6-22m4-qfhx | 89 | missed | missed |

d7pr28: 20/33 detected (20 at an advisory-specific sink); d7pr29: 20/33 detected (20 at an advisory-specific sink)
