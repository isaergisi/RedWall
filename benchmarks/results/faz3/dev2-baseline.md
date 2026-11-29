| tool | level | TP | FN | FP | TN | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|
| main | file | 9 | 24 | 4 | 24 | 0.69 | 0.27 | 0.39 |
| main | vuln | 8 | 25 | 1 | 27 | 0.89 | 0.24 | 0.38 |
| main | exact | 8 | 25 | 1 | 27 | 0.89 | 0.24 | 0.38 |
| main | flow | 4 | 29 | 0 | 28 | 1.00 | 0.12 | 0.22 |

main: 627 findings on the vulnerable trees, 77 s
FP/TN come from the fixed trees: precision here is case-level against the fixed release.

| case | advisory | CWE | main |
|---|---|---|---|
| aitgui-script | GHSA-jrjx-9jjw-747m | 22 | missed |
| rembg-sam-model | GHSA-qr6x-7v33-6qmg | 22 | missed |
| rembg-url | GHSA-55v6-g8pm-pw4c | 918 | missed |
| khoj-home | GHSA-62mm-xwmv-crhg | 22 | missed |
| opencve-webhook | GHSA-ch3g-4xvr-674q | 918 | missed |
| chainlit-mcp-stdio | GHSA-w3fx-mc44-mf6j | 78 | missed |
| chainlit-mcp-http | GHSA-hvfh-5mj3-5f3j | 918 | missed |
| contextforge-ssti | GHSA-vwf3-4xxj-qg6h | 1336 | missed |
| atomicagents-dashboard | GHSA-rm43-82j9-r4mj | 22 | missed |
| flyto-callback | GHSA-jx74-cqjv-2c67 | 918 | missed |
| changedetection-watch-url | GHSA-3c45-4pj5-ch7m | 918 | missed |
| astrbot-post-file | GHSA-f63h-wc26-pmvc | 22 | missed |
| pipecat-files | GHSA-3363-2ph6-35wh | 22 | high, #1/2 P2, cleared after fix |
| firefighter-jira-bot | GHSA-fqvv-jvhr-g5jc | 918 | missed |
| pygeoapi-stac-path | GHSA-f6pr-83pg-ghh6 | 22 | missed |
| pygeoapi-subscriber | GHSA-jgvc-94c8-3chc | 918 | medium, #2/20 P2, still flagged after fix |
| gramps-zip-slip | GHSA-m5gr-86j6-99jp | 22 | missed |
| mesop-exec-py | GHSA-gjgx-rvqr-6w6v | 94 | missed |
| bentoml-pickle-body | GHSA-33xw-247w-6hmc | 502 | high, #1/15 P1 |
| bentoml-url-download | GHSA-mrmq-3q62-6cc8 | 918 | missed |
| datasette-slash-redirect | GHSA-w832-gg5g-x44m | 601 | missed |
| docmerge-ssti | GHSA-v5gf-r78h-55q6 | 1336 | missed |
| fugue-rpc-pickle | GHSA-xv5p-fjw5-vrj6 | 502 | missed |
| llamafactory-train-cmd | GHSA-hj3w-wrh4-44vp | 78 | medium, #5/11 P2, cleared after fix |
| lightrag-upload | GHSA-v9w6-9hq9-33ch | 22 | high, #1/18 P1, cleared after fix |
| dbgpt-doc-upload | GHSA-j9g7-mqhh-9hxf | 22 | high, #1/3 P1, cleared after fix |
| astrbot-get-file | GHSA-cq37-g2qp-3c2p | 22 | high, #2/34 P1, cleared after fix |
| rdiffweb-static | GHSA-hrrm-895h-xh34 | 22 | missed |
| dtale-web-upload | GHSA-7hfx-h3j3-rwq4 | 918 | missed |
| arches-dropdown-sql | GHSA-gmpq-xrxj-xh8m | 89 | high, #1/12 P1, cleared after fix |
| scancodeio-docker-fetch | GHSA-2ggp-cmvm-f62f | 77 | missed |
| consoleme-git-checkout | GHSA-3783-62vc-jr7x | 77 | missed |
| dbgpt-chart-sql | GHSA-7gj6-22m4-qfhx | 89 | missed |

main: 8/33 detected (8 at an advisory-specific sink)

