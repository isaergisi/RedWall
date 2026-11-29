# Faz 3 D7: ikinci geliştirme seti (dev2) seçim günlüğü

## Neden

D6 boyunca held-out vaka metrikleri hiç değişmedi: 13 vakanın 9'u kaçırılıyor. Protokol held-out vakalarına
bakmayı yasaklıyor. Kaçırmaların nedenini bulmak için held-out'a benzeyen ama ondan bağımsız yeni bir set
gerekiyor. dev2 bu set. Bir geliştirme seti olduğu için kurallar ona bakılarak yazılabilir. Held-out yine
`benchmarks/heldout/cases.json` ve yine yalnızca ölçüm için kullanılıyor.

## Kaynak ve kurallar

Kurallar RedWall bu projelerin hiçbirinde çalıştırılmadan önce yazıldı. Ground truth (kaynak ve sink satırları)
düzeltme commit'inin diff'inden okundu, sonra RedWall çalıştırıldı.

1. **Kaynak:** OSV PyPI dökümündeki GitHub advisory'leri (GHSA), yayın tarihi 2022-06 ve sonrası, düzeltmesi bir
   GitHub commit'i olan.
2. **CWE:** RedWall'un kapsadığı sınıflar: 22, 23, 35, 36, 73 (yol), 77, 78, 88 (komut), 89 (SQL), 94, 95, 1336
   (kod ve şablon), 502 (serileştirme), 918 (SSRF), 79, 80 (XSS), 601 (yönlendirme), 611 (XXE), 90, 643.
3. **Dışarıda bırakılan projeler:** dev setindeki 8 proje (gerapy, pgadmin, pyload, calibre-web, open-webui,
   langflow, ray, archery) ve held-out setindeki 13 proje. Held-out projeleri yalnızca adlarıyla ayıklandı;
   held-out vakalarına, satırlarına ya da sonuçlarına bakılmadı.
4. **Yalnızca web uygulamaları:** saldırgan değeri bir HTTP isteğinden giriyor (Flask, Django, FastAPI, Quart,
   bottle, CherryPy, Tornado, BaseHTTPRequestHandler, ASGI, Gradio). Kütüphane API'si, CLI argümanı, LLM aracı ya da
   MCP aracı argümanıyla giren değerler alınmadı.
5. **Proje başına en çok 2 vaka.**
6. **Ayrıca alınmayanlar:** bypass ya da eksik düzeltme advisory'leri, DNS rebinding ve yönlendirme takibi,
   yalnızca Windows'ta oluşan açıklar, yalnızca ayarla ilgili açıklar (saldırı yöneticinin yazdığı ayara bağlıysa),
   düzeltmesi Python dışında olanlar, çok büyük monorepo'lar, düzeltmesi yalnızca var olan bir doğrulamayı sıkılaştıran
   advisory'ler.
7. **İki katman:** A, 2026'da yayınlananlar; B, 2022-06 ile 2025 arası. Her katmanda yaklaşık 15 vaka.

## Vakalar

33 vaka, 32 proje (pygeoapi, rembg, AstrBot, BentoML ve DB-GPT için iki ayrı sürüm). Her vakanın düzeltme commit'i
`fixed_ref`, onun ilk ebeveyni `ref`.

### Katman A (2026), 18 vaka

| Vaka | Advisory | CWE | Girdi | Not |
|---|---|---|---|---|
| aitgui-script | GHSA-jrjx-9jjw-747m | 22 | bottle formu | `gevent.spawn` ile arka planda çalışan fonksiyon dosyayı açıyor |
| rembg-sam-model | GHSA-qr6x-7v33-6qmg | 22 | FastAPI `extras` JSON | model adı dosya adına giriyor (pooch, onnxruntime) |
| rembg-url | GHSA-55v6-g8pm-pw4c | 918 | FastAPI query | aiohttp `session.get` |
| khoj-home | GHSA-62mm-xwmv-crhg | 22 | FastAPI yol parametresi | `FileResponse` |
| opencve-webhook | GHSA-ch3g-4xvr-674q | 918 | Django formu | URL kaydediliyor, gönderimde `urllib` |
| chainlit-mcp-stdio | GHSA-w3fx-mc44-mf6j | 78 | FastAPI gövdesi (pydantic) | MCP SDK `StdioServerParameters` |
| chainlit-mcp-http | GHSA-hvfh-5mj3-5f3j | 918 | FastAPI gövdesi (pydantic) | MCP SDK `sse_client`, `streamablehttp_client` |
| contextforge-ssti | GHSA-vwf3-4xxj-qg6h | 1336 | FastAPI gövdesi | saklanan şablon, `from_string` |
| atomicagents-dashboard | GHSA-rm43-82j9-r4mj | 22 | `BaseHTTPRequestHandler.path` | `Path.read_bytes` |
| flyto-callback | GHSA-jx74-cqjv-2c67 | 918 | FastAPI gövdesi (pydantic) | aiohttp `session.post` |
| changedetection-watch-url | GHSA-3c45-4pj5-ch7m | 918 | Flask JSON | URL kaydediliyor, arka plandaki fetcher istiyor |
| astrbot-post-file | GHSA-f63h-wc26-pmvc | 22 | Quart dosya yükleme | `file.save` |
| pipecat-files | GHSA-3363-2ph6-35wh | 22 | FastAPI yol parametresi | `FileResponse` |
| firefighter-jira-bot | GHSA-fqvv-jvhr-g5jc | 918 | DRF serializer | httpx istemcisi |
| pygeoapi-stac-path | GHSA-f6pr-83pg-ghh6 | 22 | Flask yol parametresi | yüklenen eklenti (provider) üzerinden |
| pygeoapi-subscriber | GHSA-jgvc-94c8-3chc | 918 | süreç çalıştırma gövdesi | `requests.post` |
| gramps-zip-slip | GHSA-m5gr-86j6-99jp | 22 | yüklenen zip | `ZipFile.extractall` |
| mesop-exec-py | GHSA-gjgx-rvqr-6w6v | 94 | Flask formu | kod dosyaya yazılıp modül olarak yükleniyor |

### Katman B (2022-06 ile 2025), 15 vaka

| Vaka | Advisory | CWE | Girdi | Not |
|---|---|---|---|---|
| bentoml-pickle-body | GHSA-33xw-247w-6hmc | 502 | Starlette isteği | serde sınıfı başlıktan bir sözlükle seçiliyor, `pickle.loads` |
| bentoml-url-download | GHSA-mrmq-3q62-6cc8 | 918 | Starlette isteği | httpx `client.get` |
| datasette-slash-redirect | GHSA-w832-gg5g-x44m | 601 | ASGI `raw_path` | `asgi_send_redirect` |
| docmerge-ssti | GHSA-v5gf-r78h-55q6 | 1336 | DRF ile yüklenen şablon | docxtpl `render`, jinja2 `Environment` |
| fugue-rpc-pickle | GHSA-xv5p-fjw5-vrj6 | 502 | Flask formu | `cloudpickle.loads` |
| llamafactory-train-cmd | GHSA-hj3w-wrh4-44vp | 78 | Gradio callback girdileri | `Popen(..., shell=True)` |
| lightrag-upload | GHSA-v9w6-9hq9-33ch | 22 | FastAPI `UploadFile` | `open(..., "wb")` |
| dbgpt-doc-upload | GHSA-j9g7-mqhh-9hxf | 22 | FastAPI yol ve dosya adı | `makedirs`, `shutil.move` |
| astrbot-get-file | GHSA-cq37-g2qp-3c2p | 22 | Quart query | `open` |
| rdiffweb-static | GHSA-hrrm-895h-xh34 | 22 | CherryPy handler `*args` | `serve_file`; `startswith` kontrolü normalleştirmeden |
| dtale-web-upload | GHSA-7hfx-h3j3-rwq4 | 918 | Flask query (yardımcıdan) | `**kwargs` ile yükleyiciye, `requests.get` |
| arches-dropdown-sql | GHSA-gmpq-xrxj-xh8m | 89 | Django GET | `str.format` ile SQL |
| scancodeio-docker-fetch | GHSA-2ggp-cmvm-f62f | 77 | Django formu, DRF | fetcher URL önekinden seçiliyor, kabukla komut |
| consoleme-git-checkout | GHSA-3783-62vc-jr7x | 77 | Tornado gövdesi (pydantic) | GitPython `checkout` argümanı |
| dbgpt-chart-sql | GHSA-7gj6-22m4-qfhx | 89 | FastAPI `Body` sözlüğü | `connector.query_ex` |

### Düzeltilmiş sürümü olmayan projeler

Beş projede düzeltilmiş ağaç temiz bir negatif değil, bu yüzden `fixed_ref` yok. Bu vakalar yalnızca recall'a
katılıyor:

- **mesop:** düzeltme `ai/` paketini tümüyle siliyor; taranacak ağaç kalmıyor.
- **bentoml-pickle:** düzeltme pickle medya türünü yalnızca dış sunucuda reddediyor; `pickle.loads` iç çağrılar
  için kalıyor.
- **fugue:** düzeltme yalnızca bir uyarı ekliyor; kod değişmiyor.
- **dtale:** düzeltme web yüklemeyi varsayılan olarak kapatıyor; açıkken istek aynı.
- **dbgpt-sql:** düzeltme aynı sorgu çağrısının önüne bir anahtar kelime kara listesi koyuyor.

## Elenen adaylar

İncelenip alınmayan adaylar ve nedenleri:

| Aday | Katman | Neden |
|---|---|---|
| stigmem SSRF | A | düzeltme var olan SSRF korumasını sıkılaştırıyor |
| xiaomusic yol | A | düzeltme var olan yol kontrolüne ayraç ekliyor |
| changedetection.io statik yol (GHSA-9jj8-v89v-xjvw) | A | düzeltme var olan kontrolü sıkılaştırıyor |
| Kiwi TCMS | A | düzeltme var olan doğrulamayı sıkılaştırıyor |
| alerta | A | advisory'deki commit 2018 tarihli ve açıkla eşleşmiyor |
| InvenTree SSRF (GHSA-vx3h-qwqw-r2wq) | B | düzeltme yalnızca hata mesajını değiştiriyor; istek aynı |
| OctoPrint dosya adı (GHSA-49mj-x8jp-qvfc) | B | yöneticinin tanımladığı sistem olay komutuna bağlı; değer olay yolundan geçiyor |
| OctoPrint şablon (GHSA-fwfg-vprh-97ph) | B | şablon yöneticinin ayarından geliyor |
| local-deep-research SSRF (GHSA-9c54-gxh7-ppjc) | B | düzeltme bütün istek çağrılarını değiştiriyor; saldırganın değerinin girdiği yer belirsiz |
| lollms (GHSA-vqwr-q6cc-c242) | B | advisory'deki commit depoda yok |
| nautobot (GHSA-8mfq-f5wj-vw5m) | B | düzeltme yalnızca bir ayar (`TEMPLATES` ortamı) |
| dagster | B | çok büyük monorepo |

## Kullanım

```
python benchmarks/realworld/run.py --manifest benchmarks/dev2/cases.json --cache .cache/dev2 --show-cases
```

`stratum` alanı (A ya da B) yalnızca bilgi için; puanlama dev setindekiyle aynı (`score.py`).
