# Faz 3 D7: dev2 başlangıç ölçümü ve kaçırmaların kök nedenleri

Ölçülen kod: main `f2d7f01` (D6 PR-8 sonrası). Set: `benchmarks/dev2/cases.json` (33 vaka, seçim günlüğü
`faz3-dev2-secim.md`). Ground truth RedWall çalıştırılmadan önce commit'lendi.

## Kısa sonuç

- **dev2'de 33 vakanın 8'i yakalanıyor** (recall 0,24). Held-out'taki 4/13 (0,31) ile aynı düzeyde. Yani held-out'taki
  düşük recall bu sete de yansıyor; dev2 kaçırmaların nedenini held-out'a bakmadan aramak için uygun.
- 2026 vakaları (katman A) çok daha kötü: 18'de 2. 2022-2025 vakaları (katman B): 15'te 6.
- Kaçırılan 25 vakanın 24'ünde sink dosyasında doğru CWE ile hiç bulgu yok. Sorun sıralama değil: akış hiç görülmüyor.
- En sık nedenler, küçük deneme kodlarıyla doğrulandı:
  1. **HTTP istemci nesneleri SSRF sink'i değil.** `requests.Session()`, `httpx.Client()`, `httpx.AsyncClient()`,
     `aiohttp.ClientSession()` üzerinden yapılan istekler hiç raporlanmıyor (yalnızca `requests.get(...)` gibi
     modül fonksiyonları tanınıyor). Modern kodda SSRF'nin çoğu böyle yazılıyor.
  2. **Bazı framework girdileri kaynak değil.** bottle `request.forms` / `request.query` / `request.params`,
     `BaseHTTPRequestHandler.path`, CherryPy `@cherrypy.expose` parametreleri, Tornado `get_argument`, DRF serializer
     kancaları (`validate_<alan>`, `create(validated_data)`).
  3. **Dosya kaydetme ve dosya yanıtı sink değil.** Yüklenen dosyanın `file.save(path)` (Flask, Quart),
     `FileResponse(path)` (Starlette, FastAPI), CherryPy `serve_file(path)`.
  4. **Arka plana verilen çağrılar izlenmiyor.** `threading.Thread(target=f, args=(x,))`, `gevent.spawn(f, x)`,
     `executor.submit(f, x)`: değer `f`'nin parametresine geçmiyor.
  5. **Bazı kütüphane sink'leri eksik.** `cloudpickle.loads`, `jinja2.Environment().from_string(x)` (doğrudan
     yazıldığında da), `importlib` ile yüklenen yazılmış modül, GitPython komutları, MCP SDK istemcileri, docxtpl.
  6. **Fonksiyonlar arası akışın eksikleri.** `**kwargs` ile geçen değer, parametre olarak verilen fonksiyon
     (`execute(get_file, request, path)`), fonksiyon döndüren bir seçicinin sonucu.
  7. **Saklanan akışlar.** Değer önce veritabanına ya da depoya yazılıp sonra arka plan işinde kullanılıyor.

## Ölçüm (main `f2d7f01`)

| Seviye | TP | FN | FP | TN | P | R | F1 |
|---|---|---|---|---|---|---|---|
| dosya | 9 | 24 | 4 | 24 | 0,69 | 0,27 | 0,39 |
| açık | 8 | 25 | 1 | 27 | 0,89 | 0,24 | 0,38 |
| tam satır | 8 | 25 | 1 | 27 | 0,89 | 0,24 | 0,38 |
| akış | 4 | 29 | 0 | 28 | 1,00 | 0,12 | 0,22 |

FP ve TN düzeltilmiş ağaçlardan geliyor (28 projede düzeltilmiş ağaç var). Açık seviyesindeki tek FP pygeoapi
abonelik URL'si: düzeltme projeye ait bir URL doğrulayıcısı ekliyor, RedWall onu tanımıyor.

| Katman | Vaka | dosya | açık | tam satır | akış |
|---|---|---|---|---|---|
| A (2026) | 18 | 3 | 2 | 2 | 1 |
| B (2022-2025) | 15 | 6 | 6 | 6 | 3 |

Bulgular: açık sürümlerde 627 (P1 97, P2 145, P3 178, P4 207), gruplama sonrası 605 kalem (15 grup, 37 bulgu),
düzeltilmiş sürümlerde 552. 32 projenin taraması toplam 77 s.

Yakalanan 8 vaka: pipecat-files (P2), pygeoapi-subscriber (P2), bentoml-pickle-body (P1), llamafactory-train-cmd
(P2), lightrag-upload (P1), dbgpt-doc-upload (P1), astrbot-get-file (P1), arches-dropdown-sql (P1).

## Kaçırılan vakalar

Her satırda vakayı yakalamak için gereken değişiklik. Numaralar yukarıdaki listeye karşılık geliyor.

| Vaka | Neden | Not |
|---|---|---|
| aitgui-script | 2 (bottle `request.forms`), 4 | `os.path.exists(script_path)` sink aralığında; kaynak tanınsa yakalanır |
| rembg-url | 1 (aiohttp) | |
| flyto-callback | 1 (aiohttp) | |
| bentoml-url-download | 1 (httpx), 2 | kaynak, rota olmayan bir metodun `request: Request` parametresi |
| firefighter-jira-bot | 1 (httpx), 2 (DRF) | |
| atomicagents-dashboard | 2 (`BaseHTTPRequestHandler`) | `read_bytes` zaten sink |
| rdiffweb-static | 2 (CherryPy), 3 (`serve_file`) | |
| consoleme-git-checkout | 5 (GitPython) | Tornado gövdesi ve pydantic `parse_raw` zaten tanınıyor |
| docmerge-ssti | 2 (DRF), 5 (docxtpl) | |
| astrbot-post-file | 3 (`await file.save`) | |
| khoj-home | 3 (`FileResponse`) | |
| fugue-rpc-pickle | 5 (`cloudpickle`) | |
| mesop-exec-py | 5 (`importlib`) | |
| chainlit-mcp-stdio | 5 (MCP SDK) | |
| chainlit-mcp-http | 5 (MCP SDK) | |
| dtale-web-upload | 6 (`**kwargs`) | |
| pygeoapi-stac-path | 6 (parametre olarak verilen fonksiyon, eklenti) | |
| scancodeio-docker-fetch | 6, CWE | RedWall paylaşılan sink'te CWE-78 raporluyor, advisory CWE-77 diyor |
| contextforge-ssti | 7, 5 (`from_string`) | |
| opencve-webhook | 7 | |
| changedetection-watch-url | 7, 1 (`requests.Session`) | |
| datasette-slash-redirect | ASGI `raw_path`, projeye ait yönlendirme | hedef değil |
| rembg-sam-model | FastAPI `Depends` sınıfı, oturum kayıt defteri, pooch | hedef değil |
| gramps-zip-slip | `zipfile.extractall` | hedef değil: standart kütüphane `..` ve mutlak yolları zaten temizliyor |
| dbgpt-chart-sql | taranan dizinin dışındaki bağlayıcı metodu (`query_ex`) | hedef değil |

## Plan

Her biri küçük, ayrı testli ve ayrı ölçülen PR'lar. Sıra, kaç vakayı açtığına ve genel kodda ne kadar yaygın
olduğuna göre:

1. HTTP istemci nesneleri SSRF sink'i (neden 1).
2. Framework girdileri (neden 2).
3. Dosya kaydetme ve dosya yanıtı sink'leri (neden 3).
4. Eksik kütüphane sink'leri: `cloudpickle`, `jinja2` ortamı (neden 5'in genel kısmı).
5. Arka plana verilen çağrılar (neden 4).
6. `**kwargs` ve parametre olarak verilen fonksiyon (neden 6).

Her PR'da dev, dev2 ve held-out ayrı raporlanacak. Held-out her PR'da bitmiş kodla bir kez ölçülecek, yalnızca
toplamlara bakılacak. Held-out kötüleşirse PR birleştirilmeyecek.

CWE-77 ile CWE-78'in puanlamada eşdeğer sayılması (score.py) ayrı bir karar: motoru değiştirmeden held-out sayılarını
değiştirebileceği için bu sette yapılmadı.
