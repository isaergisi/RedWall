# Faz 3 D7, PR-23: cloudpickle ve MCP SDK istemcileri sink

"PR-22" main'deki kod (`9869632`, PR #29), "PR-23" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:**
  - `cloudpickle.loads()` / `load()` pickle'ın yükleyicisi (verideki kodu çalıştırır), ama deserialization sink'i
    değildi.
  - MCP SDK'nın ağ istemcileri (`sse_client(url)`, `streamablehttp_client(url)`, `websocket_client(url)`) `url`'deki
    sunucuya bağlanıyor: istekten gelen URL, `httpx.get(url)` gibi SSRF.
  - `StdioServerParameters(command, args)` stdio istemcisinin başlatacağı yerel süreci tanımlıyor. `npx`, `uvx`
    gibi başlatıcılar çalışacak kodu argümanlardan alıyor; istekten gelen komut ya da argümanlar komut enjeksiyonu.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** fugue-rpc-pickle artık yakalanıyor (P1, tam satır). chainlit'in iki MCP vakasının düzeltilmiş
  sürümünde yeni bulgular var (açık seviyesinde FP 4 → 6): düzeltme URL'yi ve komutu proje doğrulayıcılarıyla
  kontrol ediyor. Açık chainlit sürümü bu PR'da hâlâ kaçırılıyor (`if payload.clientType == "sse":` kontrolü
  bütün gövdeyi temiz sayıyor; PR-24). bentoml'un iki sürümünde 12 orta güvenli `cloudpickle.load()` bulgusu
  (model dosyaları; mevcut `pickle.load` kuralıyla aynı politika).
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; 6 yeni P3 bulgu (400 → 406). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel (kütüphane bilgisi), benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`v`, `url`, `cmd` istekten) | PR-22 | PR-23 |
|---|---|---|
| `cloudpickle.loads(base64.b64decode(v))` | bulgu yok | yüksek güvenli deserialization |
| `cloudpickle.load(open(model_path, "rb"))` (yerel dosya) | bulgu yok | orta güvenli (pickle.load ile aynı) |
| `async with sse_client(url):`, `streamablehttp_client(url)` | bulgu yok | SSRF |
| `StdioServerParameters(command=parts[0], args=parts[1:])` (`parts = shlex.split(cmd)`) | bulgu yok | komut enjeksiyonu |
| `pickle.loads(v)` | yüksek güvenli | aynı |
| `StdioServerParameters(command="npx", args=["@org/server"])`, sabit URL | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 358 geçti, 1 atlandı. Mevcut 353 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_library_sinks.py`, 5 senaryo:
  - 3'ü "artık bulgu": form değerinin `cloudpickle.loads`'u, istekten gelen URL ile MCP ağ istemcisi, istekten
    başlatılan MCP stdio sunucusu;
  - 1'i "hâlâ bulgu": `pickle.loads`; 1'i "hâlâ temiz": sabit MCP sunucusu ve URL.
- PR-22 koduna karşı: 3 "artık bulgu" senaryosu kalıyor, diğer 2'si geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-22 TP/FN/FP/TN | PR-23 TP/FN/FP/TN | PR-23 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 16/17/6/22 | **17/16/7/21** | 0,71 / 0,52 / 0,60 |
| dev2 | açık | 16/17/4/24 | **17/16/6/22** | 0,74 / 0,52 / 0,61 |
| dev2 | tam satır | 16/17/4/24 | **17/16/6/22** | 0,74 / 0,52 / 0,61 |
| dev2 | akış | 12/21/2/26 | **13/20/2/26** | 0,87 / 0,39 / 0,54 |
| Held-out (13, mühür doğrulandı) | açık | 5/8/5/8 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| Held-out | tam satır | 5/8/5/8 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| Held-out | akış | 4/9/3/10 | 4/9/3/10 | 0,57 / 0,31 / 0,40 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 16/33 → **17/33**, held-out 5/13. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-22 | PR-23 |
|---|---|---|
| Dev, açık sürümler: bulgu | 822 | 822 |
| Dev: P1 / P2 / P3 / P4 | 101 / 79 / 88 / 554 | 101 / 79 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 804 (92), 14 | 804 (92), 14 |
| Dev, düzeltilmiş sürümler: bulgu | 670 | 670 |
| dev2, açık sürümler: bulgu | 631 | **645** |
| dev2: P1 / P2 / P3 / P4 | 85 / 156 / 183 / 207 | **86 / 157 / 195 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 602 (82), 16 | **616 (83), 16** |
| dev2, düzeltilmiş sürümler: bulgu | 538 | **548** |
| Held-out, açık sürümler: bulgu | 400 | **406** |
| Held-out: P1 / P2 / P3 / P4 | 81 / 64 / 135 / 120 | **81 / 64 / 141 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 387 (73), 8 | **393 (73), 8** |
| Held-out, düzeltilmiş sürümler: bulgu | 398 | **404** |

GT kademeleri: Dev 17/17 aynı; dev2 32/33 aynı, 1 yeni yakalanan; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| fugue `rpc/flask.py:130` `cloudpickle.loads()`, yüksek (P1) | **GT (fugue-rpc-pickle).** Flask form değeri → base64 çözme → `cloudpickle.loads`. |
| chainlit (düzeltilmiş) `server.py:1658, 1670, 1683`, 3 yüksek | **Yanlış pozitif (düzeltilmiş sürüm):** düzeltme `validate_mcp_url(url, allowed_urls)` ve izinli komut listesiyle kontrol ediyor (proje doğrulayıcıları, hata atıyor). |
| astrbot-a `core/agent/mcp_client.py:444` `sse_client`, orta (açık ve düzeltilmiş) | Gerçek akış: panelin "MCP sunucusunu test et" isteğindeki URL'ye bağlanılıyor (yönetici yetkisiyle SSRF). |
| bentoml (iki sürüm) `frameworks/*.py`, `models/model.py`, 12 orta | Model deposundaki dosyaların `cloudpickle.load()`'u. İstek verisi değil; mevcut kural `pickle.load(f)`'i de aynı şekilde orta güvenle raporluyor (güvenilmeyen model dosyası riski). |

Held-out'ta 6 yeni bulgu, hepsi P3 (düzeltilmiş sürümlerde de 6); hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-22 | PR-23 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,5 s | 9,0 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 2,1 s | 2,0 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 26,1 s | 27,3 s | |
| dev2, bütün vakalar (tek koşu) | 88,3 s | 85,8 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,93 s | 4,06 s | |

## Değerlendirme

Kütüphane bilgisi PR'ı: dev2'de 1 vaka daha yakalanıyor. MCP sink'leri chainlit'in açık sürümünde bu PR'da değil,
gövdeyi yanlışlıkla temizleyen alan kontrolü düzeltilince (PR-24) görünüyor; düzeltilmiş sürümdeki 3 bulgu proje
doğrulayıcılarından. Held-out'ta vaka sonucu değişmedi.
