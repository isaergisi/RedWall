# Faz 3 D8, PR-30: requests/httpx altında yalnızca istek gönderen çağrılar SSRF sink'i

"PR-29" main'deki kod (`4d72b4c`, PR #36), "PR-30" bu dalın kodu. Bütün ağaçlar aynı koşuda ölçüldü.
D8'in planı ve kalan yanlış pozitiflerin kök nedenleri: proje dosyalarında "RedWall Faz 3 D8 yanlış pozitif planı".

## Kısa sonuç

- **Ne değişti:** `requests.*` ve `httpx.*` altındaki her çağrı SSRF sink'i sayılıyordu. Artık yalnızca istek
  gönderenler (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `request`, `stream`) ve
  `requests.Request` sink. `httpx.URL(url)` (URL ayrıştırır, doğrulayıcılar host'u okumak için çağırır),
  `httpx.Headers`, `httpx.Timeout`, istisna sınıfları (`httpx.HTTPStatusError(...)`) ve `requests.utils.*`
  istek göndermiyor.
- **Vaka metrikleri dev, dev2, held-out ve sentetikte aynı.** Bu değişiklik vaka düzeyinde FP'yi azaltmıyor, bulgu
  listesindeki gürültüyü azaltıyor.
- **dev2:** açık sürümlerde 672 → 669 bulgu, düzeltilmiş sürümlerde 572 → 567. Kalkan 8 bulgunun hepsine
  bakıldı, hepsi gerçek bir istek değil (aşağıda).
- **Held-out:** vaka metrikleri, bulgu sayısı, P1-P4 ve gruplama aynı. Mühür doğrulandı. Yalnızca toplamlara bakıldı.
- **Süre ve bellek:** aynı (gürültü içinde).

## Ne değişti

| Çağrı | PR-29 | PR-30 |
|---|---|---|
| `requests.get(url)`, `httpx.post(url)`, `requests.request("GET", url)`, `httpx.stream("GET", url)`, `requests.api.get(url)` | SSRF | SSRF |
| `requests.Request("GET", url)` | SSRF | SSRF (hazırlanan istek sonra gönderiliyor) |
| `httpx.URL(url)`, `httpx.Headers(...)`, `httpx.QueryParams(url)`, `httpx.HTTPError(msg)` | SSRF | sink değil |
| `requests.utils.quote(url)`, `requests.exceptions.InvalidURL(url)` | SSRF | sink değil |

`urllib.request.urlopen`, `urllib3.request`, HTTP istemci nesneleri ve MCP istemcileri değişmedi.

## Testler

- Bütün takım: 392 geçti, 1 atlandı. Mevcut 380 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_ssrf_library_senders.py`, 12 test: 7'si "artık sink değil", 5'i "hâlâ sink".
- PR-29 koduna karşı: "artık" testlerinin 7'si de kalıyor, "hâlâ" testlerinin 5'i geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-29 TP/FN/FP/TN | PR-30 TP/FN/FP/TN | PR-30 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 10/7/1/6 | 10/7/1/6 | 0,91 / 0,59 / 0,71 |
| dev2 (33) | dosya | 20/13/8/20 | 20/13/8/20 | 0,71 / 0,61 / 0,66 |
| dev2 | açık | 20/13/7/21 | 20/13/7/21 | 0,74 / 0,61 / 0,67 |
| dev2 | tam satır | 20/13/7/21 | 20/13/7/21 | 0,74 / 0,61 / 0,67 |
| dev2 | akış | 13/20/2/26 | 13/20/2/26 | 0,87 / 0,39 / 0,54 |
| Held-out (13, mühür doğrulandı) | açık | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | tam satır | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | akış | 5/8/4/9 | 5/8/4/9 | 0,56 / 0,39 / 0,46 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 20/33, held-out 6/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00,
ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-29 | PR-30 |
|---|---|---|
| Dev, açık sürümler: bulgu | 832 | 832 |
| Dev: P1 / P2 / P3 / P4 | 108 / 81 / 89 / 554 | 108 / 81 / 89 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 812 (97), 15 | 812 (97), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 675 | 675 |
| dev2, açık sürümler: bulgu | 672 | **669** |
| dev2: P1 / P2 / P3 / P4 | 103 / 164 / 198 / 207 | 102 / 164 / 196 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 636 (97), 22 | 633 (96), 22 |
| dev2, düzeltilmiş sürümler: bulgu | 572 | **567** |
| Held-out, açık sürümler: bulgu | 414 | 414 |
| Held-out: P1 / P2 / P3 / P4 | 91 / 65 / 138 / 120 | 91 / 65 / 138 / 120 |
| Held-out: gruplama sonrası kalem, grup | 399, 9 | 399, 9 |
| Held-out, düzeltilmiş sürümler: bulgu | 412 | 412 |

GT kademeleri: dev 17/17, dev2 33/33, held-out 13/13 aynı. flyto-callback'in sırası #3/48'den #2/47'ye çıktı.

### Kalkan bulgular (dev2; dev'de değişiklik yok)

| Proje | Satır | Neden sink değil |
|---|---|---|
| contextforge (açık ve düzeltilmiş) | `translate.py` 1785, 2218 | `raise httpx.HTTPStatusError(...)`: bir istisna |
| flyto (açık ve düzeltilmiş) | `modules/atomic/browser/network.py` 192 | `requests.append(entry)`: `requests` adlı yerel bir liste |
| chainlit (düzeltilmiş) | `server.py` 1579, 1645 | `httpx.URL(url)` doğrulayıcıların içinde: URL ayrıştırılıyor |

Eklenen bulgu yok. Held-out'ta bulgu sayıları aynı; hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

Aynı makinede, dönüşümlü, 3 koşunun ortancası (`--engine python-ast`). Set satırları benchmark koşusundan; o koşuda
altı ağaç birlikte ölçüldüğü için yalnızca ağaçları birbiriyle karşılaştırmak içindir.

| Hedef | PR-29 | PR-30 | Tepe bellek |
|---|---|---|---|
| pgAdmin (`web/pgadmin`, 3 koşu, ortanca) | 12,43 s | 12,33 s | 225 MB, aynı |
| Archery (3 koşu, ortanca; iki ayrı ölçüm) | 2,58 s / 2,78 s | 2,74 s / 2,65 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 34,0 s | 34,1 s | |
| dev2, bütün vakalar (tek koşu) | 109,8 s | 111,3 s | |
| Held-out, bütün vakalar (tek koşu) | 67,0 s | 66,1 s | |

Bu makine PR-29 raporundaki makineden yavaş (pgAdmin orada 9,5 s); mutlak süreler o raporla karşılaştırılamaz.

## D8'in diğer adımları: ölçüldü, PR açılmadı

Plandaki PR-31, PR-32, PR-33 ve deney olarak PR-34 de yazıldı, test edildi ve aynı koşuda ölçüldü. **Held-out
PR-31'de kötüleşti**, PR-32 ve PR-33 PR-31'in üstüne kurulu olduğu için hiçbiri için PR açılmadı. Held-out'ta
yalnızca toplamlara bakıldı.

| Set, seviye | PR-30 | PR-31 | PR-32 | PR-33 | PR-34 (deney) |
|---|---|---|---|---|---|
| Dev açık / tam satır / akış | 17/1, 14/1, 10/1 | aynı | aynı | aynı | aynı |
| dev2 açık TP/FP | 20/7 | **20/6** | 20/6 | 20/6 | 20/6 |
| dev2 akış TP/FP | 13/2 | **14/1** | 14/1 | 14/1 | 14/1 |
| Held-out dosya TP/FN/FP/TN | 8/5/8/5 | **7/6/8/5** | **6/7/7/6** | 6/7/7/6 | 6/7/7/6 |
| Held-out açık TP/FN/FP/TN, F1 | 6/7/6/7, 0,48 | **5/8/6/7, 0,42** | 5/8/6/7, 0,42 | 5/8/6/7, 0,42 | 5/8/6/7, 0,42 |
| Held-out akış TP/FN/FP/TN, F1 | 5/8/4/9, 0,46 | **4/9/4/9, 0,38** | 4/9/4/9, 0,38 | 4/9/4/9, 0,38 | 4/9/4/9, 0,38 |
| Held-out bulgu (P1) | 414 (91) | **466 (128)** | 462 (125) | 456 (120) | 456 (120) |
| dev2 bulgu | 669 | 672 | 656 | 656 | 646 |
| pgAdmin süresi (ortanca) | 12,33 s | N/A | N/A | 13,39 s | N/A |

- **PR-31** (bileşik koşul): dev2'de bentoml-url-download TN oldu, bir vaka da akış seviyesine çıktı. Ölçüm
  sırasında bir hata bulundu: kontrol edilen değişkenin kökenine geri yürürken Django'nun `request` parametresine
  varılıyor, `kind == "x"` kontrolü aynı nesneden okunan `name`'i de temizliyordu (archery'de bir SQLi bulgusu bu
  yüzden kayboluyordu; aynı hata PR-29'da tek koşulda da var). Düzeltildi ve dev'de 3, dev2'de 4 bulgu geri geldi.
  Held-out'ta ise bir vaka kaybedildi ve bulgu sayısı 52 arttı. Hangi parçanın neden olduğu held-out'a bakmadan
  ayrılamıyor.
- **PR-32** (hata fırlatan doğrulayıcı) ve **PR-33** (IP sınıfı kontrolü): dev ve dev2'de vaka düzeyinde değişiklik
  yok. Hedeflenen rembg-url kapanmadı: doğrulayıcılar başka bir fonksiyonun içinde tanımlı (iç içe fonksiyon) ve
  RedWall iç içe fonksiyonlara yapılan çağrıları hiç çözmüyor. flyto-callback'te kontrol yapılandırmayla
  kapatılabiliyor, firefighter'da DRF alan kancası bağlanmıyor. Bulgu düzeyinde dev2'de 16 bulgu kalktı
  (atomicagents ve astrbot'ta, proje doğrulayıcısından geçmiş yollar).
- **PR-34** (kirli anahtarla `get`/`pop` sonucu kirli değil): dev ve dev2'de vaka metrikleri aynı, dev2'de 10 bulgu
  kalktı (changedetection'da `datastore.data['watching'].get(uuid)` üzerinden sunucunun kendi dizin yolları).
  Hedef chainlit-mcp-stdio kapanmadı: kullanıcının verdiği `name` alanıyla kurulan proje nesnesinin bütün alanları
  kirli sayılıyor (alan duyarlılığı yok). Held-out'ta PR-33'e göre değişiklik yok.
