# Faz 3 D7, PR-22: çok öğeli `with` öğeleri soldan sağa değerlendiriliyor

"PR-21" main'deki kod (`416d18d`, PR #28), "PR-22" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `async with aiohttp.ClientSession() as session, session.post(url) as resp:` istemciyi ilk öğede
  açıp isteği ikinci öğede gönderiyor. Motor bütün öğelerin ifadelerini hiçbir adı bağlamadan önce kontrol ediyordu;
  `session.post(url)` kontrol edilirken `session` bilinmiyordu ve istek SSRF sink'i sayılmıyordu. Python öğeleri
  soldan sağa değerlendirir, her `as` adını sonraki öğeden önce bağlar; motor da artık öyle yapıyor.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** flyto-callback artık yakalanıyor (P1, tam satır). Düzeltilmiş flyto sürümünde aynı satır hâlâ bulgu
  (düzeltme bir proje doğrulayıcısı ekliyor, motor onu tanımıyor; açık seviyesinde FP 3 → 4). astrbot'ta 2 yeni
  gerçek SSRF akışı (yönetim paneli).
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik Python'un dil kuralı, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`url` istekten) | PR-21 | PR-22 |
|---|---|---|
| `async with aiohttp.ClientSession() as s, s.post(url) as r:` | bulgu yok | SSRF |
| Aynısı bir yardımcıda, `url` parametre (`post_callback(url)`) | bulgu yok | SSRF (çağrı satırında) |
| `with requests.Session() as s:` ve içeride `s.get(url)` | SSRF | aynı |
| `async with aiohttp.ClientSession() as s, s.get("https://example.com") as r:` | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 353 geçti, 1 atlandı. Mevcut 349 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_with_items.py`, 4 senaryo:
  - 2'si "artık bulgu": istemci ilk öğede açılıp istek ikincide gönderiliyor, aynısı yardımcı fonksiyonda;
  - 1'i "hâlâ bulgu": tek öğeli `with` içindeki istemci; 1'i "hâlâ temiz": sabit URL.
- PR-21 koduna karşı: 2 "artık bulgu" senaryosu kalıyor, diğer 2'si geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-21 TP/FN/FP/TN | PR-22 TP/FN/FP/TN | PR-22 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 15/18/5/23 | **16/17/6/22** | 0,73 / 0,48 / 0,58 |
| dev2 | açık | 15/18/3/25 | **16/17/4/24** | 0,80 / 0,48 / 0,60 |
| dev2 | tam satır | 15/18/3/25 | **16/17/4/24** | 0,80 / 0,48 / 0,60 |
| dev2 | akış | 11/22/1/27 | **12/21/2/26** | 0,86 / 0,36 / 0,51 |
| Held-out (13, mühür doğrulandı) | açık | 5/8/5/8 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| Held-out | tam satır | 5/8/5/8 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| Held-out | akış | 4/9/3/10 | 4/9/3/10 | 0,57 / 0,31 / 0,40 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 15/33 → **16/33**, held-out 5/13. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-21 | PR-22 |
|---|---|---|
| Dev, açık sürümler: bulgu | 822 | 822 |
| Dev: P1 / P2 / P3 / P4 | 101 / 79 / 88 / 554 | 101 / 79 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 804 (92), 14 | 804 (92), 14 |
| Dev, düzeltilmiş sürümler: bulgu | 670 | 670 |
| dev2, açık sürümler: bulgu | 628 | **631** |
| dev2: P1 / P2 / P3 / P4 | 82 / 156 / 183 / 207 | **85 / 156 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 599 (79), 16 | **602 (82), 16** |
| dev2, düzeltilmiş sürümler: bulgu | 535 | **538** |
| Held-out, açık sürümler: bulgu | 400 | 400 |
| Held-out: P1 / P2 / P3 / P4 | 81 / 64 / 135 / 120 | 81 / 64 / 135 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 387 (73), 8 | 387 (73), 8 |
| Held-out, düzeltilmiş sürümler: bulgu | 398 | 398 |

GT kademeleri: Dev 17/17 aynı; dev2 32/33 aynı, 1 yeni yakalanan; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| flyto `verification_service.py:330` `.post()`, yüksek (P1) | **GT (flyto-callback).** `/run` gövdesindeki `callback_url` → `post_callback()` → `async with aiohttp.ClientSession() as session, session.post(callback_url, ...)`. |
| flyto (düzeltilmiş) `verification_service.py:392` `.post()`, yüksek | **Yanlış pozitif (düzeltilmiş sürüm):** düzeltme `if not _callback_destination_allowed(callback_url): return` ekliyor (sunucu izin listesi ve SSRF kontrolü). Motor proje doğrulayıcısının ne yaptığını bilmiyor. |
| astrbot-a `dashboard/routes/stat.py:413` `.get()`, yüksek (açık ve düzeltilmiş) | Gerçek akış: paneldeki "GitHub vekil sunucusunu test et" isteğindeki `proxy_url` adresine sunucu istek atıyor (yönetici yetkisiyle SSRF). |
| astrbot-a `dashboard/routes/plugin.py:297`, yüksek (açık ve düzeltilmiş) | Gerçek akış: `custom_registry` sorgu parametresinden kurulan `-md5.json` adresine istek (yönetici yetkisiyle SSRF). |

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-21 | PR-22 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,0 s | 9,5 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 2,1 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 29,9 s | 26,1 s | |
| dev2, bütün vakalar (tek koşu) | 89,6 s | 88,3 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,15 s | 3,93 s | |

## Değerlendirme

Dil kuralı düzeltmesi: tek satırda açılıp kullanılan HTTP istemcileri artık görünüyor. dev2'de 1 vaka daha
yakalanıyor ve 2 gerçek SSRF akışı çıkıyor; bedeli düzeltilmiş flyto'da proje doğrulayıcısından kaynaklanan 1 yanlış
pozitif. Held-out değişmedi.
