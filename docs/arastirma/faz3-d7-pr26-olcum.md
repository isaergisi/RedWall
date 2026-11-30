# Faz 3 D7, PR-26: `getattr(client, method)(url)` bir HTTP isteği

"PR-25" main'deki kod (`66dc7d5`, PR #32), "PR-26" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** HTTP istemcisini saran sınıflar çoğu zaman her isteği tek bir metottan gönderiyor:
  `getattr(self._client, method)(url, **kwargs)`. Motor yalnızca açık yazılmış `client.get(url)`'yi tanıyordu;
  sarmalayıcının `get(url)` ve `post(url)` metotları SSRF sink'i değildi, istekten gelen URL bulgusuz gidiyordu.
  Artık bir HTTP istemci nesnesi üzerinde `getattr(client, ad)` sonucunu çağırmak bir istek: ad sabitse o metodun
  URL argümanı, statik olarak bilinmiyorsa ilk argüman (get/post/put/... gibi). İstek metodu olmayan sabit bir ad
  (`getattr(client, "close")()`) ve başka nesneler üzerindeki `getattr` sink değil.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** firefighter-jira-bot artık yakalanıyor (P1, tam satır): DRF serializer'ının `create()`'indeki ek
  URL'leri (PR-25) → `RaidJiraClient.add_attachments_to_issue()` → `HttpClient.get(url)` →
  `getattr(self._client, method)(url)`. Düzeltilmiş sürüm de aynı satırda bulgu veriyor (açık seviyesinde FP
  6 → 7): düzeltme URL'leri serializer'ın ayrı bir doğrulama kancasında kontrol ediyor, motor bu kancanın
  `create()`'ten önce çalıştığını bilmiyor.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`u` istekten) | PR-25 | PR-26 |
|---|---|---|
| `HttpClient().get(u)`; `get` → `self.call("get", url)` → `getattr(self._client, method)(url)` | bulgu yok | SSRF (çağrı satırında) |
| `getattr(session, "post")(u, data={})`, `getattr(session, "request")("GET", u)` | bulgu yok | SSRF |
| `getattr(session, "close")()`, sabit URL ile `getattr(session, "get")(...)` | bulgu yok | bulgu yok |
| `getattr(Handlers(), "ping")(u)` (HTTP istemcisi değil) | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 370 geçti, 1 atlandı. Mevcut 367 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_getattr_client.py`, 3 senaryo (yukarıdaki tablo): 2'si "artık bulgu", 1'i "hâlâ temiz".
- PR-25 koduna karşı: 2 "artık bulgu" senaryosu kalıyor, diğeri geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-25 TP/FN/FP/TN | PR-26 TP/FN/FP/TN | PR-26 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 19/14/7/21 | **20/13/8/20** | 0,71 / 0,61 / 0,66 |
| dev2 | açık | 19/14/6/22 | **20/13/7/21** | 0,74 / 0,61 / 0,67 |
| dev2 | tam satır | 19/14/6/22 | **20/13/7/21** | 0,74 / 0,61 / 0,67 |
| dev2 | akış | 13/20/2/26 | 13/20/2/26 | 0,87 / 0,39 / 0,54 |
| Held-out (13, mühür doğrulandı) | açık | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | tam satır | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | akış | 5/8/4/9 | 5/8/4/9 | 0,56 / 0,39 / 0,46 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 19/33 → **20/33**, held-out 6/13. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-25 | PR-26 |
|---|---|---|
| Dev, açık sürümler: bulgu | 837 | 837 |
| Dev: P1 / P2 / P3 / P4 | 111 / 83 / 89 / 554 | 111 / 83 / 89 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 817 (100), 15 | 817 (100), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 675 | 675 |
| dev2, açık sürümler: bulgu | 674 | **675** |
| dev2: P1 / P2 / P3 / P4 | 105 / 164 / 198 / 207 | **106 / 164 / 198 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 638 (99), 22 | **639 (100), 22** |
| dev2, düzeltilmiş sürümler: bulgu | 571 | **572** |
| Held-out, açık sürümler: bulgu | 414 | 414 |
| Held-out: P1 / P2 / P3 / P4 | 91 / 65 / 138 / 120 | 91 / 65 / 138 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 398 (80), 10 | 398 (80), 10 |
| Held-out, düzeltilmiş sürümler: bulgu | 412 | 412 |

GT kademeleri: Dev 17/17 aynı; dev2 32/33 aynı, 1 yeni yakalanan; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| firefighter `raid/client.py:150`, yüksek (P1) | **GT (firefighter-jira-bot).** `validated_data["attachments"]` → `add_attachments_to_issue(issue_id, urls)` → `http_client.get(url)`; sarmalayıcı isteği `getattr(self._client, method)(url)` ile gönderiyor. |
| firefighter (düzeltilmiş) `raid/client.py:150`, yüksek | **Yanlış pozitif (düzeltilmiş sürüm):** URL'ler `validate_attachments()` kancasında `_validate_attachment_url()` ile kontrol ediliyor (şema, çözümlenen adresin yönlendirilemez olmaması). DRF bu kancayı `create()`'ten önce çağırıyor; motor kancalar arasındaki sırayı bilmiyor. |

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-25 | PR-26 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,1 s | 9,1 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 2,0 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 28,0 s | 27,9 s | |
| dev2, bütün vakalar (tek koşu) | 84,4 s | 85,6 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,11 s | 3,98 s | |

## Değerlendirme

Kütüphane kullanım biçimi PR'ı: dev2'de 1 vaka daha yakalanıyor (P1). Bedeli düzeltilmiş sürümde 1 yanlış
pozitif (doğrulama ayrı bir DRF kancasında). Held-out değişmedi.
