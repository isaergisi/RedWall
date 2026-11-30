# Faz 3 D7, PR-27: projede tanımlı bir fonksiyon aynı adlı kütüphane sink'i değil

"PR-26" main'deki kod (`666fa55`, PR #33), "PR-27" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** Bilgi tabanı bazı sink'leri yalın adıyla da tanıyor (`send_file`, `text`): motorun izleyemediği
  biçimde içe aktaran kod için. Kendi `send_file(output, filename, content_type)` fonksiyonunu tanımlayan bir modül
  (bir `BytesIO`'yu yanıta saran yardımcı) Flask'in `send_file(path)`'i sanılıyordu: istek parametrelerinden kurulan
  bir tampon "kullanıcı girdisinden gelen dosya yolu" oluyordu. Artık modülde tanımlı fonksiyon kazanıyor: argümanlarına
  ne olduğu kendi özetinde. Argümanını gerçek bir sink'e geçiren yardımcı yine çağrı satırında raporlanıyor.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** vaka metrikleri aynı. dtale'de 3 yanlış bulgu kalktı (projenin kendi `send_file(buffer, ad, tür)`
  fonksiyonu). Yeni bulgu yok.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel (ad çözümleme), benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`p` istekten) | PR-26 | PR-27 |
|---|---|---|
| Modülde `def send_file(output, name, mime): return Response(output.getvalue(), ...)`; görünümde `send_file(io.BytesIO(p.encode()), "x.html", "text/html")` | yol bulgusu | bulgu yok |
| Modülde `def text(q): return q.strip()`; görünümde `text(p)` | SQL bulgusu (SQLAlchemy `text()` sanılıyordu) | bulgu yok |
| `flask.send_file(p)` | yol bulgusu | aynı |
| Modülde `def open_report(path): return open(path)`; görünümde `open_report(p)` | yol bulgusu (çağrı satırında) | aynı |

## Testler

- Bütün takım: 374 geçti, 1 atlandı. Mevcut 370 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_local_sink_names.py`, 4 senaryo (yukarıdaki tablo): 2'si "artık yok", 2'si "hâlâ bulgu".
- PR-26 koduna karşı: 2 "artık yok" senaryosu kalıyor, diğer 2'si geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-26 TP/FN/FP/TN | PR-27 TP/FN/FP/TN | PR-27 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 20/13/8/20 | 20/13/8/20 | 0,71 / 0,61 / 0,66 |
| dev2 | açık | 20/13/7/21 | 20/13/7/21 | 0,74 / 0,61 / 0,67 |
| dev2 | tam satır | 20/13/7/21 | 20/13/7/21 | 0,74 / 0,61 / 0,67 |
| dev2 | akış | 13/20/2/26 | 13/20/2/26 | 0,87 / 0,39 / 0,54 |
| Held-out (13, mühür doğrulandı) | açık | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | tam satır | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | akış | 5/8/4/9 | 5/8/4/9 | 0,56 / 0,39 / 0,46 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 20/33, held-out 6/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-26 | PR-27 |
|---|---|---|
| Dev, açık sürümler: bulgu | 837 | 837 |
| Dev: P1 / P2 / P3 / P4 | 111 / 83 / 89 / 554 | 111 / 83 / 89 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 817 (100), 15 | 817 (100), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 675 | 675 |
| dev2, açık sürümler: bulgu | 675 | **672** |
| dev2: P1 / P2 / P3 / P4 | 106 / 164 / 198 / 207 | **103 / 164 / 198 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 639 (100), 22 | **636 (97), 22** |
| dev2, düzeltilmiş sürümler: bulgu | 572 | 572 |
| Held-out, açık sürümler: bulgu | 414 | 414 |
| Held-out: P1 / P2 / P3 / P4 | 91 / 65 / 138 / 120 | 91 / 65 / 138 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 398 (80), 10 | 398 (80), 10 |
| Held-out, düzeltilmiş sürümler: bulgu | 412 | 412 |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| dtale `views.py:3276, 3808, 3819` `send_file()`, yüksek (kalktı) | **Yanlış pozitiflerdi.** `dtale/views.py` kendi `send_file(output, filename, content_type)` fonksiyonunu tanımlıyor; bellekteki grafik ya da HTML tamponunu yanıta sarıyor, dosya açmıyor. |

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-26 | PR-27 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,1 s | 8,9 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 1,8 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 27,9 s | 28,4 s | |
| dev2, bütün vakalar (tek koşu) | 85,6 s | 87,9 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,98 s | 4,14 s | |

## Değerlendirme

Ad çözümleme düzeltmesi: 3 yanlış pozitif kalktı, kazanılan ya da kaybedilen vaka yok. Held-out değişmedi.
