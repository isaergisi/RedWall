# Faz 3 D7, PR-14: walrus (`:=`) ile atanan isim izleniyor

"PR-13" main'deki kod (`66c3bac`, PR #20), "PR-14" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** motor `(url := body.decode())` ifadesinin değerini hesaplıyor ama `url` adını bağlamıyordu:
  koşul kullanıcı girdisini görüyor, sonraki kod görmüyordu. `if is_http_url(url := body.decode()): client.get(url)`
  bulgu vermiyordu (dev2'deki bentoml SSRF açığı tam bu biçimde). Artık ad, Python'daki gibi çevreleyen kapsamda
  bağlanıyor.
- **Dev:** her şey aynı.
- **dev2:** vaka metrikleri ve GT kademeleri aynı; 2 yeni bulgu (scancode.io, gerçek yol geçişi akışı).
  bentoml-url-download açık sürümde hâlâ kaçırılıyor: `is_http_url()` içindeki
  `urlparse(url).scheme in {"http", "https"}` URL'yi bütünüyle doğrulamış sayılıyor (sıradaki PR).
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; 1 yeni bulgu (P2). **Held-out'ta kötüleşme yok, vaka
  düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik Python'un dil kuralı, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`q`, `body` istekten) | PR-13 | PR-14 |
|---|---|---|
| `if is_http_url(url := body.decode()): requests.get(url)` | bulgu yok | SSRF |
| `while (name := q.strip()): open(name)` | bulgu yok | yol bulgusu |
| `if (m := re.match(r"(.+)", q)): open(m.group(1))` | bulgu yok | yol bulgusu |
| `print(cmd := "ls " + q); os.system(cmd)` | düşük güvenli | yüksek güvenli |
| `open(p := q)` | yol bulgusu | aynı |
| `if (n := int(q)) > 0: open("/srv/%d.txt" % n)` | bulgu yok | bulgu yok |

Bilinen sınır: liste üreteci içindeki `:=` (`[y for x in xs if (y := f(x))]`) Python'da çevreleyen fonksiyona bağlanır;
motor onu üretecin kendi kapsamında bağlıyor, üreteçten sonra görülmüyor.

## Testler

- Bütün takım: 303 geçti, 1 atlandı. Mevcut 298 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_walrus.py`, 5 senaryo (her biri yüksek güvenli bulguya bakıyor):
  - 3'ü "artık bulgu": `if` koşulunda bağlanıp dalda kullanılan ad, `while` koşulu ve `re.match` sonucu, ifadeden
    sonra kullanılan ad.
  - 1'i "hâlâ bulgu": `:=` ifadesinin kendisi sink'e veriliyor.
  - 1'i "hâlâ temiz": `int()` sonucu ve sabit.
- PR-13 koduna karşı: 3 "artık bulgu" senaryosu kalıyor, diğer 2'si geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-13 ile aynı:

| Set | Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | açık | 9/24/3/25 | 0,75 / 0,27 / 0,40 |
| dev2 | tam satır | 9/24/3/25 | 0,75 / 0,27 / 0,40 |
| dev2 | akış | 5/28/1/27 | 0,83 / 0,15 / 0,26 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 9/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00,
ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-13 | PR-14 |
|---|---|---|
| Dev, açık sürümler: bulgu | 832 | 832 |
| Dev: P1 / P2 / P3 / P4 | 109 / 81 / 88 / 554 | 109 / 81 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 810 (97), 17 | 810 (97), 17 |
| Dev, düzeltilmiş sürümler: bulgu | 682 | 682 |
| dev2, açık sürümler: bulgu | 644 | **646** |
| dev2: P1 / P2 / P3 / P4 | 90 / 164 / 183 / 207 | **91 / 165** / 183 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 613 (87), 18 | 615 (88), 18 |
| dev2, düzeltilmiş sürümler: bulgu | 570 | 572 |
| Held-out, açık sürümler: bulgu | 401 | **402** |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 137 / 120 | 78 / **67** / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 391 (72), 6 | 392 (72), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 399 | 400 |

GT kademeleri: dev 17/17, dev2 33/33, held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| scancode.io `api/views.py:338` `.exists()` ve `:339` `.open()`, yüksek | `outputs()` görünümü: `if filename := request.query_params.get("filename"): file_path = project.output_path / filename; ... FileResponse(file_path.open("rb"))`. Dosya adında `..` kontrolü yok: gerçek yol geçişi akışı. Düzeltilmiş sürümde de aynı kod var (o sürümün düzelttiği açık başka). |

Held-out'ta 1 yeni bulgu (P2); hangi bulgu olduğuna bakılmadı.

### Süre ve bellek

Sırayla, tek süreçte (`--engine python-ast`):

| Hedef | PR-13 | PR-14 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,3 s | 8,9 s | 223 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 1,9 s | 66 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 25,1 s | 24,4 s | |
| dev2, bütün vakalar (tek koşu) | 80,0 s | 78,4 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,85 s | 3,70 s | |

## Değerlendirme

Küçük bir dil kuralı düzeltmesi: Python 3.8'den beri yaygın olan `if (x := ...)` kalıbında değer artık kaybolmuyor.
dev2'de 1 gerçek akış (2 bulgu) çıktı, yanlış pozitif yok. Held-out'ta vaka sonucu değişmedi.
