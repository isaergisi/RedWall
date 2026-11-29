# Faz 3 D7, PR-15: URL'nin yalnızca şemasını kontrol etmek URL'yi doğrulamıyor

"PR-14" main'deki kod (`dd7f7eb`, PR #21), "PR-15" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `urlparse(u).scheme in {"http", "https"}` motor tarafından `u` için bir izin listesi kontrolü
  sayılıyor ve `u` bütün sink'ler için temizleniyordu. Şema, isteğin hangi sunucuya gittiği hakkında hiçbir şey
  söylemiyor: `if is_http_url(url): client.get(url)` SSRF bulgusu vermiyordu (dev2'deki bentoml açığı tam bu biçimde).
  Artık:
  - şema kontrolü (`in`, `not in`, `==`, `!=`, bir proje doğrulayıcısının içinde de) hiçbir şeyi temizlemiyor;
  - izinli sunucu kontrolü (`.hostname`, `.netloc`) yalnızca SSRF ve açık yönlendirme için temizliyor: istek ya da
    yönlendirme bilinen sunucularda kalıyor, ama yol ve sorgu hâlâ istemcinin (`os.system("curl " + u)` bulgu);
  - değerin tamamının izin listesinde olması (`u in IZINLI_URLLER`) eskisi gibi.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** bentoml-url-download açık sürümde artık yakalanıyor (P1, tam satır). Aynı kod bentoml'un diğer
  sürümünde de var (bentoml-pickle projesi), orada da 1 yeni bulgu. Yanlış pozitif yok.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- İlk denemede şema kontrolü `None` döndürüyordu; bu, `if u.netloc not in HOSTS or u.scheme != "https": return`
  gibi bir `or` içindeki sunucu kontrolünü de geçersiz kılıyor ve OWASP BenchmarkPython'da 7 yanlış açık
  yönlendirme bulgusu çıkarıyordu. Düzeltildi (şema kontrolü "hiçbir şeyi temizlemeyen" kontrol olarak kalıyor),
  test eklendi; buradaki bütün ölçümler düzeltilmiş kodla.
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`u` istekten) | PR-14 | PR-15 |
|---|---|---|
| `if urlparse(u).scheme in {"http", "https"}: requests.get(u)` | bulgu yok | SSRF |
| `if is_http_url(u): requests.get(u)` (doğrulayıcı yalnızca şemaya bakıyor) | bulgu yok | SSRF |
| `if urlparse(u).netloc in HOSTS: requests.get(u)` | bulgu yok | bulgu yok |
| `if urlparse(u).netloc in HOSTS: os.system("curl " + u)` | bulgu yok | komut bulgusu |
| `if p.netloc not in HOSTS or p.scheme != "https": abort(400); redirect(u)` | bulgu yok | bulgu yok |
| `if u in IZINLI_URLLER: requests.get(u)` | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 310 geçti, 1 atlandı. Mevcut 303 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_url_part_checks.py`, 7 senaryo:
  - 4'ü "artık bulgu": şema izin listesi, şemaya bakan proje doğrulayıcısı, `==` ile şema karşılaştırması, izinli
    sunucunun kabuk komutu için temizlememesi.
  - 3'ü "hâlâ temiz": izinli sunucu (istek ve yönlendirme), sunucu kontrolüyle `or`lanmış şema kontrolü, değerin
    tamamının izin listesinde olması.
- PR-14 koduna karşı: 4 "artık bulgu" senaryosu kalıyor, diğer 3'ü geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-14 TP/FN/FP/TN | PR-15 TP/FN/FP/TN | PR-15 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 10/23/6/22 | **11/22/6/22** | 0,65 / 0,33 / 0,44 |
| dev2 | açık | 9/24/3/25 | **10/23/3/25** | 0,77 / 0,30 / 0,43 |
| dev2 | tam satır | 9/24/3/25 | **10/23/3/25** | 0,77 / 0,30 / 0,43 |
| dev2 | akış | 5/28/1/27 | **6/27/1/27** | 0,86 / 0,18 / 0,30 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 9/33 → **10/33**, held-out 4/13. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-14 | PR-15 |
|---|---|---|
| Dev, açık sürümler: bulgu | 832 | 832 |
| Dev: P1 / P2 / P3 / P4 | 109 / 81 / 88 / 554 | 109 / 81 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 810 (97), 17 | 810 (97), 17 |
| Dev, düzeltilmiş sürümler: bulgu | 682 | 682 |
| dev2, açık sürümler: bulgu | 646 | **648** |
| dev2: P1 / P2 / P3 / P4 | 91 / 165 / 183 / 207 | **93 / 165 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 615 (88), 18 | **617 (90), 18** |
| dev2, düzeltilmiş sürümler: bulgu | 572 | 572 |
| Held-out, açık sürümler: bulgu | 402 | 402 |
| Held-out: P1 / P2 / P3 / P4 | 78 / 67 / 137 / 120 | 78 / 67 / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 392 (72), 6 | 392 (72), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 400 | 400 |

GT kademeleri: Dev 17/17 aynı; dev2 32/33 aynı, 1 yeni yakalanan; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| bentoml-ssrf `_bentoml_impl/serde.py:169` `.get()`, yüksek (P1) | **GT (bentoml-url-download).** İstek gövdesi `url := body.decode()` olarak okunuyor, `is_http_url(url)` yalnızca şemaya bakıyor, `client.get(url)` kullanıcının verdiği adrese istek atıyor. |
| bentoml-pickle `_bentoml_impl/serde.py:169`, yüksek | Aynı açık kod, bentoml'un pickle vakası için alınan eski sürümünde. Gerçek akış. |

Düzeltilmiş bentoml sürümü PR-13'ten beri bu satırda bulgu veriyor (sürüm `is_safe_url()` adlı bir proje
doğrulayıcısı ekliyor, motor onu tanımıyor); bu PR onu değiştirmiyor.

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-14 | PR-15 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,9 s | 8,5 s | 224 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 2,2 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 26,0 s | 26,0 s | |
| dev2, bütün vakalar (tek koşu) | 80,8 s | 80,0 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,39 s | 3,85 s | |

## Değerlendirme

Kesinliği bozmadan bir kaçırmayı kapatan küçük bir düzeltme: "şeması http olan URL" ile "güvenli URL" artık aynı
şey değil. dev2'de 1 vaka daha yakalanıyor, yeni yanlış pozitif yok. Held-out değişmedi.
