# Faz 3 D7, PR-20: `http.server` ve Tornado istek işleyicileri kaynak

"PR-19" main'deki kod (`46ed5b5`, PR #26), "PR-20" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `http.server` üzerine kurulan bir sunucu isteği işleyici nesnesinden okuyor: `BaseHTTPRequestHandler`
  (ya da `SimpleHTTPRequestHandler`) sınıfından türeyen bir sınıfın `do_GET`/`do_POST` metotlarında `self.path`,
  `self.headers`, `self.rfile`. Tornado işleyicileri alanları `self.get_argument("q")` ile okuyor, URL deseninin
  gruplarını `get(self, slug)` parametreleri olarak alıyor. Bunların hiçbiri kaynak değildi: `self.path`'i kendi
  dizinine ekleyip dosyayı açan bir panel bulgu vermiyordu. Artık bu tabanlardan (doğrudan ya da proje sınıfları
  üzerinden) türeyen sınıflarda kaynak. Sunucunun imzaladığı `get_secure_cookie` temiz; aynı adlar başka bir sınıfta
  istek verisi değil.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** atomicagents-dashboard artık yakalanıyor (P1, tam satır). Düzeltilmiş sürümde dosya seviyesinde 1 bulgu
  (açık seviyesinde değil): düzeltme yolu `relative_to()` ile kontrol ediyor, motor bunu PR-21'de tanıyor.
- **Held-out:** **1 vaka daha yakalanıyor (P1, tam satır): 4/13 → 5/13.** Açık seviyesinde FP 4 → 5 (bir düzeltilmiş sürüm de bulgu veriyor); kesinlik 0,50 aynı, duyarlılık 0,31 → 0,38, F1 0,38 → 0,43. Bulgu 390 → 400. Diğer GT'lerin kademeleri aynı. **Held-out'ta kötüleşme yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod | PR-19 | PR-20 |
|---|---|---|
| `class H(BaseHTTPRequestHandler): def do_GET(self): open(os.path.join(ROOT, self.path.lstrip("/")))` | bulgu yok | yol bulgusu |
| Aynısı, işleyici bir proje sınıfı üzerinden türüyor ve dosyayı yardımcı metot okuyor | bulgu yok | yol bulgusu (çağrı satırında) |
| `os.system("echo " + self.headers["X-Name"])`, `self.rfile.read(n)` | bulgu yok | komut bulgusu |
| Tornado: `open(self.get_argument("path"))`, `def get(self, slug): open(slug)` | bulgu yok | yol bulgusu |
| `if self.path in IZINLI: open(self.path)`, `self.get_secure_cookie("u")`, başka sınıfta `self.path` | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 343 geçti, 1 atlandı. Mevcut 338 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_request_handlers.py`, 5 senaryo:
  - 4'ü "artık bulgu": `http.server` işleyicisinin `self.path`'i, proje sınıfı üzerinden türeyen işleyici ve
    yardımcı metot, istek gövdesi ve başlıklar, Tornado argümanları ve URL grupları;
  - 1'i "hâlâ temiz": izin listesindeki yol, imzalı çerez, başka bir sınıf.
- PR-19 koduna karşı: 4 "artık bulgu" senaryosu kalıyor, diğeri geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-19 TP/FN/FP/TN | PR-20 TP/FN/FP/TN | PR-20 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 14/19/5/23 | **15/18/6/22** | 0,71 / 0,46 / 0,56 |
| dev2 | açık | 14/19/3/25 | **15/18/3/25** | 0,83 / 0,46 / 0,59 |
| dev2 | tam satır | 14/19/3/25 | **15/18/3/25** | 0,83 / 0,46 / 0,59 |
| dev2 | akış | 10/23/1/27 | **11/22/1/27** | 0,92 / 0,33 / 0,49 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | **5/8/5/8** | 0,50 / 0,39 / 0,43 |
| Held-out | tam satır | 4/9/4/9 | **5/8/5/8** | 0,50 / 0,39 / 0,43 |
| Held-out | akış | 3/10/2/11 | **4/9/3/10** | 0,57 / 0,31 / 0,40 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 14/33 → **15/33**, held-out 4/13 → **5/13**. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-19 | PR-20 |
|---|---|---|
| Dev, açık sürümler: bulgu | 822 | 822 |
| Dev: P1 / P2 / P3 / P4 | 101 / 79 / 88 / 554 | 101 / 79 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 804 (92), 14 | 804 (92), 14 |
| Dev, düzeltilmiş sürümler: bulgu | 670 | 670 |
| dev2, açık sürümler: bulgu | 633 | **638** |
| dev2: P1 / P2 / P3 / P4 | 85 / 158 / 183 / 207 | **88 / 160 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 602 (80), 17 | **607 (83), 17** |
| dev2, düzeltilmiş sürümler: bulgu | 545 | **546** |
| Held-out, açık sürümler: bulgu | 390 | **400** |
| Held-out: P1 / P2 / P3 / P4 | 76 / 60 / 134 / 120 | **81 / 64 / 135 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 378 (68), 7 | **387 (73), 8** |
| Held-out, düzeltilmiş sürümler: bulgu | 388 | **398** |

GT kademeleri: Dev 17/17 aynı; dev2 32/33 aynı, 1 yeni yakalanan; Held-out 12/13 aynı, 1 yeni yakalanan.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| atomicagents `dashboard/serve.py:68-81`, 5 yüksek (P1) | **GT (atomicagents-dashboard).** `do_GET`: `self.path` → `DASHBOARD_DIR / path` → `.exists()`, `_serve_file()` içinde `.read_bytes()`. Kontrol yok. |
| atomicagents (düzeltilmiş) `dashboard/serve.py:109`, yüksek | **Yanlış pozitif:** düzeltme `_serve_file_contained()` içinde `resolve()` sonrası `relative_to()` kullanıyor. PR-21'de kalkıyor. |

Held-out'ta 10 yeni bulgu (P1 +5, P2 +4, P3 +1); 1 GT vakası artık yakalanıyor (P1). Hangi vaka ve bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-19 | PR-20 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,7 s | 9,2 s | 227 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 27,7 s | 27,5 s | |
| dev2, bütün vakalar (tek koşu) | 83,5 s | 83,9 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,85 s | 4,05 s | |

## Değerlendirme

Küçük ama gerçek bir kaynak boşluğu: standart kütüphanenin HTTP sunucusu ve Tornado. dev2'de 1 vaka daha
yakalanıyor; düzeltilmiş sürümdeki 1 dosya seviyesi bulgu PR-21'de gidiyor. Held-out'ta 1 vaka daha yakalanıyor (5/13); kesinlik aynı, duyarlılık ve F1 yükseldi.
