# Faz 3 D7, PR-21: çözümlenmiş yolda `relative_to()` bir sınır kontrolü

"PR-20" main'deki kod (`e895a2e`, PR #27), "PR-21" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `full.relative_to(base)`, `full` `base`'in içinde değilse `ValueError` atıyor. `is_relative_to()`
  (Python 3.9) öncesi yazılan kod sınırı böyle kontrol ediyor:
  `full = (base / name).resolve(); try: full.relative_to(base) except ValueError: continue`. Motor
  `if not full.is_relative_to(base):` biçimini tanıyordu ama bunu tanımıyordu, yol kontrolden sonra da kirli
  kalıyordu. Artık çözümlenmiş bir yolda `relative_to()` çağrısı çalıştıktan sonra yol, blokun geri kalanında yol
  sink'leri için temiz. Yol önce çözümlenmiş olmalı (`resolve()`, `realpath()`, `abspath()`): `base / "../x"`
  sözcüksel bir `relative_to()` kontrolünden geçer. `except` dalı devam ederse `try`'dan sonraki kod kontrol edilmemiş
  yolu görüyor.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** atomicagents'ın düzeltilmiş sürümündeki dosya seviyesi yanlış bulgu kalktı (dosya seviyesinde FP 6 → 5).
  astrbot'un yapılandırma dosyası yollarında 10 yanlış bulgu kalktı (açık ve düzeltilmiş sürümde). Yeni bulgu yok.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`name` istekten, `base` sabit) | PR-20 | PR-21 |
|---|---|---|
| `full = (base / name).resolve()`; `try: full.relative_to(base)` / `except ValueError: return`; `upload.save(full)` | yol bulgusu | bulgu yok |
| `full.relative_to(base)` tek başına bir satırda, sonra `open(full)` | yol bulgusu | bulgu yok |
| `full = base / name` (çözümlenmemiş), `full.relative_to(base)`, `open(full)` | yol bulgusu | yol bulgusu |
| `except ValueError: pass` ve `try`'dan sonra `open(full)` | yol bulgusu | yol bulgusu |
| `open(full)` kontrolden önce | yol bulgusu | yol bulgusu |

## Testler

- Bütün takım: 349 geçti, 1 atlandı. Mevcut 343 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_relative_to_guard.py`, 6 senaryo:
  - 3'ü "artık yok": `try`/`except ValueError` içinde `relative_to()` ve ardından kaydedilen yükleme, tek başına
    `relative_to()` satırı ve ardından `open`, `try` içinde kullanılan göreli kısım;
  - 3'ü "hâlâ": yol önce çözümlenmemiş, `except` dalı devam ediyor, dosya kontrolden önce açılıyor.
- PR-20 koduna karşı: 3 "artık yok" senaryosu kalıyor, diğer 3'ü geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-20 TP/FN/FP/TN | PR-21 TP/FN/FP/TN | PR-21 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 15/18/6/22 | **15/18/5/23** | 0,75 / 0,46 / 0,57 |
| dev2 | açık | 15/18/3/25 | 15/18/3/25 | 0,83 / 0,46 / 0,59 |
| dev2 | tam satır | 15/18/3/25 | 15/18/3/25 | 0,83 / 0,46 / 0,59 |
| dev2 | akış | 11/22/1/27 | 11/22/1/27 | 0,92 / 0,33 / 0,49 |
| Held-out (13, mühür doğrulandı) | açık | 5/8/5/8 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| Held-out | tam satır | 5/8/5/8 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| Held-out | akış | 4/9/3/10 | 4/9/3/10 | 0,57 / 0,31 / 0,40 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 15/33, held-out 5/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-20 | PR-21 |
|---|---|---|
| Dev, açık sürümler: bulgu | 822 | 822 |
| Dev: P1 / P2 / P3 / P4 | 101 / 79 / 88 / 554 | 101 / 79 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 804 (92), 14 | 804 (92), 14 |
| Dev, düzeltilmiş sürümler: bulgu | 670 | 670 |
| dev2, açık sürümler: bulgu | 638 | **628** |
| dev2: P1 / P2 / P3 / P4 | 88 / 160 / 183 / 207 | **82 / 156 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 607 (83), 17 | **599 (79), 16** |
| dev2, düzeltilmiş sürümler: bulgu | 546 | **535** |
| Held-out, açık sürümler: bulgu | 400 | 400 |
| Held-out: P1 / P2 / P3 / P4 | 81 / 64 / 135 / 120 | 81 / 64 / 135 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 387 (73), 8 | 387 (73), 8 |
| Held-out, düzeltilmiş sürümler: bulgu | 398 | 398 |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| astrbot-a `dashboard/routes/config.py:1114-1231`, 10 yüksek (kalktı; düzeltilmiş sürümde de) | **Yanlış pozitiflerdi.** Eklenti adı ve dosya yolu `(root / name).resolve(strict=False)` ve `relative_to(root)` ile kontrol ediliyor; kontrol başarısızsa istek "Invalid path" ile dönüyor. PR-19'un yüklemeyi kaydetme bulgusu (1144) da bunlardan biri. |
| atomicagents (düzeltilmiş) `dashboard/serve.py:109` (kalktı) | **Yanlış pozitifti** (PR-20): düzeltme tam bu biçimi kullanıyor. |

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-20 | PR-21 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,2 s | 9,0 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 27,5 s | 28,2 s | |
| dev2, bütün vakalar (tek koşu) | 83,9 s | 84,7 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,05 s | 4,15 s | |

## Değerlendirme

Yalnızca yanlış pozitif azaltan bir guard düzeltmesi: dev2'de 11 bulgu ve 1 yanlış pozitif vaka gitti, hiçbir gerçek
zafiyet kaybolmadı. Held-out değişmedi.
