# Faz 3 D7, PR-29: iki giriş noktası aynı sink'e ulaşınca kısa iz tutuluyor

"PR-28" main'deki kod (`a5ac812`, PR #35), "PR-29" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** Bir yardımcının içindeki sink'e (tablo adından SQL kuran `Engine.check()`) birden çok görünümden
  ulaşılabiliyor. Her görünüm aynı kural ve satırda bir bulgu veriyor, tarayıcı birini tutuyor. Eskiden izi en uzun
  olanı tutuyordu: bulgu en dolambaçlı yolla açıklanıyordu (archery'de değeri doğrudan geçiren görünüm yerine
  birkaç çağrı uzaktaki bir serializer kancası). Artık izi olan izsize, iki izden kısası uzuna tercih ediliyor.
  Hangi bulguların raporlandığı değişmiyor.
- **Dev:** bulgular aynı; archery-102 yeniden akış seviyesinde (9 → 10/17): PR-25'ten beri gösterilen uzun iz yerine
  görünümden doğrudan gelen iz seçiliyor.
- **dev2:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **Held-out:** vaka metrikleri, bulgu sayısı, P1-P4 ve GT kademeleri aynı. Gruplama: grup 10 → 9, kalem 398 → 399 (bazı bulguların gösterilen izi değişince bir grubun bulguları artık aynı izi paylaşmıyor). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Durum (aynı kural ve satır, aynı güven) | PR-28 | PR-29 |
|---|---|---|
| Biri doğrudan görünümden (2 adım), biri uzun bir iş akışından (6 adım) | uzun iz | kısa iz |
| Biri izli, biri izsiz | izli | izli |
| Güvenleri farklı | yüksek güvenli | aynı |

## Testler

- Bütün takım: 380 geçti, 1 atlandı. Mevcut 378 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_trace_choice.py`, 2 test: 1'i "artık kısa iz" (doğrudan görünüm ve uzun iş akışı aynı sink'e),
  1'i "hâlâ satır başına tek bulgu, izli".
- PR-28 koduna karşı: "artık" testi kalıyor, diğeri geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-28 TP/FN/FP/TN | PR-29 TP/FN/FP/TN | PR-29 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | **10/7/1/6** | 0,91 / 0,59 / 0,71 |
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

| | PR-28 | PR-29 |
|---|---|---|
| Dev, açık sürümler: bulgu | 832 | 832 |
| Dev: P1 / P2 / P3 / P4 | 108 / 81 / 89 / 554 | 108 / 81 / 89 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 812 (97), 15 | 812 (97), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 675 | 675 |
| dev2, açık sürümler: bulgu | 672 | 672 |
| dev2: P1 / P2 / P3 / P4 | 103 / 164 / 198 / 207 | 103 / 164 / 198 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 636 (97), 22 | 636 (97), 22 |
| dev2, düzeltilmiş sürümler: bulgu | 572 | 572 |
| Held-out, açık sürümler: bulgu | 414 | 414 |
| Held-out: P1 / P2 / P3 / P4 | 91 / 65 / 138 / 120 | 91 / 65 / 138 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 398 (80), 10 | **399 (81), 9** |
| Held-out, düzeltilmiş sürümler: bulgu | 412 | 412 |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı.

### Değişen bulgular

Eklenen ya da kalkan bulgu yok (dev, dev2). Değişen, aynı satırdaki iki bulgudan hangisinin izinin gösterildiği:
archery-102'de `ExecuteCheck` görünümünden `execute_check()`'e doğrudan gelen iz (GT kaynağından geçiyor).

Held-out'ta eklenen ya da kalkan bulgu yok (toplamlar); gruplama 10 grup / 398 kalemden 9 grup / 399 kaleme değişti. Hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-28 | PR-29 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,5 s | 9,5 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 27,6 s | 27,6 s | |
| dev2, bütün vakalar (tek koşu) | 82,6 s | 85,1 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,70 s | 3,78 s | |

## Değerlendirme

Bulgu kümesini değiştirmeyen bir seçim düzeltmesi: açıklama artık en kısa yolu gösteriyor ve PR-25'in dev'deki
akış seviyesi düşüşünü geri alıyor. Held-out'ta vaka sonucu ve bulgular değişmedi.
