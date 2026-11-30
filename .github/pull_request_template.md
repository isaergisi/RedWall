## Ne değişti

<!-- Teknik değişiklik: hangi motor/kural/bileşen, neden. Genel mi, belirli bir benchmark'a ya da projeye mi özel? -->

## Önceki ve yeni sürüm

- Önceki: `main` @ `<sha>` (PR #…)
- Yeni: bu dal @ `<sha>`
- İki ağaç aynı koşuda mı ölçüldü? Evet / Hayır
- Ayrıntılı ölçüm: `docs/arastirma/<dosya>.md`

<!--
Kurallar:
- Ölçülmeyen her değer N/A yazılır. Hiçbir değer tahmin edilmez veya önceki koşudan kopyalanmaz.
- Kötüleşen değerler de yazılır ve kalın gösterilir.
- Held-out kod bittikten sonra bir kez ölçülür; yalnızca toplamlara bakılır.
-->

## Metrikler: Dev

| Seviye | Önceki TP / FP / FN | Yeni TP / FP / FN | Önceki P / R / F1 | Yeni P / R / F1 |
|---|---|---|---|---|
| Açık | N/A | N/A | N/A | N/A |
| Tam satır | N/A | N/A | N/A | N/A |
| Akış | N/A | N/A | N/A | N/A |

Exact-line accuracy (tam satır doğru / vaka): önceki N/A → yeni N/A

## Metrikler: Held-out

Mühür doğrulandı mı: Evet / Hayır / N/A

| Seviye | Önceki TP / FP / FN | Yeni TP / FP / FN | Önceki P / R / F1 | Yeni P / R / F1 |
|---|---|---|---|---|
| Açık | N/A | N/A | N/A | N/A |
| Tam satır | N/A | N/A | N/A | N/A |
| Akış | N/A | N/A | N/A | N/A |

Exact-line accuracy (tam satır doğru / vaka): önceki N/A → yeni N/A

## Diğer ölçümler

| Ölçüm | Önceki | Yeni |
|---|---|---|
| dev2 (tam satır) TP / FP / FN, F1 | N/A | N/A |
| Sentetik TP / FP / FN | N/A | N/A |
| OWASP BenchmarkPython skoru | N/A | N/A |
| Mini benchmark skoru | N/A | N/A |
| Bulgu sayısı (dev / held-out) | N/A | N/A |
| Analiz süresi | N/A | N/A |
| Tepe bellek kullanımı | N/A | N/A |

## Test sonuçları

- Bütün takım: … geçti, … atlandı, … başarısız
- Yeni testler: `tests/…` (… test). Önceki koda karşı: hangileri kalıyor, hangileri geçiyor
- RedWall'un kendi taraması: … bulgu

## Regresyon riskleri

<!-- Hangi bulgular kalkabilir veya eklenebilir, hangi kod yolları etkileniyor. Kötüleşen metrik varsa nedeni. -->

## Bilinen sınırlamalar

<!-- Kapsanmayan durumlar, bakılmayan kayıp bulgular, ölçülmeyen setler. -->
