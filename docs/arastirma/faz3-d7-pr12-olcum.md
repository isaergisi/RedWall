# Faz 3 D7, PR-12: yardımcı fonksiyonun dönüş değeri parametre başına temizleniyor

"PR-11" main'deki kod (`83a3762`, PR #18), "PR-12" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:**
  - Bir yardımcı fonksiyonun özeti artık dönüş değerinin hangi sink'ler için temiz olduğunu **parametre başına**
    söylüyor. `def like_contains(column, value): return column.like("%" + value + "%")` eskiden "parametrelerini
    döndürür, hiçbir şey için temiz değil" diye özetleniyordu. Özet, bütün parametreleri aynı anda işaretleyip
    tek yürüyüşte çıkarılıyor; sütun (SQL metni) ile değer (bağlı parametre) birleşince ikisi de kirli görünüyordu.
    Şimdi 2-6 parametresi dönüş değerine ulaşan ve içinde bir sanitizer ya da SQL operatörü çağıran yardımcı, her
    parametre için ayrıca yürünüyor. Bu SQL'e özgü değil: `"ls " + shlex.quote(path) + " " + flags` yalnızca
    `path` istekten geliyorsa kabuk için temiz, `flags` istekten geliyorsa bulgu.
  - SQLAlchemy `col.contains(q)` de bağlı parametre (PR-11 listesine eklendi). Pandas'ta `.str.contains(q)` bir
    maske döndürüyor, SQL metni taşıyamıyor.
- **Neden:** PR-11'den sonra framework girdilerini (bottle, aiohttp, CherryPy ...) denediğimde contextforge ve
  rdiffweb'de yeni yanlış SQL bulguları çıktı. Sebep bu iki boşluktu: contextforge sorguları `_like_contains()`
  yardımcısıyla kuruyor, rdiffweb `contains()` kullanıyor. Framework girdileri PR'ı bu yüzden bunun arkasına alındı.
- **Dev, dev2, held-out:** bulgular, vaka metrikleri ve GT kademeleri aynı. Bu boşlukların ürettiği yanlış bulgular
  ancak yeni kaynaklar eklenince ortaya çıkıyor; bu PR onları önceden kapatıyor. **Held-out'ta kötüleşme yok,
  iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde). İlk denemede ek yürüyüşler flyto'yu %17 yavaşlattı; yalnızca sanitizer
  ya da SQL operatörü çağıran yardımcılar yürünecek şekilde daraltınca fark kalmadı.
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`q` istekten) | PR-11 | PR-12 |
|---|---|---|
| `where(like_contains(func.lower(Tool.name), q))` | SQL bulgusu | bulgu değil |
| `where(or_(like_contains(Tool.owner, q), Tool.team_id.in_(teams)))` | SQL bulgusu | bulgu değil |
| `where(Tool.name.contains(q))` | SQL bulgusu | bulgu değil |
| `os.system(ls_command(q, "-l"))` (`path` `shlex.quote` ile tırnaklanıyor) | komut bulgusu | bulgu değil |
| `os.system(ls_command("/srv", q))` (`flags` tırnaklanmıyor) | komut bulgusu | komut bulgusu |
| `where(column_like(q, "a%"))` (`literal_column(name).like(value)`) | SQL bulgusu | SQL bulgusu |
| `text("select ... " + q)`, `text("select " + re.match(p, q).group(1))` | SQL bulgusu | SQL bulgusu |
| `if q.startswith("a"): execute(f"... '{q}'")` | SQL bulgusu | SQL bulgusu |

Parametre başına yürüyüş yalnızca şu yardımcılarda yapılıyor: dönüş değerine 2-6 parametre ulaşıyor ve gövdede bir
sanitizer (`html.escape`, `int`, `shlex.quote`, adı `sanitize_`/`escape` ile ilgili bir fonksiyon ...) ya da bir
SQLAlchemy operatörü (`like`, `in_`, `func.*` ...) çağrılıyor. Bunun dışındaki yardımcılarda ayırt edilecek bir şey
yok; özet eskisi gibi. Bilinen sınır: yalnızca bir koşulla (`if a not in IZINLI: raise`) temizlenen parametreler
bu daraltma yüzünden ayrıca yürünmüyor.

`match` listede yok: `re.match(p, q).group(1)` `q`'nun bir parçasını döndürüyor. `startswith` ve `endswith` zaten bool
döndürüyor sayılıyordu.

## Testler

- Bütün takım: 293 geçti, 1 atlandı. Mevcut 285 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_sql_bound_helpers.py`, 8 senaryo:
  - 4'ü "artık bulgu değil": değeri `like()`'a veren yardımcı, aynı yardımcı başka koşullarla birlikte,
    `contains()`, bir argümanı kabuk için tırnaklayan yardımcı o argümanla çağrılınca.
  - 4'ü "hâlâ bulgu": aynı yardımcı tırnaklamadığı argümanla, sütunu istekten kurulan SQL metni olan yardımcı,
    `text()` ve `match()` grubu, `startswith()` çağrıldığı metni temizlemiyor.
- PR-11 koduna karşı: 4 "artık bulgu değil" senaryosu kalıyor, 4 "hâlâ bulgu" senaryosu geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-11 ile aynı:

| Set | Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | açık | 9/24/2/26 | 0,82 / 0,27 / 0,41 |
| dev2 | tam satır | 9/24/2/26 | 0,82 / 0,27 / 0,41 |
| dev2 | akış | 4/29/0/28 | 1,00 / 0,12 / 0,22 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 9/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00,
ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-11 | PR-12 |
|---|---|---|
| Dev, açık sürümler: bulgu | 824 | 824 |
| Dev: P1 / P2 / P3 / P4 | 102 / 80 / 88 / 554 | 102 / 80 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 805 (93), 15 | 805 (93), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 674 | 674 |
| dev2, açık sürümler: bulgu | 620 | 620 |
| dev2: P1 / P2 / P3 / P4 | 87 / 149 / 177 / 207 | 87 / 149 / 177 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 598 (84), 15 | 598 (84), 15 |
| dev2, düzeltilmiş sürümler: bulgu | 545 | 545 |
| Held-out, açık sürümler: bulgu | 401 | 401 |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 137 / 120 | 78 / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 391 (72), 6 | 391 (72), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 399 | 399 |

GT kademeleri: dev 17/17, dev2 33/33, held-out 13/13 aynı. Dev ve dev2'de bulgu bulgu karşılaştırıldı, fark yok.

Etkisi bir sonraki kaynak PR'ında görülüyor: framework girdileri PR-11'in üstüne eklendiğinde contextforge'da 6,
rdiffweb'de 1 yanlış SQL bulgusu çıkıyordu (`_like_contains()` ve `contains()`). Bu PR'ın üstüne eklenince
çıkmıyorlar; o PR'ın raporunda ayrıca ölçülecek.

### Süre ve bellek

Sırayla, tek süreçte (`--engine python-ast`):

| Hedef | PR-11 | PR-12 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,6 s | 9,1 s | 223 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 1,9 s | 66 MB, aynı |
| flyto (3 koşu, sırayla) | 7,0 / 7,7 / 8,0 s | 7,7 / 7,5 / 8,0 s | 216 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 23,2 s | 23,0 s | |
| dev2, bütün vakalar (tek koşu) | 76,8 s | 78,3 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,65 s | 3,79 s | |

pgAdmin koşuları 7,6-9,7 s arasında değişiyor; fark gürültü içinde.

## Değerlendirme

Küçük bir kesinlik düzeltmesi; ölçülen setlerde bugün bir bulguyu değiştirmiyor. Asıl kazanç, yardımcı fonksiyonla
kurulan SQLAlchemy sorgularının ve tek argümanı tırnaklayan komut yardımcılarının, yeni kaynaklar eklendikçe yanlış
bulgu üretmemesi. Held-out değişmedi.
