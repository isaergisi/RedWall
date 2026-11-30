# Faz 3 D7, PR-28: istek değeriyle satır okumanın diğer biçimleri de ORM okuması

"PR-27" main'deki kod (`9d19cb1`, PR #34), "PR-28" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** İstek değeri anahtar olarak kullanılıp okunan satır veritabanından gelir, istekten değil (Faz 3
  D6d). Yalnızca adı `...session` ile biten oturumlar ve `Model.objects` / `Model.query` zincirleri tanınıyordu.
  Yaygın üç biçim tanınmıyordu ve satırda kayıtlı dosya yolu ya da ad "kullanıcı girdisi" çıkıyordu:
  - başka adlı bir oturuma model sınıfı verilmesi: `with get_db() as db: db.get(File, file_id)`,
    `db.query(File).filter_by(id=file_id).first()`;
  - Django'nun async sorgu metotları: `await Conversation.objects.filter(id=pk).afirst()`;
  - değişkende tutulup sonra daraltılan sorgu: `query = Model.objects.filter(user=u)`, sonra
    `await query.filter(id=pk).afirst()`.
  İsteğin kendisinden gelen değerler ve `dict.get()` değişmiyor.
- **Dev:** vaka metrikleri ve GT kademeleri aynı; open-webui'de 5 yanlış bulgu kalktı (`db.get(File, id)` ile okunan
  dosya kaydındaki yol; yükleme sırasında `uuid` ve `os.path.basename()` ile kuruluyor).
- **dev2:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel (ORM bilgisi), benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`file_id`, `name` istekten) | PR-27 | PR-28 |
|---|---|---|
| `row = db.get(File, file_id)`; `FileResponse(row.path)` | yol bulgusu | bulgu yok |
| `row = db.query(File).filter_by(id=file_id).first()`; `open(row.path)` | yol bulgusu | bulgu yok |
| `c = await Conversation.objects.filter(id=file_id).afirst()`, değişkende tutulan sorgu üzerinde `afirst()`; `open(c.path)` | yol bulgusu | bulgu yok |
| `open(file_id)`; `paths = {"a": name}` ve `open(paths.get("a"))` | yol bulgusu | aynı |

## Testler

- Bütün takım: 378 geçti, 1 atlandı. Mevcut 374 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_orm_sessions.py`, 4 senaryo (yukarıdaki tablo): 3'ü "artık yok", 1'i "hâlâ bulgu".
- PR-27 koduna karşı: 3 "artık yok" senaryosu kalıyor, diğeri geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-27 TP/FN/FP/TN | PR-28 TP/FN/FP/TN | PR-28 P / R / F1 |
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

| | PR-27 | PR-28 |
|---|---|---|
| Dev, açık sürümler: bulgu | 837 | **832** |
| Dev: P1 / P2 / P3 / P4 | 111 / 83 / 89 / 554 | **108 / 81 / 89 / 554** |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 817 (100), 15 | **812 (97), 15** |
| Dev, düzeltilmiş sürümler: bulgu | 675 | 675 |
| dev2, açık sürümler: bulgu | 672 | 672 |
| dev2: P1 / P2 / P3 / P4 | 103 / 164 / 198 / 207 | 103 / 164 / 198 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 636 (97), 22 | 636 (97), 22 |
| dev2, düzeltilmiş sürümler: bulgu | 572 | 572 |
| Held-out, açık sürümler: bulgu | 414 | 414 |
| Held-out: P1 / P2 / P3 / P4 | 91 / 65 / 138 / 120 | 91 / 65 / 138 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 398 (80), 10 | 398 (80), 10 |
| Held-out, düzeltilmiş sürümler: bulgu | 412 | 412 |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| openwebui `webui/routers/files.py:179, 181, 202, 204`, `rag/main.py:1227`, yüksek (kalktı) | **Yanlış pozitiflerdi.** `Files.get_file_by_id(id)` → `with get_db() as db: db.get(File, id)`; yol, sunucunun yükleme sırasında `f"{UPLOAD_DIR}/{uuid}_{basename(ad)}"` olarak kaydettiği `file.meta["path"]`. İstekteki kimlik yalnızca hangi kaydın okunacağını seçiyor. |

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-27 | PR-28 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,9 s | 9,5 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,8 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 28,4 s | 25,9 s | |
| dev2, bütün vakalar (tek koşu) | 87,9 s | 88,3 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,14 s | 4,07 s | |

## Değerlendirme

ORM bilgisi PR'ı: dev'de 5 yanlış pozitif kalktı, kazanılan ya da kaybedilen vaka yok. Held-out değişmedi.
