# Faz 3 D7, PR-17: modül düzeyinde kurulup içe aktarılan nesnenin metotları izleniyor

"PR-16" main'deki kod (`a9066ad`, PR #23), "PR-17" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** calibre-web `cps/__init__.py`'de `calibre_db = db.CalibreDB()` kuruyor, görünümler onu
  `from . import calibre_db` ile alıyor. Motor `calibre_db`'nin hangi sınıfın nesnesi olduğunu bilmiyor,
  `calibre_db.get_book(book_id)` çağrısını bilinmeyen çağrı sayıp istekteki kimliği sonuca geçiriyordu:
  veritabanından okunan kitap yolu istek verisi gibi görünüyordu (PR-13 raporundaki 8 yanlış bulgu). Artık modül
  düzeyindeki bir ad, modülündeki her atama onu tek bir proje sınıfının nesnesine bağlıyorsa o sınıfa çözülüyor;
  başka modüllerde içe aktarıldığında da. Metotları diğer proje metotları gibi izleniyor (özet, sink'e ulaşan
  parametreler).
- İki farklı türde değer atanan ad ya da aynı adlı yerel değişken bu yolla çözülmüyor.
- **Dev:** vaka metrikleri ve GT kademeleri aynı. calibre-web'deki 13 yanlış bulgu kalktı (PR-13'te anlatılan 8'i ve
  aynı nedenle oluşan 5'i: kitap kimliğinden okunan kayıt). 4 yeni bulgu, hepsi gerçek akış (yönetici ayarı,
  aşağıda).
- **dev2:** vaka metrikleri ve GT kademeleri aynı. 9 yeni bulgu: mesop'ta 6 gerçek yol geçişi akışı, astrbot'ta
  3 düşük etkili akış (yalnızca dosya varlık kontrolü).
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; bulgu 403 → 407 (P1 +3, P2 +1). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`id` istekten) | PR-16 | PR-17 |
|---|---|---|
| `from . import calibre_db; book = calibre_db.get_book(id); os.remove(book.path)` (`get_book` ORM okuması) | yol bulgusu | bulgu yok |
| `from pkg.db import store; store.delete_cover(id)` (metot `os.remove(f"/covers/{id}")` yapıyor) | bulgu yok | yol bulgusu (çağrı satırında) |
| `store = Store()` ve başka bir dalda `store = None` | bilinmeyen çağrı | aynı (çözülmüyor) |
| `def view(): calibre_db = Other(); calibre_db.get_book(id)` (yerel ad) | modülün nesnesi değil | aynı |

## Testler

- Bütün takım: 325 geçti, 1 atlandı. Mevcut 318 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_module_instances.py`, 6 senaryo ve 1 test:
  - 3'ü "artık bulgu değil": içe aktarılan nesnenin metoduyla okunan satır (paketten, modülden adıyla, pakete içe
    aktarılan sınıftan kurulan nesne);
  - 1 test "artık bulgu": istek değeri metodun içindeki sink'e ulaşıyor, bulgu çağrı satırında;
  - 3'ü "hâlâ": argümandan yol kuran metot bulgu; iki türde değer atanan ad ve aynı adlı yerel değişken çözülmüyor.
- PR-16 koduna karşı: 4 test kalıyor ("artık" olanlar), diğerleri geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-16 TP/FN/FP/TN | PR-17 TP/FN/FP/TN | PR-17 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 12/21/6/22 | 12/21/6/22 | 0,67 / 0,36 / 0,47 |
| dev2 | açık | 11/22/4/24 | 11/22/4/24 | 0,73 / 0,33 / 0,46 |
| dev2 | tam satır | 11/22/4/24 | 11/22/4/24 | 0,73 / 0,33 / 0,46 |
| dev2 | akış | 7/26/2/26 | 7/26/2/26 | 0,78 / 0,21 / 0,33 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 11/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-16 | PR-17 |
|---|---|---|
| Dev, açık sürümler: bulgu | 832 | **823** |
| Dev: P1 / P2 / P3 / P4 | 109 / 81 / 88 / 554 | **103 / 78 / 88 / 554** |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 810 (97), 17 | **805 (94), 14** |
| Dev, düzeltilmiş sürümler: bulgu | 682 | **673** |
| dev2, açık sürümler: bulgu | 649 | **658** |
| dev2: P1 / P2 / P3 / P4 | 92 / 167 / 183 / 207 | **97 / 171 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 618 (89), 18 | **627 (94), 18** |
| dev2, düzeltilmiş sürümler: bulgu | 572 | **575** |
| Held-out, açık sürümler: bulgu | 403 | **407** |
| Held-out: P1 / P2 / P3 / P4 | 81 / 67 / 135 / 120 | **84 / 68 / 135 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 393 (75), 6 | **396 (77), 7** |
| Held-out, düzeltilmiş sürümler: bulgu | 401 | **405** |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı. calibreweb-cover-ssrf P1'de kalıyor, sırası 21/53'ten 15/44'e çıktı.

### Değişen bulgular (hepsi elle incelendi)

| Proje, dosya | Sayı | Değerlendirme |
|---|---|---|
| calibre-web `editbooks.py`, `helper.py`, `kobo.py` (kalktı) | 13 yüksek (açık sürüm), düzeltilmiş sürümde de 13 | **Yanlış pozitiflerdi.** Kitap kimliği ya da UUID'si `calibre_db.get_book()`, `get_book_by_uuid()` ile satır seçiyor; yol ve kapak verisi veritabanından geliyor. |
| calibre-web `db.py:538, 547, 573, 584` | 4 yüksek | Gerçek akış, yönetici yetkisiyle: ayarlar formundaki Calibre dizini `os.path.exists()`'e ve `text("attach database '{}' as calibre;".format(dbpath))` sorgusuna gidiyor; dizin adındaki bir tırnak SQL'i bozuyor. Bu çağrı yolu önceden görünmüyordu (`calibre_db.check_valid_db()` çözülmüyordu). |
| mesop `ai/common/example.py:175-198` | 6 yüksek | Gerçek yol geçişi akışı: `/save-interaction` gövdesindeki `prompt` → `generate_folder_name()` (`urllib.parse.quote()` `/` ve `.` karakterlerini korur) → `golden_example_store.save()` → `os.mkdir`, `open(..., "w")`. `prompt` olarak `../../x` verilirse dizin deponun dışında oluşuyor. |
| astrbot `core/utils/pip_installer.py:593, 632, 635` (açık ve düzeltilmiş) | 3 yüksek | Akış var, etkisi düşük: paneldeki paket adı modül adına, oradan `os.path.isfile(site_packages/<ad>/__init__.py)` kontrolüne gidiyor (yalnızca varlık kontrolü; panel zaten tasarım gereği pip paketi kuruyor). `pip_installer` modül düzeyinde kurulan bir nesne. |

Held-out'ta bulgu sayısı 403 → 407 (P1 +3, P2 +1); hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-16 | PR-17 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,7 s | 9,0 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 24,8 s | 25,2 s | |
| dev2, bütün vakalar (tek koşu) | 80,4 s | 82,4 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,76 s | 3,92 s | |

## Değerlendirme

PR-13'te sözü verilen düzeltme: içe aktarılan nesnenin metodu artık çözülüyor. dev'de 13 yanlış P1/P2 bulgu gitti,
yerine yönetici ayarlarından gelen 4 gerçek akış geldi; dev2'de 6 gerçek yol geçişi çıktı. Held-out'ta vaka sonucu değişmedi.
