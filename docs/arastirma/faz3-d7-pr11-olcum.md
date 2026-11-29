# Faz 3 D7, PR-11: SQLAlchemy operatörlerine verilen değer bağlı parametre

"PR-10" main'deki kod (`48c9f4a`, PR #17), "PR-11" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** SQLAlchemy'de `Tool.team_id.in_(teams)`, `Tool.name.ilike(f"%{q}%")`, `col.between(a, b)`,
  `func.lower(q)`, `literal(q)` ve `bindparam("n", q)` bir ifade kuruyor; değer SQL metnine yazılmıyor, ayrı bir
  parametre olarak gönderiliyor. Motor bu ifadeyi istek verisiyle kurulmuş bir metin sayıyor ve `execute()`
  satırında yüksek güvenli SQL injection raporluyordu. Artık bu operatörlerden geçen değer yalnızca SQL için
  temiz sayılıyor; başka sink'ler için (dosya yolu, komut, URL ...) kullanıcı girdisi olarak kalıyor.
- **Neden:** dev2'de 23 yanlış SQL bulgusu bu kalıptan geliyordu (contextforge'da 20, astrbot-a'da 3). Sonraki
  PR'da eklenecek framework girdileri (bottle, aiohttp ...) aynı kalıptan yeni yanlış bulgular çıkarıyordu; bu
  yüzden bu PR önce geliyor.
- **Dev:** her şey aynı (vaka metrikleri, bulgular, GT kademeleri).
- **dev2:** vaka metrikleri ve GT kademeleri aynı; bulgu 643 → 620, P1 107 → 87. Düşen 23 bulgunun hepsi elle
  incelendi, hepsi yanlış pozitif.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; bulgu 402 → 401, P1 79 → 78. **Held-out'ta kötüleşme yok,
  vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik SQLAlchemy'nin belgelenmiş davranışına dayanıyor, benchmark'a ya da projeye özel değil. Held-out kod
  bittikten sonra ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`q` istekten) | PR-10 | PR-11 |
|---|---|---|
| `select(Tool).where(Tool.team_id.in_(teams))` / `notin_()` / `is_()` | SQL bulgusu | bulgu değil |
| `Tool.name.ilike(f"%{q}%")`, `or_(Tool.name.like(term), ...)` | SQL bulgusu | bulgu değil |
| Koşullar önce listeye toplanıp `where(*conds)` | SQL bulgusu | bulgu değil |
| `Tool.created.between(q, q)` | SQL bulgusu | bulgu değil |
| `func.lower(q)`, `literal(q)`, `bindparam("n", q)` | SQL bulgusu | bulgu değil |
| `text(f"... '{q}'")`, `where(text("name = " + q))` | SQL bulgusu | SQL bulgusu |
| `literal_column(q)`, `execute(f"select ... '{q}'")` | SQL bulgusu | SQL bulgusu |
| `literal_column(q).in_(teams)`, `text(q).like("a%")` | SQL bulgusu | SQL bulgusu |

Kural: operatörün argümanları bağlı parametre (SQL için temiz). Operatörün çağrıldığı sütun ise SQL metni ve akışını
koruyor; `literal_column(q).in_(...)` istekten gelen SQL metni olarak kalıyor.

`contains`, `match` ve `startswith` listede yok: bunlar aynı zamanda `str` ve `re` metotları, bir metni temiz sayıp
gerçek bulguyu gizleyebilirler. Operatör adları içe aktarmaya bakılmadan tanınıyor (`Tool` projenin kendi model
sınıfı, SQLAlchemy'den gelmiyor). Bilinen sınır: projenin kendi `like()` ya da `between()` metodu SQL metni
döndürüyorsa bu metin artık SQL bulgusu vermez; dev ve dev2'de böyle bir metot yok. Değer diğer kurallar için
kirli kaldığından başka bir bulgu kaybolmuyor.

## Testler

- Bütün takım: 285 geçti, 1 atlandı. Mevcut 277 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_sqlalchemy_bound.py`, 8 senaryo:
  - 5'i "artık bulgu değil": `in_()`/`notin_()`, istek verisinden kurulan desenle `like()`/`ilike()`, listeye
    toplanan koşullar, `query().filter()` ve `between()`, `func.lower()`/`literal()`/`bindparam()`.
  - 3'ü "hâlâ bulgu": `text()` ile istek verisi, `literal_column()` ve sorgu metni, istekten kurulan SQL metni
    üzerinde çağrılan operatör.
- PR-10 koduna karşı: 5 "artık bulgu değil" senaryosu kalıyor, 3 "hâlâ bulgu" senaryosu geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-10 ile aynı:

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

Tam satır doğruluğu: dev 14/17, dev2 9/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 (SQL kategorisi
89/5/0/0/11, aynı) ve mini +1,00, ikisi de aynı.

Vaka metrikleri değişmedi, çünkü düşen bulgular hiçbir vakanın GT satırında değildi ve düzeltilmiş sürümlerde de aynı
bulgular vardı (vaka düzeyindeki FP sayısı dosya/zafiyet eşleşmesine bakıyor).

### Bulgu sayıları ve P1-P4

| | PR-10 | PR-11 |
|---|---|---|
| Dev, açık sürümler: bulgu | 824 | 824 |
| Dev: P1 / P2 / P3 / P4 | 102 / 80 / 88 / 554 | 102 / 80 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 805 (93), 15 | 805 (93), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 674 | 674 |
| dev2, açık sürümler: bulgu | 643 | **620** |
| dev2: P1 / P2 / P3 / P4 | 107 / 152 / 177 / 207 | **87 / 149** / 177 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 621 (104), 15 | **598 (84)**, 15 |
| dev2, düzeltilmiş sürümler: bulgu | 568 | 545 |
| Held-out, açık sürümler: bulgu | 402 | **401** |
| Held-out: P1 / P2 / P3 / P4 | 79 / 66 / 137 / 120 | **78** / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 392 (73), 6 | 391 (72), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 400 | 399 |

GT kademeleri: dev 17/17, dev2 33/33, held-out 13/13 aynı. Gerçek zafiyetlerin hiçbiri kademe değiştirmedi.

### Değişen bulgular (hepsi elle incelendi)

dev2'de 23 SQL bulgusu düştü, hiç yeni bulgu yok:

| Proje, dosya | Sayı | Kod | Değerlendirme |
|---|---|---|---|
| contextforge `admin.py` | 11 yüksek | Listeleme sorguları: `in_(team_ids)`, `is_(...)`, `func.lower(...)` ve arama için `ilike()` ile kurulan `select()` | Yanlış pozitif: değerler bağlı parametre. |
| contextforge `services/` (a2a, export, server ×2, team_management ×2, token_catalog) | 7 yüksek | Aynı kalıp: `in_()`, `is_()`, `ilike()` | Yanlış pozitif. |
| contextforge `services/email_auth_service.py` | 2 yüksek | Arama terimi `ilike()` ile, ekip kısıtı `in_()` ile | Yanlış pozitif. |
| astrbot-a `core/db/sqlite.py` | 3 orta | `col.in_(ids)` | Yanlış pozitif. |

Dev'de değişen bulgu yok. Held-out'ta 1 bulgu düştü (P1); bu ölçümde hangi bulgu olduğuna bakılmadı.

### Süre ve bellek

Sırayla, tek süreçte (`--engine python-ast`):

| Hedef | PR-10 | PR-11 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,7 s | 9,3 s | 223 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 1,5 s | 66 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 23,9 s | 23,3 s | |
| dev2, bütün vakalar (tek koşu) | 75,5 s | 75,8 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,68 s | 3,59 s | |

pgAdmin ve Archery'deki farklar koşudan koşuya değişen gürültü (pgAdmin koşuları 8,1-9,6 s arasında).

## Değerlendirme

Küçük bir kesinlik düzeltmesi: SQLAlchemy ifadelerinde değerin SQL metnine yazılmadığı yerler artık SQL bulgusu
vermiyor. dev2'de P1 kalemi %19 azaldı (104 → 84) ve hiçbir gerçek bulgu kaybolmadı. Vaka düzeyinde metrik
değişmedi; bu PR kaçırılan vakaları bulmak için değil, sonraki kaynak PR'larının yanlış SQL bulguları çoğaltmaması
için. Held-out değişmedi.
