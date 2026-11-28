# Faz 3 D6, PR-5: ORM okumaları kullanıcı girdisi değil (D6d)

"PR-4" main'deki kod (`313c293`, PR #10), "PR-5" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** Bilinmeyen çağrı kuralı (K8) ORM okumalarında artık uygulanmıyor. `Model.objects.get(pk=x)`,
  `Model.query.filter_by(id=x).first()`, `session.query(Model).filter_by(...)`, `session.get(Model, x)` ve
  `get_object_or_404(Model, pk=x)` istekteki değeri hangi satırın okunacağını seçmek için kullanıyor; satırın
  alanları veritabanından geliyor. Sonuç "bilinmeyen" sayılıyor, kullanıcı girdisi değil.
- **Dev:** vaka metrikleri ve GT kademeleri aynı. 3 yanlış pozitif kalktı (pgAdmin'de P1 `shutil.rmtree`, Archery'de
  2 P2 `.exists()`); veritabanından okunan geri alma kaydıyla kurulan 2 SQL bulgusu P1'den P3'e indi.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı. **Bulgu sayısı 446 → 403 (−43)**, P2 101 → 66, P3 147 →
  139, P1 aynı (78). Düzeltilmiş sürümlerde 444 → 401. **Held-out'ta kötüleşme yok.**
- **Süre:** pgAdmin 8,1 → 7,6 s, Archery 1,8 → 1,7 s; bellek aynı.
- Kural çerçeve bilgisine dayanıyor (Django manager'ı, Flask-SQLAlchemy `Model.query`, SQLAlchemy oturumu);
  benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca toplamlara
  bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

### Hangi çağrılar ORM okuması

| Kalıp | Örnek |
|---|---|
| Django manager'ı ve sorgu zinciri | `Model.objects.filter(name=x).first()`, `Model.objects.get(pk=x)` |
| Flask-SQLAlchemy | `Model.query.filter_by(id=x).first()` (`Model` projedeki bir sınıf) |
| SQLAlchemy oturumu | `db.session.query(Model).filter_by(...).one()`, `session.get(Model, x)`, `session.scalars(stmt)` |
| Kısayollar | `django.shortcuts.get_object_or_404`, `get_list_or_404` |

Zincirdeki her metot okuma metodu olmalı (`filter`, `get`, `first`, `all`, `values`, `order_by`, `exists`,
`count` ...). Yazma metotları (`create`, `get_or_create`, `update`) ve projenin kendi manager metotları okuma
sayılmıyor; onlar önceki gibi izleniyor.

### Sonuç "bilinmeyen", silinmiş değil

- Kullanıcı girdisi gerektiren sink'ler (yol, URL, girdiden kurulan SQL) okunan satırın alanlarıyla artık
  tetiklenmiyor.
- Bilinmeyen değeri de raporlayan sink'ler (kabuk komutu, `eval`) raporlamaya devam ediyor; bulgu izsiz ve orta
  güvenli oluyor. Önceden kaydedilmiş bir değer saldırganın yazdığı veri olabilir (ikinci derece akış). Bu PR o
  akışı modellemiyor ama bu sink'lerde bulguyu da kaldırmıyor.
- `Model.objects.filter(name=x).first().name` gibi, filtrelenen alanın kendisini okuyan nadir durumda değer
  istekteki değere eşit. Bu durum da "bilinmeyen" sayılıyor (bilinen sınır).

## Testler

- Bütün takım: 223 geçti, 1 atlandı. Mevcut 213 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_orm_reads.py`, 10 test: 9 senaryo (6'sı "artık bulgu yok", 3'ü "bulgu kalıyor": istek değerinin
  kendisi, `create` ile yazılan satır, projenin kendi manager metodu) ve satırdan kurulan kabuk komutunun orta
  güvenle raporlanmaya devam etmesi.
- PR-4 koduna karşı: "artık bulgu yok" senaryolarının 6'sı ve komut testi kalıyor, "bulgu kalıyor" senaryolarının
  3'ü geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-4 ile aynı:

| Set | Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|---|
| Dev (17) | açık | 16/1/1/6 | 0,94 / 0,94 / 0,94 |
| Dev | tam satır | 13/4/1/6 | 0,93 / 0,77 / 0,84 |
| Dev | akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-4 | PR-5 |
|---|---|---|
| Dev, açık sürümler: bulgu | 828 | 825 |
| Dev: P1 / P2 / P3 / P4 | 103 / 85 / 86 / 554 | 100 / 83 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem) | 809 (94) | 806 (91) |
| Dev, düzeltilmiş sürümler: bulgu | 678 | 677 |
| Held-out, açık sürümler: bulgu | 446 | **403** |
| Held-out: P1 / P2 / P3 / P4 | 78 / 101 / 147 / 120 | 78 / **66** / **139** / 120 |
| Held-out: gruplama sonrası kalem (grup) | 430 (11) | 393 (6) |
| Held-out, düzeltilmiş sürümler: bulgu | 444 | 401 |

### Dev'de değişen bulgular (hepsi elle incelendi)

| Bulgu | Değişim | Değerlendirme |
|---|---|---|
| pgAdmin `bgprocess/processes.py:804`, `shutil.rmtree(logdir)`, P1 (açık ve düzeltilmiş sürüm) | kalktı | `logdir`, `Process.query.filter_by(user_id=..., pid=pid).first()` ile okunan kayıttan. URL'deki `pid` yalnızca hangi kaydın okunacağını seçiyor. D6 analizinde yanlış pozitif olarak işaretlenmişti. |
| Archery `query_privileges.py:512` ve `:539`, `.exists()`, P2 | kalktı | `QueryPrivileges.objects.filter(...).exists()` dosya yolu kontrolü sanılıyordu. Yanlış pozitif. |
| Archery `goinception.py:248` ve `:256`, SQL, P1 yüksek → P3 orta | kademe indi | SQL, `SqlWorkflow.objects.get(id=...)` ile okunan iş akışının geri alma kayıtlarından kuruluyor. İkinci derece akış: bulgu kalıyor ama kaynağı bilinmiyor. |

Dev'deki 19 GT bulgusunun hepsi aynı skor, kademe ve sırada.

### Held-out (yalnızca toplam)

Vaka metrikleri aynı; tespit edilen vakaların en iyi bulgusu ikisinde de 1 P1, 2 P2, 1 P3; 13 vakanın 13'ünde
kademe aynı. 43 bulgu kalktı: 35'i P2, 8'i P3. D6 analizi held-out'ta yolunda veritabanı ya da ORM okuması olan
34 P1 bulgu saymıştı (D5 kodunda); bu PR o sınıfı hedefliyor. Hangi bulguların kalktığına bakılmadı.

### Süre ve bellek

3'er koşu, sırayla:

| Hedef | PR-4 | PR-5 | Tepe bellek |
|---|---|---|---|
| pgAdmin (`--engine python-ast`) | 8,1 s | 7,6 s | 222 MB, aynı |
| Archery | 1,8 s | 1,7 s | 67 MB, aynı |

## Değerlendirme

Vaka metrikleri değişmedi; bu PR'ın kazancı analistin önüne gelen gürültüde. Held-out'ta bulguların %10'u
(43/446) kalktı ve GT'lerin hiçbiri etkilenmedi. İkinci derece (kaydedilmiş veri) akışlarını ayrıca modellemek
D7-D8'in konusu; o zamana kadar bu akışlar kabuk ve kod çalıştırma sink'lerinde orta güvenli bulgu olarak
kalıyor.
