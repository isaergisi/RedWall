# Faz 3 D6, PR-8: SQL kaçışı tırnak bağlamıyla ve bilinmeyen değerlerde sanitizer (D6e)

"PR-7" main'deki kod (`8a97f2a`, PR #13), "PR-8" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:**
  - **SQL kaçışı:** `MySQLdb.escape_string`, PyMySQL'in `escape_string`'i ve `connection.escape_string` tanınıyor.
    Kaçış yalnızca tırnak içindeki bir metin değerini korur. Bu yüzden değer sorguda tırnak arasındaysa
    (`f"... where name = '{e}'"`) SQL için temiz sayılıyor. Tırnaksız (`f"use {e}"`, `f"DROP USER {e}"`) ya da
    ters tırnak içinde bulgu olarak kalıyor. Bağlam metnin kurulduğu yerde denetleniyor: f-string, `+`, `%` ve
    `str.format`.
  - **Bilinmeyen değerde sanitizer:** bir sanitizer (`shlex.quote`, `html.escape` ...) kullanıcı girdisi olduğu
    bilinmeyen bir değeri de temizliyor. Sabitlerle ve temizlenmiş parçalarla kurulan metin temiz kalıyor.
    `"ls " + shlex.quote(name)` artık orta güvenli komut bulgusu değil. Her dalda temizlenen değer dallar
    birleşince de temiz.
- **Dev:** vaka metrikleri ve GT kademeleri aynı. Archery'de 2 P1 yanlış pozitif kalktı. Kaçışın tırnaksız
  kullanıldığı 3 Archery bulgusu P1 yüksek olarak kalıyor.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, GT kademeleri). **Held-out'ta kötüleşme yok.**
- **Süre ve bellek:** gürültü içinde (pgAdmin 9,0 / 9,3 s, Archery 1,9 / 1,8 s).
- Kural kütüphane davranışına dayanıyor; benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir
  kez ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

### Kaçış ne zaman yeterli

Değer, önündeki sabit metin bir tırnakla bitiyorsa ve arkasındaki sabit metin aynı tırnakla başlıyorsa tırnak
içinde sayılıyor. Öndeki tırnağın bir metin açması da gerekiyor: o noktaya kadar sabit metindeki tırnak sayısı
tek olmalı.

| İfade (`e` kaçışlı, `q` kaçışsız istek verisi) | Sonuç |
|---|---|
| `f"... where a = '{e}'"`, `"... '%s'" % e`, `"... '%s' and b = \"%s\"" % (e, e)` | temiz |
| `"... '{}'".format(e)`, `"... '{x}'".format(x=e)`, `"... '" + e + "' ..."` | temiz |
| `f"use {e}"`, `f"DROP USER {e};"`, ``f"select 1 from `{e}`"`` | bulgu |
| `f"... '{e}' and b = {q}"` (yanında kaçışsız değer) | bulgu |
| `"select '{0}' ... = {0}".format(e)` (aynı değer bir kez tırnaksız) | bulgu |
| `f"... 'x'{e}'y'"` (öndeki tırnak önceki metni kapatıyor) | bulgu |
| `f"... {e!r}"`, `"... %s" % e` | bulgu |
| `v = "'" + e` ve `f"... '{v}'"` (değere yapışık tırnak onu metnin dışına çıkarıyor) | bulgu |

Kurulan metnin kendisi "kaçışlı" sayılmıyor; kaçış yalnızca kaçış çağrısının sonucunda (ve `.decode()`, değişkene
atama gibi metni değiştirmeyen adımlarda) taşınıyor.

### Tasarımdan bir fark

D6 tasarımı, bağlam doğrulanamadığında bulgunun orta güvene inmesini öneriyordu. Bu PR bunu yapmıyor:
bağlam doğrulanamayan kaçışlı kullanım önceki gibi yüksek güvenli kalıyor. Tırnaksız kullanım gerçek bir açık
olabildiği için (Archery'deki `ALTER USER {user_host}` gibi) gerçek açıkların önem seviyesini korumak
tercih edildi.

### Bilinen sınırlar

- Modül düzeyindeki `MySQLdb.escape_string` bağlantının karakter setini ve `NO_BACKSLASH_ESCAPES` kipini bilmiyor.
  Çok baytlı karakter setlerinde (GBK gibi) ya da bu kipte kaçış aşılabilir. Bu durumlar kodda görünmediği için
  modellenmedi.
- `sql = "... '"` ve ardından `sql += e + "'"` gibi metni adım adım kuran kod tırnak içi olarak tanınmıyor; bulgu
  kalıyor.

## Testler

- Bütün takım: 258 geçti, 1 atlandı. Mevcut 243 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_sql_escape_context.py`, 15 senaryo: 7'si "artık bulgu yok" (f-string, `%` ve `%` demeti,
  `str.format`, `+`, PyMySQL ve `connection.escape_string`, kaçışlı parametre, `shlex.quote` ile kurulan komut,
  iki dalda da temizlenen parametre), 8'i "bulgu kalıyor" (tırnaksız ve ters tırnaklı kullanım, yanında kaçışsız
  değer, aynı değerin bir kez tırnaksız kullanılması, önceki metni kapatan tırnak, `!r` ve tırnaksız `%s`,
  değere yapışık tırnak, kaçışsız istek verisi, yalnızca bir dalda temizlenen parametre).
- PR-7 koduna karşı: "artık bulgu yok" senaryolarının 7'si kalıyor, "bulgu kalıyor" senaryolarının 8'i geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-7 ile aynı:

| Set | Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-7 | PR-8 |
|---|---|---|
| Dev, açık sürümler: bulgu | 820 | **818** |
| Dev: P1 / P2 / P3 / P4 | 100 / 78 / 88 / 554 | **98** / 78 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem) | 801 (91) | 799 (89) |
| Dev, düzeltilmiş sürümler: bulgu | 671 | 671 |
| Held-out, açık sürümler: bulgu | 401 | 401 |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 137 / 120 | 78 / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (grup) | 391 (6) | 391 (6) |
| Held-out, düzeltilmiş sürümler: bulgu | 399 | 399 |

### Dev'de değişen bulgular (hepsi elle incelendi)

| Bulgu | Değişim | Değerlendirme |
|---|---|---|
| Archery `sql/binlog.py:74`, SQL, P1 yüksek | kalktı | `binlog = MySQLdb.escape_string(binlog).decode("utf-8")`, sorgu `rf"purge master logs to '{binlog}';"`. Kaçışlı değer tırnak içinde. Yanlış pozitif. |
| Archery `sql/instance_account.py:130`, SQL, P1 yüksek | kalktı | `user`, `host`, `password1` kaçışlı; sorgu `f"create user '{user}'@'{host}' identified by '{password1}';"`. Üçü de tırnak içinde. Yanlış pozitif. |

Kalan kaçışlı ama tırnaksız kullanımlar (hepsi P1 yüksek, değişmedi): `instance_account.py:284`
(`ALTER USER {user_host} ...`), `:349` (`DROP USER {user_host};`), `instance_database.py:118`
(`create database {db_name};`). Dev'deki 17 vakanın GT bulguları aynı skor, kademe ve sırada.

Bilinmeyen değerde sanitizer değişikliği dev'de hiçbir bulguyu değiştirmedi (bu parça tek başına da ölçüldü).
Etkisi bu kalıbın görüldüğü kodla sınırlı.

### Held-out (yalnızca toplam)

Vaka metrikleri, bulgu sayısı, P1-P4 dağılımı ve GT kademeleri (13 vakanın 13'ünde) aynı.

### Süre ve bellek

3'er koşu, sırayla (`--engine python-ast`):

| Hedef | PR-7 | PR-8 | Tepe bellek |
|---|---|---|---|
| pgAdmin | 9,0 s | 9,3 s | 243 MB, aynı |
| Archery | 1,9 s | 1,8 s | 67 → 68 MB |
| Dev, bütün vakalar (tek koşu) | 22,5 s | 23,7 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,75 s | 3,59 s | |

## Değerlendirme

Etki küçük ama hedefli: dev'de iki P1 yanlış pozitif kalktı, kaçışın yetmediği üç yer ise P1 olarak kaldı.
Böylece analistin önüne gelen SQL bulgularında "kaçış var ama tırnaksız" ile "kaçış var ve tırnaklı" ayrılmış
oluyor. Held-out'ta değişiklik yok; held-out projelerinde bu kalıp ya yok ya da yakalanan akışları etkilemiyor.

## Kurallara uyum notu

Kaçış fonksiyonlarını ararken bir komut yanlışlıkla held-out kaynak ağaçlarını da taradı (`.cache/realworld/*-vuln`).
Çıkan satırlar geliştirme kararlarında kullanılmadı; bu PR'daki fonksiyon listesi D6 tasarımındaki listeyle
(MySQLdb, PyMySQL, `connection.escape_string`) aynı. Held-out sonuçlarına bakılmadı.
