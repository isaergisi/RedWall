# Faz 3 D6, PR-6: Sabit sunucuya eklenen girdi SSRF değil (D6f)

"PR-5" main'deki kod (`583cf1d`, PR #11), "PR-6" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** SSRF, kullanıcının uygulamanın konuşacağı sunucuyu seçebilmesi demek.
  `"https://api.example.com/items/" + q` ifadesinde şema ve sunucu kodda yazılı, ardından `/`, `?` ya da `#`
  geliyor; `q` yolu değiştirebilir ama sunucuyu değiştiremez. Böyle bir URL artık SSRF olarak raporlanmıyor.
  Değer diğer sink'ler için (kabuk, SQL, dosya yolu ...) kullanıcı girdisi olarak kalıyor.
- Sabit kısım `str.format` arkasında (`"{0}/items/{1}".format(BASE_URL, q)`) ve her yerde aynı sabit olan bir
  sınıf niteliğinde (`self.BASE_URL`) de bulunuyor; motor bunu bu PR'da öğrendi.
- **Dev:** vaka metrikleri ve GT kademeleri aynı. 7 bulgu kalktı, hepsi elle incelendi ve yanlış pozitif:
  pgAdmin'de 5 P2 SSRF, Open WebUI'da 1 P1 SSRF, calibre-web'de 1 P3 SQL.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı. Bulgu sayısı 403 → 401 (P3 139 → 137). **Held-out'ta
  kötüleşme yok.**
- **Süre ve bellek:** gürültü içinde (pgAdmin 8,4 / 8,7 s, Langflow 4,6 / 4,7 s; bellek +1-3 MB).
- Kural URL'nin yapısına dayanıyor; benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

### Sabit sunucu ne zaman var sayılıyor

Metnin başı kodda yazılı bir `şema://sunucu` ve hemen ardından `/`, `?` ya da `#` olmalı:

| İfade | Sonuç |
|---|---|
| `"https://api.example.com/items/" + q`, `f"https://api.example.com/v1/{q}"` | SSRF değil |
| `"https://api.example.com/v1/{}".format(q)`, `"https://api.example.com/v1/%s" % q` | SSRF değil |
| `BASE + q` (`BASE = "https://api.example.com/"`, modül sabiti) | SSRF değil |
| `"{0}/projects/{1}".format(self.BASE_URL, q)` (`BASE_URL` sınıf sabiti) | SSRF değil |
| `"https://" + q`, `f"https://{q}/status"`, `"https://{}/".format(q)` | SSRF (sunucuyu kullanıcı seçiyor) |
| `"https://api.example.com" + q` | SSRF (`q = ".evil.com"` ya da `"@evil.com"` sunucuyu değiştirir) |
| `urljoin("https://api.example.com/v1/", q)` | SSRF (`q` tam bir URL ise sunucuyu değiştirir) |
| `q + "/status"` | SSRF |

Sunucu kısmında `@`, `\`, boşluk, `{`, `}` ve `%` bulunamıyor; bunlar kullanıcı bilgisi ya da şablon işareti.

### Sınıf sabitleri

`self.BASE_URL` ya da `Client.BASE_URL` okuması, nitelik sınıfta, üst sınıflarında ve proje içindeki alt
sınıflarında **aynı sabit metin** olarak tanımlıysa ve bu sınıfların hiçbir metodunda `obj.BASE_URL = ...` ile
değiştirilmiyorsa o sabit sayılıyor. Aksi hâlde önceki gibi "bilinmeyen". Bu yalnızca SSRF'yi değil, sabit bir
sınıf niteliğinden kurulan kabuk komutu ya da SQL'i de etkiliyor: örneğin `os.system(self.CMD)` (`CMD = "uptime"`)
artık bulgu değil.

Sonuçlar sınıf başına önbelleğe alınıyor; ilk denemede pgAdmin taraması iki katına çıkmıştı, önbellekle fark
gürültü içinde kaldı.

## Testler

- Bütün takım: 235 geçti, 1 atlandı. Mevcut 223 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_ssrf_fixed_origin.py`, 12 senaryo: 6'sı "artık bulgu yok" (sabit sunucu + yol, f-string,
  `format` ve `%`, modül sabiti, sınıf sabitiyle `format`, sınıf sabiti olan kabuk komutu), 6'sı "bulgu kalıyor"
  (sunucuyu kullanıcı seçiyor, sunucudan sonra ayraç yok, `urljoin`, URL'nin tamamı kullanıcıdan, metotta
  değiştirilen sınıf niteliği, aynı URL kabuk komutunda).
- PR-5 koduna karşı: "artık bulgu yok" senaryolarının 6'sı kalıyor, "bulgu kalıyor" senaryolarının 6'sı geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-5 ile aynı:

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

| | PR-5 | PR-6 |
|---|---|---|
| Dev, açık sürümler: bulgu | 825 | **818** |
| Dev: P1 / P2 / P3 / P4 | 100 / 83 / 88 / 554 | 99 / **78** / 87 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem) | 806 (91) | 799 (90) |
| Dev, düzeltilmiş sürümler: bulgu | 677 | 671 |
| Held-out, açık sürümler: bulgu | 403 | 401 |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 139 / 120 | 78 / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (grup) | 393 (6) | 391 (6) |
| Held-out, düzeltilmiş sürümler: bulgu | 401 | 399 |

### Dev'de değişen bulgular (hepsi elle incelendi)

| Bulgu | Değişim | Değerlendirme |
|---|---|---|
| pgAdmin `misc/cloud/biganimal/__init__.py:304, 367, 384, 400, 422`, SSRF, P2 orta (açık ve düzeltilmiş sürüm) | kalktı | URL `'{0}/projects/{1}/...'.format(self.BASE_URL, ...)`, `BASE_URL = 'https://portal.biganimal.com/api/v3'`. URL'deki kimlikler yalnızca BigAnimal API'sindeki yolu seçiyor. Yanlış pozitif. |
| Open WebUI `apps/rag/search/jina_search.py:27`, SSRF, P1 | kalktı | `"https://s.jina.ai/" + query`: arama terimi sabit bir arama servisinin yoluna ekleniyor. Yanlış pozitif. |
| calibre-web `gdriveutils.py:188`, SQL, P3 orta (açık ve düzeltilmiş sürüm) | kalktı | SQL `GdriveId.__tablename__` ile kuruluyor; bu SQLAlchemy modelinde sabit bir tablo adı. Yanlış pozitif. |

Dev'deki 19 GT bulgusunun hepsi aynı skor, kademe ve sırada. Dev'deki tek SSRF açığı (calibre-web `cover`,
CVE-2022-0939) URL'nin tamamını kullanıcı verdiği için P1 olarak kalıyor.

### Held-out (yalnızca toplam)

Vaka metrikleri aynı; tespit edilen vakaların en iyi bulgusu ikisinde de 1 P1, 2 P2, 1 P3; 13 vakanın 13'ünde
kademe aynı. 2 P3 bulgu kalktı. Hangi bulguların kalktığına bakılmadı.

### Süre ve bellek

3'er koşu, sırayla (`--engine python-ast`):

| Hedef | PR-5 | PR-6 | Tepe bellek |
|---|---|---|---|
| pgAdmin | 8,4 s | 8,7 s | 240 → 243 MB |
| Langflow | 4,6 s | 4,7 s | 155 → 156 MB |
| Dev, bütün vakalar (tek koşu) | 24 s | 25 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,48 s | 3,59 s | |

Koşudan koşuya fark (pgAdmin'de 8,0 ile 9,0 s arası) PR'lar arasındaki farktan büyük.

## Değerlendirme

Vaka metrikleri değişmedi; bu PR SSRF'de analistin önüne gelen yanlış alarmları azaltıyor. Dev'de kalkan 7
bulgunun hepsi yanlış pozitif, gerçek açıkların hiçbiri etkilenmedi. Held-out'ta etki küçük (2 bulgu), çünkü
held-out projelerinde dış API'ye istek atan kod az. Kural yalnızca sunucunun kodda yazılı olduğu durumda
devreye giriyor; sunucuyu ya da URL'nin tamamını kullanıcı veriyorsa bulgu kalıyor.
