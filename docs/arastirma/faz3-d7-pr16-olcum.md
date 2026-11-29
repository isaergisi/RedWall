# Faz 3 D7, PR-16: bottle, aiohttp, CherryPy ve Starlette `Request` girdileri kaynak

"PR-15" main'deki kod (`1c5ff75`, PR #22), "PR-16" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** motor Flask, Django ve FastAPI girdilerini tanıyordu; aynı derecede yaygın birkaç framework'ün
  girdileri kaynak değildi. Artık:
  - bottle: `request.forms`, `request.query`, `request.params`; `@route('/x/<name>')`, `@get`, `@post` ile tanımlanan
    yolların parametreleri (`<id:int>` gibi sayı parametreleri hariç);
  - aiohttp: `request.query` ve `request.match_info` (URL'nin yol parametreleri); Pyramid ve CherryPy
    `request.params`;
  - CherryPy: `@cherrypy.expose` metotlarının parametreleri (sorgu ve form alanları, yol parçaları);
  - bir yolun `*args` ve `**kwargs`'ı (CherryPy yol parçalarını `*args` ile veriyor); yolun bütün URL değişkenleri
    sayı ya da adlı parametreyse temiz. `os.path.join(root, *parts)` gibi açan çağrı öğeleri taşıyor;
  - bir yolun dışında Starlette/FastAPI `Request` diye tiplenmiş parametre, adı ne olursa olsun (`req: Request`):
    gövde, sorgu, başlıklar ve form istemcinin. Adı `request` olan parametre zaten tanınıyordu.
- **Dev:** her şey aynı (bulgular bulgu bulgu karşılaştırıldı).
- **dev2:** aitgui-script (bottle `request.forms`) artık yakalanıyor. contextforge'daki bir yanlış SQL bulgusu
  kalktı (`and_(*conditions)` artık listedeki öğeleri taşıyor, öğeler bağlı parametre). Bedeli: aitgui'nin
  düzeltilmiş sürümünde `pathlib.Path(script_name)` satırında 1 yanlış bulgu (düzeltme yolu `resolve()` ve
  `is_relative_to()` ile kontrol ediyor, ama `Path()` kurmak sink sayılıyordu). Bu bulgu PR-18'de (`Path()` sink
  değil) kalkıyor; o yüzden dev2 açık seviyesinde FP 3 → 4, PR-18'de tekrar 3.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; bulgu 402 → 403, P1 78 → 81, P3 137 → 135. **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- PR-12 bu PR için hazırlık olarak birleştirilmişti: framework girdileri PR-11'in üstüne eklendiğinde contextforge'da
  6, rdiffweb'de 1 yanlış SQL bulgusu çıkıyordu. Burada çıkmıyorlar.
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod | PR-15 | PR-16 |
|---|---|---|
| bottle: `open(request.forms.get("path"))` | bulgu yok | yol bulgusu |
| bottle: `@route('/f/<name>') def f(name): open(name)` | bulgu yok | yol bulgusu |
| bottle: `@route('/f/<id:int>') def f(id): open("/srv/%s" % id)` | bulgu yok | bulgu yok |
| aiohttp: `open(request.match_info["name"])` | bulgu yok | yol bulgusu |
| CherryPy: `@cherrypy.expose def static(self, *args): open(os.path.join(ROOT, *args))` | bulgu yok | yol bulgusu |
| Flask: `@app.route('/o/<int:a>/<int:b>') def f(**kw): open(kw["a"])` | bulgu yok | bulgu yok |
| `async def helper(req: Request): pickle.loads(await req.body())` | bulgu yok | deserialization bulgusu |

## Testler

- Bütün takım: 318 geçti, 1 atlandı. Mevcut 310 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_framework_inputs.py`, 8 senaryo ("artık bulgu"; her biri temiz kalması gereken satırları da
  içeriyor: sayı parametreleri, sabit listenin açılması, bütün değişkenleri sayı olan yolun `**kwargs`'ı).
- PR-15 koduna karşı: 8 senaryo da kalıyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-15 TP/FN/FP/TN | PR-16 TP/FN/FP/TN | PR-16 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 11/22/6/22 | **12/21/6/22** | 0,67 / 0,36 / 0,47 |
| dev2 | açık | 10/23/3/25 | **11/22/4/24** | 0,73 / 0,33 / 0,46 |
| dev2 | tam satır | 10/23/3/25 | **11/22/4/24** | 0,73 / 0,33 / 0,46 |
| dev2 | akış | 6/27/1/27 | **7/26/2/26** | 0,78 / 0,21 / 0,33 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 10/33 → **11/33**, held-out 4/13. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

dev2'deki vaka değişiklikleri:

- **aitgui-script** (FN → TP, P2): `script_name = bottle.request.forms.get("scriptPath")` →
  `os.path.join(ScriptRoot, script_name)` → `os.path.exists()`.
- **aitgui-script, düzeltilmiş sürüm** (açık seviyesinde FP): yukarıda anlatılan `pathlib.Path(script_name)`
  bulgusu; PR-18'de kalkıyor.

### Bulgu sayıları ve P1-P4

| | PR-15 | PR-16 |
|---|---|---|
| Dev, açık sürümler: bulgu | 832 | 832 |
| Dev: P1 / P2 / P3 / P4 | 109 / 81 / 88 / 554 | 109 / 81 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 810 (97), 17 | 810 (97), 17 |
| Dev, düzeltilmiş sürümler: bulgu | 682 | 682 |
| dev2, açık sürümler: bulgu | 648 | **649** |
| dev2: P1 / P2 / P3 / P4 | 93 / 165 / 183 / 207 | **92 / 167 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 617 (90), 18 | **618 (89), 18** |
| dev2, düzeltilmiş sürümler: bulgu | 572 | 572 |
| Held-out, açık sürümler: bulgu | 402 | **403** |
| Held-out: P1 / P2 / P3 / P4 | 78 / 67 / 137 / 120 | **81 / 67 / 135 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 392 (72), 6 | **393 (75), 6** |
| Held-out, düzeltilmiş sürümler: bulgu | 400 | **401** |

GT kademeleri: Dev 17/17 aynı; dev2 32/33 aynı, 1 yeni yakalanan; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| aitgui `__init__.py:1133` `os.path.exists()`, yüksek (P2) | **GT (aitgui-script).** bottle form alanı doğrudan yola giriyor. |
| rdiffweb `controller/dispatch.py:123` `os.path.isfile()`, yüksek | CherryPy `static` işleyicisi: `*args` yol parçaları `os.path.join(root, *args)` ile birleşiyor. Gerçek akış (rdiffweb-static vakasının sink'i `serve_file`, PR-19'da yakalanıyor). |
| contextforge `routers/log_search.py:401` SQL, yüksek (kalktı) | Yanlış pozitifti: koşullar `ilike(f"%{q}%")` ile bağlı parametre olarak kuruluyor, sıralama sütunu `getattr(Model, ad, varsayılan)` ile modelden seçiliyor. |
| aitgui (düzeltilmiş) `__init__.py:1144` `pathlib.Path()`, yüksek (yeni) | Yanlış pozitif: yol `resolve()` sonrası `is_relative_to(safe_root)` ile kontrol ediliyor; `Path()` kurmak sink sayılıyor. PR-18'de kalkıyor. |

Held-out'ta bulgu sayısı 402 → 403 (P1 +3, P3 −2); hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-15 | PR-16 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,5 s | 8,7 s | 225 MB, aynı |
| Archery (3 koşu, ortanca) | 2,2 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 26,0 s | 24,8 s | |
| dev2, bütün vakalar (tek koşu) | 80,0 s | 80,4 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,85 s | 3,76 s | |

## Değerlendirme

Motorun tanıdığı framework sayısını artıran bir kaynak PR'ı. dev2'de 1 vaka daha yakalanıyor ve 1 yanlış SQL bulgusu
kalkıyor; düzeltilmiş aitgui'deki 1 yanlış bulgu bir sonraki yol PR'ında (PR-18) gidiyor. Held-out'ta vaka sonucu değişmedi.
