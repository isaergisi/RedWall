# RedWall

RedWall, açık kaynak ve bilgisayarında yerel çalışan bir güvenlik tarayıcısıdır
(SAST: kodu çalıştırmadan okuyup güvenlik açığı arayan araç). Hedefi şu:

1. **Önce hızlı ve tekrarlanabilir kurallar tarar.** Aynı kod her seferinde aynı sonucu verir, CI'da saniyeler sürer.
2. **Sonra bulguları risk sırasına dizer ve her birinin neden hâlâ açık olduğunu yazar.** İsteğe bağlı olarak
   yerel bir dil modeli ikinci görüş ekleyebilir.
3. **Hiçbir bulgu gizlenmez.** Yapay zekâ bir bulguyu silemez; sırasını en fazla birkaç puan oynatabilir ve gerekçesini yazar.

> Durum: **Faz 2.** Bulgular P1-P4 öncelik sırasıyla ve "neden hâlâ açık" gerekçesiyle raporlanıyor; opsiyonel
> LLM ikinci görüşü var. OWASP BenchmarkPython'da **+0,97**, ama daha önce görülmemiş 8 gerçek projede yüksek
> öncelikli bulguların kesinliği yalnızca **%5-16** ve 17 bilinen açığın 13'ü işaretleniyor. Yani benchmark skoru
> gerçek dünyaya taşınmıyor (ayrıntı: [Ölçüm](#ölçüm) ve [Faz 2 raporu](docs/arastirma/faz2-genelleme-raporu.md)).
> Dosyalar arası analiz ve kanıt testleri sonraki fazlarda.

## Kurulum

```bash
pip install -e .          # şimdilik depodan; PyPI'a Faz 1'de çıkacak
redwall --version
```

Hiçbir bağımlılığı yok, sadece Python 3.10+ gerekir. JavaScript/TypeScript kuralları için
[Opengrep](https://github.com/opengrep/opengrep) (veya Semgrep CE) PATH'te olmalıdır; yoksa RedWall
bunu raporda belirtir ve diğer taramalara devam eder.

## Kullanım

```bash
redwall scan                              # bulunduğun klasörü tara
redwall scan src/ -f sarif -o redwall.sarif   # GitHub code scanning için SARIF
redwall scan --out-dir .redwall/results   # report.md + findings.jsonl + results.sarif
redwall scan --fail-on medium             # orta ve üstü bulguda CI'ı kır (varsayılan: high)
redwall scan --min-confidence medium      # düşük güvenli adayları rapora alma (kaç tane olduğu yine yazılır)
redwall scan --lang tr                    # açıklamalar Türkçe
redwall scan --brief                      # terminalde "neden açık" açıklamalarını kısalt
redwall scan --llm ollama:qwen2.5-coder:7b   # opsiyonel yerel LLM ikinci görüşü
redwall rules                             # tüm kuralları listele
```

Örnek çıktı (`--lang tr`). Bulgular en kritik olandan başlayarak sıralanır; `#1` sırayı, `P1` kademeyi,
`87` puanı gösterir:

```
#1   P1  87  HIGH     app.py:23:5  RW-PY-SQLI  SQL injection
         SQL query passed to `cur.execute()` is user input. (confidence: high, CWE-89)
         > cur.execute(query)
           line 20: user input enters via `request.args`
           line 20: stored in `uid`
           line 21: stored in `query`
           line 23: reaches sink `cur.execute()`
         Neden hâlâ açık:
           - Kullanıcı girdisi 20. satırda `request.args` ile giriyor ve 23. satırda `cur.execute()` çağrısına ulaşıyor (izde 4 adım).
           - RedWall şunları arar: parametreli sorgu (sabit SQL metni, değerler ayrı verilir), int()/UUID dönüşümü veya `if x not in IZINLI: return` gibi bir izin listesi kontrolü. Bu yolda hiçbiri yok.
           - Değer bu fonksiyonun dışında doğrulanıyorsa (dekoratör, form sınıfı, ara katman) bunu gerekçesiyle `# redwall: ignore[RW-PY-SQLI]` olarak kaydedin; bulgu o zaman susturulmuş olarak listelenir.
           - Durum `candidate`: hiçbir inceleyici, LLM veya kanıt adımı onu doğrulamadı ya da reddetmedi ve satırda `redwall: ignore` işareti yok; bu yüzden hâlâ açık.
         Öncelik puanı: 87 = +42 (etki: saldırgan uygulamanın erişebildiği veriyi okuyup değiştirebilir) +30 (kanıt: kullanıcı girdisi sink'e kadar izlendi) +15 (maruziyet: veri bir HTTP isteğinden geliyor (uzaktan erişilebilir))
```

Bir bulguyu bilerek kabul ediyorsan satırın sonuna (veya bir üst satıra) yorum ekle. Susturulan bulgu
silinmez: raporda ayrı bir bölümde (SARIF'te `suppressions` ile) listelenmeye devam eder.

```python
os.system(cmd)  # redwall: ignore[RW-PY-CMDI]
```

Çıkış kodları: `0` eşik üstü bulgu yok, `1` var, `2` kullanım hatası.

## Nasıl çalışır

```
kod ──► 1. Tara (bu sürüm) ──► 2. Birleştir ──► 3. Doğrula (LLM) ──► 4. Kanıtla ──► 5. Düzelt
         ├─ python-ast  : Python AST kuralları + fonksiyon içi kirli veri izleme
         ├─ opengrep    : JS/TS kuralları (redwall/rules/opengrep)
         └─ secrets     : sabit yazılmış şifre / anahtar (değerler raporda maskelenir)
```

- **Kirli veri (taint) izleme:** `request.args`, `request.get_json()`, `input()`, rota parametreleri gibi kullanıcı
  girdilerini işaretler ve tehlikeli bir çağrıya (`cursor.execute`, `os.system`, `eval` ...) ulaşıp ulaşmadığını izler.
  Ulaşırsa bulgu **yüksek güvenli** olur ve kaynaktan hedefe adım adım yol gösterilir. İstek nesnesinin alanları
  (`request.json`, `request.data`) ve aynı adlı metotları (`request.get_json()`, `request.get_data()`, Faz 3 D7) kaynak.
  Flask ve Django dışında bottle (`request.forms`, `request.query`, `@route` parametreleri), aiohttp
  (`request.query`, `match_info`), Starlette/FastAPI yardımcılarına verilen `request: Request`, Pyramid ve
  CherryPy (`@cherrypy.expose` metotlarının parametreleri, `*args` yol parçaları) girdileri de tanınıyor (PR-16).
  `http.server` istek sınıflarında `self.path`, `self.headers`, `self.rfile`; Tornado'da `self.get_argument()` ailesi,
  `get_cookie()` ve `get(self, slug)` gibi metotlara geçen URL grupları da girdi (PR-20). Django REST framework
  serializer'larında `create(validated_data)`, `update(instance, validated_data)`, `validate(attrs)`,
  `validate_<alan>(value)` parametreleri ve `self.initial_data` / `self.validated_data` istekten geliyor (PR-25).
- **Yanlış alarmı azaltan analizler (Faz 1):**
  - *Sabit katlama:* `if 7 * 42 - num > 200:` gibi her zaman doğru/yanlış olan koşullar hesaplanır, ölü dal yürünmez.
    `x if <sabit> else y` ve sabit değerli `match` de tek dala iner.
  - *Yol birleştirme:* `if`/`match`/`try`/döngüler kapsamın kopyası üzerinde yürünüp sonra birleştirilir; her zaman
    `return` eden bir dal sonraki koda değer sızdırmaz. `if (url := body.decode()):` gibi bir koşulda `:=` ile atanan
    ad da bağlanır (Faz 3 D7, PR-14). Çok öğeli `with` öğeleri soldan sağa değerlendiriliyor:
    `with Session() as s, s.post(url):` ikinci öğede `s`'yi görüyor (PR-22).
  - *Kapsayıcı takibi:* sabit anahtar/indeksli `dict`, `list`, `ConfigParser` eleman eleman izlenir
    (`m["b"] = girdi; m["a"]` okumak güvenlidir, `lst.pop(0)` sonrası indeksler kayar).
  - *Sink'e özgü sanitizer:* `html.escape` değeri yalnızca XSS için temizler, `shlex.quote` yalnızca kabuk için,
    `int()` her yer için.
  - *Doğrulama guard'ları:* `if x not in IZINLI: return`, `if "../" in x: return` (yalnızca path için) ve
    normalleştirilmiş yolda `startswith` kontrolü, kontrolün geçtiği yolda değeri temizler. Ayrıştırılmış bir URL'nin
    yalnızca şemasını kontrol etmek (`urlparse(u).scheme in {"http", "https"}`) hiçbir şeyi temizlemiyor; izinli
    sunucu kontrolü (`.hostname`, `.netloc`) yalnızca SSRF ve açık yönlendirme için temizliyor (Faz 3 D7, PR-15).
    Çözümlenmiş bir yolda `full.relative_to(base)` (dışarıdaysa `ValueError` atar) çalıştıktan sonra yol, blokun
    geri kalanında yol sink'leri için temiz; `try: ... except ValueError: continue` biçimi de (PR-21).
    Bir nesnenin tek alanını sabitlerle karşılaştırmak (`payload.kind == "sse"`, `data["type"] in TYPES`) dalı seçer,
    nesnenin diğer alanlarını doğrulamaz; nesne bu kontrolle temizlenmiş sayılmıyor (PR-24).
  - *Yardımcı fonksiyon özetleri:* taranan dosyalardaki fonksiyon/metotlar önce özetlenir (kullanıcı girdisi döndürür /
    argümanını geçirir / sabit döndürür). `wrapper.get_form_parameter()` kaynak, hep sabit döndüren yardımcı güvenli sayılır.
    Özet, parametrelerin ulaştığı ilk 16 sink'i tutar; sonrakilerden (en çok 48'e kadar) bir parametrenin o kuraldaki ilk
    sink'i ve ilk gerçek etkili sink'i (yalnızca varlık kontrolü olmayan) yine tutulur (Faz 3 D7, PR-10).
    Dönüş değerinin neye karşı temiz olduğu parametre başına tutulur (PR-12): `column.like(value)` döndüren yardımcı
    yalnızca `value` için SQL'de temizdir, `"ls " + shlex.quote(path) + " " + flags` yalnızca `path` için kabukta.
    Modül düzeyinde kurulup başka modüllerde içe aktarılan bir nesnenin (`calibre_db = db.CalibreDB()`,
    `from . import calibre_db`) metotları o sınıfın metotları olarak izleniyor (PR-17). Modülde tanımlı bir
    fonksiyon bir kütüphane fonksiyonuyla aynı adı taşıyorsa (`def send_file(buffer, name, mime)`), çağrısı
    kütüphanenin sink'i değil, kendi özetiyle değerlendiriliyor (PR-27).
  - *FastAPI parametre tipleri (Faz 3 D6c):* FastAPI rota parametresini görünüm çalışmadan önce tipine çeviriyor.
    `int`, `UUID`, `datetime`, `Literal`, `Enum` (ve bunların `Optional`/liste/`Annotated` hâli) tipli parametre
    metin taşıyamadığı için kirli sayılmıyor. `Request` nesnesinin yalnızca sorgu, başlık, çerez ve gövde alanları
    girdi; `request.app` ve `request.state` sunucunun. `Depends(...)` parametresi bağımlılığın döndürdüğü değer
    (oturum, giriş yapmış kullanıcı), tip takma adının arkasında olsa da. `str`, gövde modeli ve yüklenen dosya
    girdi olarak kalıyor. Flask ve Django tip ipucunu uygulamadığı için orada değişiklik yok.
  - *gRPC ve asyncio (Faz 3 D6):* üretilmiş bir `...Servicer` tabanından türeyen sınıfın `(self, request, context)`
    metodunda `request` ağdan gelen girdi. `asyncio.create_subprocess_shell` `os.system` gibi;
    `asyncio.create_subprocess_exec` yalnızca kabuğu `-c` ile başlatıyor ya da programı girdi seçiyorsa bulgu.
  - *ORM okumaları (Faz 3 D6d):* `Model.objects.get(pk=x)`, `Model.query.filter_by(...).first()`,
    `session.get(Model, x)` ve `get_object_or_404` istekteki değeri yalnızca hangi satırın okunacağını seçmek için
    kullanıyor; satırın alanları kullanıcı girdisi sayılmıyor, "bilinmeyen" oluyor. Yazma metotları ve projenin
    kendi manager metotları önceki gibi izleniyor. Oturum adı `session` ile bitmese de ilk argümanı projenin bir
    model sınıfı olan `db.get(File, x)` ve `db.query(File)...first()`, değişkende tutulan sorgu üzerindeki okumalar ve
    Django'nun async okumaları (`afirst()`, `aget()` ...) de aynı (PR-28).
  - *Sabit sunucu (Faz 3 D6f):* `"https://api.example.com/items/" + q` gibi şema ve sunucusu kodda yazılı, ardından
    `/`, `?` ya da `#` gelen bir URL'ye eklenen girdi sunucuyu değiştiremediği için SSRF sayılmıyor (diğer sink'ler
    için girdi olarak kalıyor). Sabit kısım `str.format` arkasında ve her yerde aynı sabit olan bir sınıf niteliğinde
    (`self.BASE_URL`) de bulunuyor. `"https://" + q`, `"https://api.example.com" + q` ve `urljoin(BASE, q)` SSRF
    olarak kalıyor.
  - *SQL kaçışı ve tırnak bağlamı (Faz 3 D6e):* `MySQLdb.escape_string`, PyMySQL `escape_string` ve
    `connection.escape_string` değeri yalnızca sorguda tırnak arasındaysa (`f"... where a = '{e}'"`, `%`,
    `format`, `+`) SQL için temizliyor; `f"use {e}"`, `f"DROP USER {e}"` ve ters tırnak içi bulgu olarak kalıyor.
    Sanitizer'lar kullanıcı girdisi olduğu bilinmeyen değerleri de temizliyor: `"ls " + shlex.quote(name)` bulgu değil.
  - *HTTP istemci nesneleri (Faz 3 D7a):* `requests.Session()`, `httpx.Client()`/`AsyncClient()`,
    `aiohttp.ClientSession()`, urllib3 `PoolManager`, `urllib.request.build_opener()` ve Tornado istemcilerinin
    istek metotlarına (`get`, `post`, `request`, `stream` ...) verilen URL SSRF sink'i. İstemci değişkende,
    `with`/`async with` içinde, zincirde, `self._client` niteliğinde (sınıfta her atama istemci kuruyorsa) ve
    tipli parametrede tanınıyor. Sabit `base_url`'li istemciye verilen `"/items/" + q` SSRF sayılmıyor, tam URL
    sayılıyor. `requests.request(method, url)` URL olarak ikinci argümana bakıyor. MCP SDK istemcileri
    (`sse_client(url)`, `streamablehttp_client(url)`) SSRF, `StdioServerParameters(command, args)` komut sink'i
    (PR-23). İstemcinin metodu adla seçilse de (`getattr(self._client, method)(url)`) istek sayılıyor (PR-26).
  - *SQLAlchemy bağlı parametreleri (Faz 3 D7):* `Tool.team_id.in_(x)`, `Tool.name.ilike(f"%{q}%")`, `between()`,
    `is_()`, `contains()`, `func.lower(q)`, `literal(q)` ve `bindparam("n", q)` değeri SQL metnine yazmıyor, ayrı parametre olarak
    gönderiyor; bu değer SQL için temiz, diğer sink'ler için girdi olarak kalıyor. `text()`, `literal_column()`,
    sorgu metni ve istekten kurulan SQL metni üzerinde çağrılan operatör (`literal_column(q).in_(x)`) bulgu.
- **js2py ve koşullu çağrılar (Faz 3 D6):** `js2py.eval_js` ve `js2py.eval_js6` kod çalıştırma sink'i; js2py
  betiğin Python modüllerini içe aktarmasına izin veriyor. `(a if koşul else b)(x)` gibi adı olmayan bir çağrıda
  koşulun izin verdiği her dal çağrılan fonksiyon olarak kontrol ediliyor.
- **Güven seviyesi:** kullanıcı girdisi → `high`, sabit olmayan parçalarla kurulmuş metin → `medium`,
  bilinmeyen değer → `low`. Bu, Faz 2'de yapay zekânın hangi bulgulara bakacağını belirleyecek.
- **Parmak izi:** her bulgunun satır kaymalarına dayanıklı sabit bir kimliği var (`kural + dosya + fonksiyon + satır metni`).
  Reddedilen bulguları hatırlamak ve önbellek için kullanılacak. İki akış aynı kural ve satırda buluşursa tek bulgu
  kalıyor: güveni yüksek olan, eşitse izi olan, o da eşitse izi kısa olan (doğrudan akış, uzun dolaylı yola tercih
  ediliyor; Faz 3 D7, PR-29).
- **Bulgu durumu:** açık bulgular `candidate`, satır içinde kabul edilenler `suppressed`. Sonraki fazlar `confirmed`,
  `proven` veya `deprioritized` yapacak, asla silmeyecek.

### Faz 2: önceliklendirme ve açıklama

- **Risk puanı (0-100):** etki (CWE'ye göre, kod çalıştırma en üstte) + kanıt (girdi sink'e kadar izlendi mi) +
  maruziyet (HTTP isteği mi, yerel kullanıcı mı) + bağlam (test/örnek kodu daha aşağıda). Kademeler: P1 80-100,
  P2 60-79, P3 40-59, P4 0-39. Her terimin gerekçesi raporda yazar, aynı kod hep aynı sırayı verir.
  Faz 3 D6'dan beri kanıt puanı motorun güvenini de yansıtıyor: nesnenin tipi bilinmeden yalnızca metot adıyla
  eşlenen bir çağrı üzerinden izlenen akış orta güvenli ve 30 yerine 15 alıyor. Nesnenin tipinden bilinen birden
  çok aday (fabrikanın döndürdüğü sınıflar, `self.m()` override'ları) gerçek hedef sayılıyor ve güveni düşürmüyor.
  Yalnızca varlık veya üst veri kontrolü yapan yol sink'leri (`os.path.exists()`, `Path.is_file()`, `os.stat()`
  ...) "dosya varlığı bilgisi" etki sınıfında, 40 yerine 20 puanla sıralanıyor. İkisi de bulgu silmiyor, yalnızca
  sırayı ve güveni değiştiriyor.
- **Aynı akışın grupları:** aynı değer aynı yoldan bir fonksiyondaki birden çok sink'e ulaşıyorsa (aynı kural,
  aynı etki sınıfı, aynı güven, sink'e kadar aynı iz) bulgular bir grupta birbirine bağlanıyor. Hiçbir bulgu
  silinmiyor, puanı ya da önceliği değişmiyor; rapor ayrıca her grubu bir kez sayan "incelenecek kalem" sayısını
  veriyor. Farklı kurallar, etki sınıfları, güven seviyeleri, fonksiyonlar ya da yollar hiçbir zaman gruplanmıyor.
- **Neden hâlâ açık:** her bulgu için izden kanıt, RedWall'un aradığı ama bu yolda bulamadığı önlemler, varsa yanlış
  türde bir temizleyici (`html.escape` SQL'i korumaz), analizin göremediği yerler ve nasıl kapatılacağı.
- **Hiçbir şey gizlenmez:** susturulanlar ayrı bölümde, filtrelerle dışarıda kalanların sayısı raporda.
- **Opsiyonel LLM (`--llm`):** Ollama veya OpenAI uyumlu bir uç (llama.cpp, LM Studio, vLLM). Varsayılan olarak
  yalnızca `localhost`; uzak uç için `--llm-allow-remote` gerekir, sır bulguları hiç gönderilmez. Model yalnızca not
  ekler ve puanı en fazla ±8 oynatır; bunu da ancak gösterilen koddaki satırları kanıt verirse yapar. Hata olursa
  deterministik sıra kalır. Çekirdek hâlâ sıfır bağımlılık. (Gerçek bir modelle karar kalitesi henüz ölçülmedi.)

## Kurallar

| Motor | Kurallar |
|---|---|
| python-ast | SQL injection, komut enjeksiyonu (`shell=True` ve `["sh", "-c", ...]` listeleri), eval/exec ve `js2py.eval_js`, güvensiz deserialization (pickle, cloudpickle, yaml.load), SSTI, yansıyan XSS (Flask view dönüşü, `make_response`, Django `HttpResponse`) ve Markup XSS, path traversal (`open`, `codecs.open`, `os.path.*`, `pathlib` dosya metotları; `Path(x)` kurmak tek başına bulgu değil; yüklenen dosyanın `save(path)` ile kaydedilmesi, `FileResponse(path)`, `send_file`, CherryPy `serve_file`), SSRF, LDAP injection, XPath injection, XXE (dış varlıkları açık sax/lxml parser), açık yönlendirme, güven sınırı ihlali (oturuma kullanıcı girdisi), zayıf rastgele sayı (`random.*`), `secure` bayraksız cookie, `verify=False`, `debug=True`, MD5/SHA-1, `tempfile.mktemp` |
| opengrep (JS/TS) | eval / new Function, child_process komut enjeksiyonu, SQL injection, innerHTML / document.write / dangerouslySetInnerHTML XSS, `rejectUnauthorized: false`, MD5/SHA-1 |
| secrets | Özel anahtar, AWS, GitHub, Slack, Stripe, Google API anahtarı, entropiye göre genel şifre/token |

Kuralların tamamı RedWall için sıfırdan yazıldı (MIT). Semgrep'in kendi kural paketi lisansı rakip ürünlerde
kullanıma izin vermediği için kullanılmıyor.

## Ölçüm

İddialarımızı sayıyla göstermek için her değişiklik ölçülür. Ayrıntılar: [benchmarks/README.md](benchmarks/README.md).

```bash
redwall bench benchmarks/mini/testcode --expected benchmarks/mini/expectedresults-mini.csv
benchmarks/owasp_python.sh                # OWASP BenchmarkPython (internet gerekir)
```

| Sürüm | OWASP BenchmarkPython v0.1 (1230 test) | Ortalama TPR | Ortalama FPR | Skor (TPR − FPR) |
|---|---|---|---|---|
| Faz 0 | 6 kategoride kural | %30 | %15 | +0,15 |
| Faz 1 | 14 kategorinin hepsinde kural | %100 | %3 | **+0,97** |
| Faz 2 | Faz 1 + gerçek kodda bulunan 4 genelleme hatasının düzeltmesi | %100 | %3 | **+0,97** |

**Görülmemiş gerçek projeler (Faz 2).** Benchmark'a bakılarak yazılan kuralların genellenip genellenmediğini görmek
için Faz 0/1'de hiç bakılmamış 8 projede, yayımlanmış açıkların bulunduğu sürümler tarandı
([`benchmarks/realworld/`](benchmarks/realworld/), `python benchmarks/realworld/run.py --bandit`):

| | Faz 0 | Faz 1 | Faz 2 | Bandit |
|---|---|---|---|---|
| 17 bilinen açıktan işaretlenen | 13 | 12 | 13 | 10 |
| ... açığa özgü satırda | 9 | 8 | 9 | 10 |
| P1/P2 bulgularda kesinlik (elle etiketli örneklem) | | %5 (40 bulgu) | %16 (25 bulgu) | |

Faz 1'in benchmark kalıbından genellenmiş bir kuralı (`startswith` kontrolünü temizleyici saymak) Gerapy'deki gerçek
bir komut enjeksiyonunu kaybettiriyordu. Kural düzeltilince açık geri geldi ve OWASP skoru hiç değişmedi: benchmark bu
farkı göremiyor. Bilinen açıkların yakalanamayanları çoğunlukla dosyalar arası akıştan ve tanınmayan kaynak/sink'lerden
(aiohttp, `http.server`, `js2py`) kaynaklanıyor. Tüm tablo, yöntem, etiketler ve sınırlar:
[Faz 2 genelleme raporu](docs/arastirma/faz2-genelleme-raporu.md).

Dürüst not: Faz 1 kuralları benchmark'ın test kalıpları incelenerek tasarlandı, yani bu skor "görülmüş veri"
üzerinde. Bunu dengelemek için her teknik genel tutuldu (benchmark'a özel isim, dosya ya da sabit yok) ve
gerçek projelerde (pygoat, Vulnerable-Flask-App, dvpwa, flask, requests, django) Faz 0'ın bulduğu hiçbir bulgunun
kaybolmadığı kontrol edildi. Kalan 5 yanlış alarm `request.path.split("/")[1]` kaynağından geliyor: bu değer
benchmark'ta hep sabit `benchmark` kelimesi, RedWall ise onu bilinmeyen sayıyor ve bilerek böyle bırakıldı.

## Geliştirme

```bash
pip install -e '.[dev]'
pytest
```

Proje yapısı:

```
redwall/
  cli.py            komut satırı
  scanner.py        dosya bulma, motorları çalıştırma, tekilleştirme, susturma, parmak izi
  triage/           risk puanı ve sıralama, "neden açık" açıklamaları, opsiyonel LLM katmanı
  models.py         Finding / Rule / ScanResult veri modelleri
  engines/          python_ast.py, opengrep.py, secrets.py
  rules/opengrep/   JS/TS kuralları (YAML)
  reporters/        text, json, jsonl, sarif, markdown
  bench.py          OWASP formatında benchmark puanlama
tests/              birim testleri ve beklenti işaretli örnek dosyalar
benchmarks/         mini benchmark, OWASP BenchmarkPython betiği, görülmemiş gerçek projeler (realworld/)
```

## Lisans

MIT
