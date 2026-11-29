# Faz 3 D7, PR-9: HTTP istemci nesneleri SSRF sink'i

"PR-8" main'deki motor (`cd08de6`, motoru `f2d7f01` ile aynı), "PR-9" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.
dev2 seti ve kaçırma nedenleri: `faz3-dev2-secim.md`, `faz3-dev2-kok-neden.md`. Bu PR oradaki 1. nedeni hedefliyor.

## Kısa sonuç

- **Ne değişti:** `requests.Session()`, `httpx.Client()`/`AsyncClient()`, `aiohttp.ClientSession()` ve benzeri
  HTTP istemci nesneleriyle yapılan istekler SSRF sink'i. İstemci değişkende, `with`/`async with` içinde, zincirde,
  `self._client` niteliğinde ve tipli parametrede tanınıyor. Sabit `base_url`'li istemciye verilen göreli yol SSRF
  sayılmıyor. Ayrıca `requests.request(method, url)` artık URL olarak ikinci argümana bakıyor.
- **dev2:** 33 vakanın 9'u yakalanıyor (önce 8). rembg-url P1 #1 olarak bulunuyor. Açık seviyesinde recall
  0,24 → 0,27, F1 0,38 → 0,41; precision 0,89 → 0,82 (rembg'nin düzeltilmiş sürümü de bulgu veriyor, düzeltme
  projeye ait bir doğrulayıcı ekliyor). Akış seviyesi aynı (4/33).
- **Dev:** vaka metrikleri ve 17 GT bulgusunun kademesi aynı. 5 yeni SSRF bulgusu (ray `/log_proxy` gerçek açık,
  diğer 4'ü sunucusu ayardan gelen ya da izin listesiyle denetlenen URL'ler).
- **Held-out:** vaka metrikleri aynı (açık 4/13, akış 3/13), GT kademeleri 13 vakada aynı, 1 yeni P1 bulgu
  (401 → 402). **Held-out'ta kötüleşme yok, ama iyileşme de yok:** bu PR held-out'taki 9 kaçırmanın hiçbirini
  açmadı.
- **Süre:** ilk sürüm büyük projelerde 3-4 kat yavaştı; giderildi. Son durumda fark gürültü içinde.
- Kural kütüphane davranışına dayanıyor (istemci sınıfları ve metotları); benchmark'a ya da projeye özel değil.
  Held-out kod bittikten sonra bir kez ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

### İstemci nesneleri

`requests.Session()`, `httpx.Client()`, `httpx.AsyncClient()`, `aiohttp.ClientSession()`, urllib3
`PoolManager`/`ProxyManager`, `urllib.request.build_opener()` ve Tornado istemcileri bir HTTP istemcisi olarak
tanınıyor. Bu nesnelerin istek metotlarına (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `request`,
`stream`, `ws_connect`, `open`, `fetch`, `urlopen`) verilen URL kullanıcı girdisiyse SSRF bulgusu çıkıyor;
`requests.get(url)` gibi modül fonksiyonlarıyla aynı kural.

İstemci şu yerlerde tanınıyor:

| Kod | Örnek |
|---|---|
| değişkende | `s = requests.Session()` ve `s.get(url)` |
| `with` / `async with` | `async with aiohttp.ClientSession() as session: session.get(url)` |
| zincirde | `httpx.Client().request("GET", url)` |
| sınıf niteliğinde | `self._client = httpx.AsyncClient()` (`__init__`'te), sonra başka bir metotta `self._client.get(url)`. Sınıf ailesinde o niteliğe yapılan her atama bir istemci oluşturuyorsa (ya da sınıf gövdesinde tipi istemci olarak yazılıysa) |
| tipli parametrede | `async def fetch(client: httpx.AsyncClient, url)`; `Optional[...]`, `X \| None` ve metin olarak yazılmış tip de |

İstemcinin döndürdüğü yanıt (`r = session.get(url)`) `requests.get(url)`'in sonucu gibi "bilinmeyen" sayılıyor.

### Sabit `base_url`

`httpx.AsyncClient(base_url="https://api.example.com")` gibi sabit bir sunucuyla kurulan istemciye verilen
`"/items/" + q` ya da `f"/users/{q}/orders"` o sunucuda kalıyor: SSRF değil. Tam bir URL (`c.get(url)`) ise bulgu,
çünkü mutlak URL `base_url`'in yerine geçiyor. Bu, D6f'deki sabit sunucu kuralının istemci karşılığı.

### İki küçük düzeltme

- **`requests.request(method, url)`:** URL ikinci argüman. PR-8 birinci argümana (yönteme) bakıyordu: kullanıcının
  seçtiği yöntem ve sabit URL ile yapılan istek yanlışlıkla SSRF sayılıyordu, kullanıcı URL'si ise kaçıyordu.
  `httpx.request`, `httpx.stream` ve `urllib3.request` de aynı.
- **Adla eşleme:** tipi bilinmeyen bir nesnede `put`, `patch`, `delete`, `head`, `options`, `request` ve `stream`
  metotları artık projedeki aynı adlı bir metoda adıyla bağlanmıyor (`get`, `post`, `send` zaten öyleydi).
  Bu adlar kütüphane nesnelerinde çok yaygın: `queue.put(x)` ya da `redis.delete(key)` projenin kendi `put`/`delete`
  metodu sanılıyordu. Değişiklik olmadan istemci kuralı bu yanlış bağlamalar yüzünden fazladan bulgu üretiyordu.

### Hızlandırma

İlk sürüm `self.<nitelik>` her okunduğunda sınıf ailesinin bütün metotlarını yeniden tarıyordu. Büyük sınıf
aileleri olan projelerde tarama belirgin yavaşladı (langflow 4,7 s → 18 s, pipecat 4,3 s → 15,7 s). Şimdi her
sınıf bir kez taranıyor ve tanımlandığı modül bir HTTP istemci kütüphanesini içe aktarmıyorsa hiç taranmıyor.
Sonuç aynı, ek süre gürültü düzeyinde (aşağıda).

### Bilinen sınırlar

- **Özet başına 16 sink sınırı.** Bir fonksiyonun özeti, parametrelerinin ulaştığı en çok 16 sink'i tutuyor; sonra
  gelenler atılıyor. Yeni SSRF sink'leri bu yerleri doldurabiliyor: astrbot-b'de `install_plugin` özetinde iki
  `os.path.exists()` bulgusu (`star_manager.py:634`, `:637`) bu yüzden düştü. Sınır PR-8'de de vardı (dev ve
  dev2'de 62 özette 1.184 sink atılıyordu, çoğu yol sink'i); bu PR baskıyı biraz artırıyor. Ayrı bir PR'da (PR-10)
  her parametre ve kural için en az bir sink tutulacak.
- **Projeye ait doğrulayıcılar tanınmıyor.** rembg'nin düzeltmesi URL'yi `_validate_url(url)` ile denetliyor
  (adresi çözüp `ipaddress` ile özel ağları reddediyor, aksi halde istisna atıyor). RedWall istisna atan bir
  doğrulayıcı çağrısını henüz tanımıyor; düzeltilmiş sürüm de bulgu veriyor (dev2'deki ikinci FP).
- **Önceden var olan belirsizlikler yeni sink'e de taşınıyor:** fonksiyonun döndürdüğü `(url, headers, body)`
  demetinin elemanları ayrı izlenmiyor (contextforge); yalnızca adıyla eşlenen bir metot kaynak sayılabiliyor
  (astrbot-a'da `voice.get_file()` bir rota metoduyla eşleniyor); `any(url.startswith(h) for h in IZINLI)` izin
  listesi kontrolü tanınmıyor (open-webui); sunucusu ayardan gelen bir URL'nin yalnızca yolu kullanıcıdan geldiğinde
  (`f"{self._agent_address}/api/jobs/{job_id}"`) bulgu çıkıyor, çünkü D6f yalnızca kodda yazılı sabit sunucuyu
  tanıyor.

## Testler

- Bütün takım: 271 geçti, 1 atlandı. Mevcut 258 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_ssrf_http_clients.py`, 13 senaryo:
  - 8'i "artık bulgu": değişkendeki `requests.Session()`, `async with` içinde aiohttp (`get` ve `post`), httpx
    `AsyncClient`, `client.request(method, url)` ve zincirlenmiş istemci, `requests.request` URL'nin ikinci argüman
    olması, başka modülde `__init__`'te kurulan `self._client`, başka modülde `httpx.AsyncClient` tipli parametre,
    `base_url`'li istemciye verilen tam URL.
  - 4'ü "bulgu yok": sabit URL, `base_url`'li istemciye göreli yol (`+` ve f-string), kodda yazılı sabit sunucu,
    istemci olmayan nesnede `get()` (sözlük ve projenin kendi sınıfı).
  - 1'i "artık bulgu yok": kullanıcının seçtiği yöntem ve sabit URL ile `requests.request`.
- PR-8 koduna karşı: 9 senaryo kalıyor (8 "artık bulgu", 1 "artık bulgu yok"), 4 "bulgu yok" senaryosu geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-8 TP/FN/FP/TN | PR-8 P / R / F1 | PR-9 TP/FN/FP/TN | PR-9 P / R / F1 |
|---|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 0,94 / 1,00 / 0,97 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 0,93 / 0,82 / 0,88 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 0,90 / 0,53 / 0,67 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 9/24/4/24 | 0,69 / 0,27 / 0,39 | **10/23/5/23** | 0,67 / 0,30 / 0,42 |
| dev2 | açık | 8/25/1/27 | 0,89 / 0,24 / 0,38 | **9/24/2/26** | 0,82 / 0,27 / 0,41 |
| dev2 | tam satır | 8/25/1/27 | 0,89 / 0,24 / 0,38 | **9/24/2/26** | 0,82 / 0,27 / 0,41 |
| dev2 | akış | 4/29/0/28 | 1,00 / 0,12 / 0,22 | 4/29/0/28 | 1,00 / 0,12 / 0,22 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu (GT sink satırında doğru CWE ile bulgu): dev 14/17, dev2 9/33 (önce 8/33), held-out 4/13.
OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

dev2'de yeni yakalanan vaka: **rembg-url** (aiohttp `session.get`, P1 #1/1). Düzeltilmiş sürüm de bulgu verdiği için
açık seviyesinde bir FP da ekleniyor. Aynı nedene (1. neden) bağlı diğer dört vaka hâlâ kaçıyor, çünkü başka bir
eksikleri de var: flyto-callback (rotanın içinde tanımlanıp arka planda çalışan iç fonksiyon), bentoml-url-download
ve firefighter-jira-bot (kaynak tanınmıyor, 2. neden), changedetection-watch-url (URL önce kaydediliyor, 7. neden).

### Bulgu sayıları ve P1-P4

| | PR-8 | PR-9 |
|---|---|---|
| Dev, açık sürümler: bulgu | 818 | **823** |
| Dev: P1 / P2 / P3 / P4 | 98 / 78 / 88 / 554 | **101 / 80** / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 799 (89), 15 | 804 (92), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 671 | 673 |
| dev2, açık sürümler: bulgu | 627 | **641** |
| dev2: P1 / P2 / P3 / P4 | 97 / 145 / 178 / 207 | **107 / 151 / 176** / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 605 (95), 15 | 619 (104), 15 |
| dev2, düzeltilmiş sürümler: bulgu | 552 | 566 |
| Held-out, açık sürümler: bulgu | 401 | **402** |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 137 / 120 | **79** / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 391 (72), 6 | 392 (73), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 399 | 400 |

GT kademeleri: dev'de 17 vakanın 17'si aynı (P1 14, P2 1, P3 2). dev2'de 32 vaka aynı, rembg-url kaçırılandan P1'e
çıktı (P1 5 → 6, P2 3). Held-out'ta 13 vakanın 13'ü aynı. Gerçek açıkların hiçbiri kademe kaybetmedi.

### Dev'de değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| ray `modules/log/log_head.py:73`, `.request()`, yüksek | `/log_proxy?url=` isteğin URL'sini olduğu gibi `self._proxy_session.request(...)`'e veriyor. Gerçek SSRF. |
| ray `modules/job/job_head.py:85`, `:97`, orta | `f"{self._agent_address}/api/job_agent/jobs/{job_id}/stop"`: sunucu ayardan, yalnızca yol kullanıcıdan. Sunucu değişmiyor; yol enjeksiyonu. Düzeltilmiş sürümde de var. |
| open-webui `apps/ollama/main.py:1091`, yüksek | `form_data.url` önce `any(url.startswith(h) for h in ["https://huggingface.co/", ...])` ile denetleniyor. İzin listesi tanınmıyor: yanlış pozitif. |
| open-webui `apps/openai/main.py:533`, yüksek | `f"{url}/{path}"`, `url` ayardaki API adresi; yalnızca yol kullanıcıdan. Sunucu değişmiyor. |

Dev'in 17 vakasında GT bulguları aynı skor, kademe ve sırada.

### dev2'de değişen bulgular (hepsi elle incelendi)

16 yeni SSRF bulgusu, 2 kaybolan yol bulgusu:

| Bulgu | Değerlendirme |
|---|---|
| rembg-ssrf `s_command.py:254` | GT (rembg-url). |
| rembg-sam `s_command.py:355` | Bu sürüm SSRF düzeltmesini içeriyor (adresi çözen sabitlenmiş resolver ve IP denetimi). Tanınmayan proje doğrulayıcısı: yanlış pozitif. |
| astrbot-a `dashboard/routes/plugin.py:188`, `core/agent/mcp_client.py:311`, `core/provider/func_tool_manager.py:195`; astrbot-b `dashboard/routes/plugin.py:92` | Panelden gelen eklenti / MCP sunucusu URL'si doğrudan isteniyor. Gerçek SSRF (yönetim paneli girişi gerekiyor). |
| astrbot-a `core/utils/io.py:178`, `:270`, `:280`; astrbot-b `core/utils/io.py:161`, `core/zip_updator.py:142` | İstekteki `proxy` değeri indirme URL'sinin önüne ekleniyor (`f"{proxy}/{url}"`). Gerçek SSRF: sunucuyu kullanıcı seçiyor. |
| contextforge `llm_proxy_service.py:497`, `:589` | URL sağlayıcı ayarından geliyor; `(url, headers, body)` demetini döndüren yardımcının elemanları ayrı izlenmediği için istek gövdesinin kiri URL'ye bulaşıyor. Yanlış pozitif. |
| astrbot-a `tg_adapter.py:573`, `misskey_adapter.py:468`, `misskey_api.py:724` | Kaynak, yalnızca adıyla bir rota metoduna eşlenen `get_file()` çağrısı (aynı akıştaki yol bulguları PR-8'de de var). Büyük olasılıkla yanlış pozitif. |
| astrbot-b `star_manager.py:634`, `:637` (yol, `os.path.exists()`, kalktı) | Özet başına 16 sink sınırı (yukarıda). PR-10'da ele alınacak. |

### Held-out (yalnızca toplam)

Vaka metrikleri, P2-P4 dağılımı ve GT kademeleri (13 vakanın 13'ü) aynı. 1 yeni bulgu (P1); hangi projede
olduğuna bakılmadı.

### Süre ve bellek

Sırayla, tek süreçte (`--engine python-ast`):

| Hedef | PR-8 | PR-9 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,3 s | 9,8 s | 222 → 223 MB |
| Archery (3 koşu, ortanca) | 1,8 s | 1,9 s | 66 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 22,7 s | 22,2 s | |
| dev2, bütün vakalar (tek koşu) | 73,5 s | 75,2 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,58 s | 3,55 s | |

Hızlandırmadan önceki ilk sürüm: dev 24 → 50 s, dev2 74 → 101 s (langflow 18 s, pipecat 15,7 s).

## Değerlendirme

İstemci nesneleri modern Python kodunda giden isteklerin çoğunu taşıyor; bu PR bu boşluğu kapatıyor. dev2'de bir
vaka açıldı ve astrbot'ta panelden gelen URL'lerle yapılan gerçek SSRF akışları görünür oldu. Bedeli dev ve dev2'de
yaklaşık 10 yeni yanlış pozitif; hepsi bu PR'ın değil, motorun önceden var olan belirsizliklerinin (demet dönüşü,
adla eşlenen kaynak, istisna atan doğrulayıcı, izin listesi, ayardan gelen sunucu) yeni sink'e taşınması.

Held-out'ta vaka düzeyinde değişiklik yok. dev2'deki diğer SSRF vakaları gibi, held-out'taki kaçırmaların da tek
bir eksikle değil, birkaç eksiğin birleşimiyle açıklandığı düşünülüyor (held-out'a bakılmadı; bu dev2'den çıkan bir
tahmin). Sıradaki PR'lar:

1. **PR-10:** özet başına sink sınırı, her parametre ve kural için en az bir sink tutsun (bu PR'da görülen kayıp).
2. **PR-11:** framework girdileri (bottle `request.forms/query/params`, `BaseHTTPRequestHandler`, CherryPy,
   Tornado `get_argument`, DRF serializer kancaları). dev2'de 2. nedene bağlı vakaları ve bu PR'ın açamadığı
   bentoml/firefighter SSRF'lerini hedefliyor.
3. Dosya kaydetme ve dosya yanıtı sink'leri, eksik kütüphane sink'leri, arka plana verilen çağrılar ve iç
   fonksiyonlar, `**kwargs`.
4. Hassasiyet: istisna atan doğrulayıcılar, demet dönüşünün elemanları, adla eşlenen kaynakların güveni.
