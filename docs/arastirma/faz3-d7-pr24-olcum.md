# Faz 3 D7, PR-24: bir alanın sabitlerle karşılaştırılması nesnenin tamamını doğrulamıyor

"PR-23" main'deki kod (`d7b3246`, PR #30), "PR-24" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `if payload.client_type == "sse": sse_client(url=payload.url)` kontrolü isteğin tür alanına göre
  dal seçiyor. Motor koşuldaki her adı temizliyordu: `payload` doğrulanmış sayılıyor, dalda `payload.url` temiz
  kalıyordu. Ayrıca kontrol edilen adın hesaplandığı değerler de temizleniyordu: `if process.returncode != 0:`
  `process`'i başlatan komuttaki istek verisini de "doğrulanmış" sayıyordu. Artık bir alanın (`x.kind`,
  `x["kind"]`, `x.get("kind")`) sabitlerle eşitlik ya da izin listesi kontrolü (`==`, `!=`, `in`, `not in`), alanın
  okunduğu nesneyi doğrulamıyor. Değerin kendisinin kontrolü, kara liste kontrolleri (`".." in data["path"]`) ve URL
  parçası kontrolleri (`parsed.hostname in HOSTS`) aynı.
- **Dev:** vaka metrikleri aynı, akış seviyesinde 1 vaka daha (archery-107, P3 → P2). 15 yeni bulgu (archery'de
  gerçek bir SQL enjeksiyonu, ray'de gerçek bir yol akışı, kalanı aşağıda).
- **dev2:** chainlit'in iki MCP vakası (komut enjeksiyonu ve SSRF) artık yakalanıyor (ikisi de P1, tam satır).
  Açık seviyesinde FP aynı (6). Yeni bulguların bir kısmı gerçek akış, bir kısmı motorun bilinen sınırlarından
  (proje doğrulayıcıları, alan alan izlenmeyen nesneler); hepsi aşağıda.
- **Held-out:** **1 vaka daha yakalanıyor (P1, tam satır): 5/13 → 6/13.** Açık seviyesinde FP 5 → 6; kesinlik 0,50 aynı, duyarlılık 0,38 → 0,46, F1 0,43 → 0,48. Bulgu 406 → 414 (P1 81 → 91). Diğer GT'lerin kademeleri aynı. **Held-out'ta kötüleşme yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`data` istekten) | PR-23 | PR-24 |
|---|---|---|
| `if data["kind"] == "file": open(os.path.join(BASE, data["path"]))` | bulgu yok | yol bulgusu |
| `if data["type"].lower() != "remote": abort(400)`, sonra `requests.get(data["url"])` | bulgu yok | SSRF |
| `if data["lang"] in LANGS: open(os.path.join(BASE, data["lang"] + ".json"))` (bilinen bedel) | bulgu yok | yol bulgusu |
| `name = data["name"]; if name in ("a.txt", "b.txt"): open(os.path.join(BASE, name))` | bulgu yok | bulgu yok |
| `if ".." in data["path"]: abort(400)`, sonra `open(os.path.join(BASE, data["path"]))` | bulgu yok | bulgu yok |
| `if urlparse(data["url"]).hostname not in HOSTS: abort(400)`, sonra `requests.get(data["url"])` | bulgu yok | bulgu yok |

**Bilinen bedel:** sabitlerle karşılaştırılan alan sonra kendisi kullanılırsa (`data["lang"]`) artık bulgu var.
Motor alanları tek tek izlemiyor; nesnenin tamamını temiz saymak ise bu PR'ın kapattığı kaçırmalara yol açıyordu.

## Testler

- Bütün takım: 364 geçti, 1 atlandı. Mevcut 358 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_field_checks.py`, 6 senaryo (yukarıdaki tablo): 3'ü "artık bulgu", 3'ü "hâlâ temiz".
- PR-23 koduna karşı: 3 "artık bulgu" senaryosu kalıyor, diğer 3'ü geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-23 TP/FN/FP/TN | PR-24 TP/FN/FP/TN | PR-24 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | **10/7/1/6** | 0,91 / 0,59 / 0,71 |
| dev2 (33) | dosya | 17/16/7/21 | **19/14/7/21** | 0,73 / 0,58 / 0,64 |
| dev2 | açık | 17/16/6/22 | **19/14/6/22** | 0,76 / 0,58 / 0,66 |
| dev2 | tam satır | 17/16/6/22 | **19/14/6/22** | 0,76 / 0,58 / 0,66 |
| dev2 | akış | 13/20/2/26 | 13/20/2/26 | 0,87 / 0,39 / 0,54 |
| Held-out (13, mühür doğrulandı) | açık | 5/8/5/8 | **6/7/6/7** | 0,50 / 0,46 / 0,48 |
| Held-out | tam satır | 5/8/5/8 | **6/7/6/7** | 0,50 / 0,46 / 0,48 |
| Held-out | akış | 4/9/3/10 | **5/8/4/9** | 0,56 / 0,39 / 0,46 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 17/33 → **19/33**, held-out 5/13 → **6/13**. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-23 | PR-24 |
|---|---|---|
| Dev, açık sürümler: bulgu | 822 | **837** |
| Dev: P1 / P2 / P3 / P4 | 101 / 79 / 88 / 554 | **111 / 83 / 89 / 554** |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 804 (92), 14 | **817 (100), 15** |
| Dev, düzeltilmiş sürümler: bulgu | 670 | **675** |
| dev2, açık sürümler: bulgu | 645 | **674** |
| dev2: P1 / P2 / P3 / P4 | 86 / 157 / 195 / 207 | **105 / 164 / 198 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 616 (83), 16 | **638 (99), 22** |
| dev2, düzeltilmiş sürümler: bulgu | 548 | **571** |
| Held-out, açık sürümler: bulgu | 406 | **414** |
| Held-out: P1 / P2 / P3 / P4 | 81 / 64 / 141 / 120 | **91 / 65 / 138 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 393 (73), 8 | **398 (80), 10** |
| Held-out, düzeltilmiş sürümler: bulgu | 404 | **412** |

GT kademeleri: Dev 16/17 aynı, 1 kademesi yükselen; dev2 31/33 aynı, 2 yeni yakalanan; Held-out 12/13 aynı, 1 yeni yakalanan.

### Değişen bulgular (hepsi elle incelendi)

dev2:

| Bulgu | Değerlendirme |
|---|---|
| chainlit `server.py:1434` SSRF, `:1442` komut enjeksiyonu, `:1450` SSRF, yüksek (P1) | **GT (chainlit-mcp-http, chainlit-mcp-stdio).** `if payload.clientType == "sse":` dalında `payload.url`, `stdio` dalında `payload.fullCommand`. |
| khoj `anthropic/utils.py:336`, `google/utils.py:515` SSRF, yüksek (açık ve düzeltilmiş) | Gerçek akış: kullanıcının sohbete eklediği görüntü URL'si sunucuda `requests.get()` ile indiriliyor. Eskiden `part["type"] == "image_url"` kontrolü `part`'ı temizliyordu. |
| consoleme `templated_resources/requests.py` 3 `open()`, yüksek (açık ve düzeltilmiş) | Gerçek akış (kimlik doğrulamalı): istek gövdesindeki `resource_identifier` klonlanan deponun yoluna kontrolsüz ekleniyor. |
| astrbot-a `plugin.py:208` SSRF, `func_tool_manager.py:181` SSRF (orta) (açık ve düzeltilmiş) | Gerçek akış (yönetici yetkisiyle): özel kayıt adresinden kurulan MD5 URL'si (PR-22'deki akışın çağrı satırı), MCP bağlantı testinin URL'si. |
| astrbot-a `plugin.py:209, 332` yol, yüksek (açık ve düzeltilmiş) | **Yanlış pozitif:** önbellek dosyasının adı kayıt adresinin özetinden (hash) kuruluyor. Motor nesnenin alanlarını ayrı izlemiyor; `source.cache_file` `source.urls` kadar kirli sayılıyor. |
| atomicagents `_cascade.py:86, 143, 146`, `doctor.py:285, 477` yol, yüksek (iki sürüm; `doctor.py:289, 290` kalktı) | **Yanlış pozitif:** ad `safe_resolve_under()` ile kontrol ediliyor (proje doğrulayıcısı, motor tanımıyor). Bu dosyalardaki bulgular yer değiştirdi; dosya seviyesindeki sonuç aynı. |
| arches `zipfile.ZipFile()` 5 bulgu, yüksek (açık ve düzeltilmiş) | **Yanlış pozitif:** `request.FILES`'taki yükleme nesnesi dosya gibi açılıyor, yol olarak değil. |
| llamafactory `tuner.py` 4, `quantization.py:64` 1 yol, yüksek (açık ve düzeltilmiş) | **Yanlış pozitif:** değer komut satırı argümanlarından (`get_infer_args()`); yerel operatör yapılandırması, uzaktan girdi değil. |
| contextforge `admin.py:6800` XSS, yüksek (açık ve düzeltilmiş) | Kodda kaçışsız yazım var (`team_id` bir `onclick` içinde), ama değer var olan bir takımın kimliğine eşit olmalı (`get_team_by_id`). Pratikte yanlış pozitif. |
| dtale `utils.py:811` yol, yüksek | Gerçek akış, etkisi sınırlı: `scope` parametresi harita dosyasının adına giriyor (`{scope}_110m.json`), uzantı sabit. |
| dtale `views.py:3808, 3819` `send_file()`, yüksek | **Yanlış pozitif:** projenin kendi `send_file(buffer, ad, tür)` fonksiyonu, Flask'inki değil (PR-27 kaldırıyor). |

Dev:

| Bulgu | Değerlendirme |
|---|---|
| archery `data_dictionary.py:72`, yüksek | Gerçek SQL enjeksiyonu: `"show create table \`%s\`;" % tb_name` (GHSL-2022-106'daki görünümün başka bir satırı). |
| archery `query.py:102`, yüksek | **Yanlış pozitif:** Archery'nin sorgu ekranı; kullanıcının SQL'i yetki ve sorgu denetiminden sonra bilerek çalıştırılıyor (ürünün işlevi). |
| archery `instance_account.py:51`, `instance_database.py:63`, yüksek | **Yanlış pozitif:** sorguya giren `user_host` ve `db_name` veritabanı sunucusunun kendi kullanıcı ve şema listesinden geliyor; istek değeriyle ORM'den okunan örnek nesnesi istek verisi gibi taşınıyor. |
| archery `mysql.py:341, 515`, orta | **Yanlış pozitif:** `kill()` liste öğelerini `isinstance(i, int)` ile süzüyor, motor bu süzgeci tanımıyor. |
| ray `profile_manager.py:114`, yüksek | Gerçek akış: gRPC isteğindeki `format` dosya adına giriyor (aynı fonksiyondaki komut enjeksiyonu GT). Eskiden `if process.returncode != 0:` kontrolü komuttaki her değeri temizliyordu. |
| ray (düzeltilmiş) `profile_manager.py:136`, yüksek | **Yanlış pozitif (düzeltilmiş sürüm):** `format` izin listesiyle kontrol ediliyor; kalan `pid` protobuf'ta tamsayı, motor protobuf alan türlerini bilmiyor. |
| pgadmin `utils/__init__.py:514, 611` (düzeltilmiş sürümde 536, 633), yüksek | **Yanlış pozitif:** dosya adı `filename_with_file_manager_path()` ile kullanıcının depolama dizinine bağlanıyor (proje doğrulayıcısı). |
| pgadmin `kerberos.py:197` (iki sürüm), yüksek | Kural tanımına uyuyor (istek başlığından oturuma yazma) ama değer Kerberos doğrulamasından geçmiş bir anahtarın ilk 15 karakteri. Düşük etkili, yanlış pozitif sayıyoruz. |
| pgadmin `cloud/azure/__init__.py:722` (iki sürüm), yüksek | **Yanlış pozitif:** oturuma yazılan `p.id` sunucunun ürettiği bir kimlik; nesne alanları ayrı izlenmiyor. |
| openwebui `audio/main.py:274, 320, 322, 328`, yüksek | **Yanlış pozitif:** dosya adı `{uuid}.{uzantı}`; uzantıdaki `/../` Linux'ta var olmayan `{uuid}.` dizininden geçemiyor. |

Held-out'ta bulgu sayısı 406 → 414 (toplamlardan P1 +10, P2 +1, P3 −3: bazı bulguların kademesi yükseldi); 1 GT vakası artık yakalanıyor (P1). Hangi vaka ve bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-23 | PR-24 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,0 s | 8,9 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 1,9 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 27,3 s | 26,6 s | |
| dev2, bütün vakalar (tek koşu) | 85,8 s | 86,0 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,06 s | 4,23 s | |

## Değerlendirme

Fazla temizleyen bir kuralı daraltan PR: dev2'de 2 vaka daha yakalanıyor (ikisi de P1), dev'de 1 vaka akış
seviyesine çıkıyor, düzeltilmiş sürümlerdeki FP aynı kalıyor. Bedeli yeni bulgular: açık sürümlerdeki 46 yeni bulgunun 13'ü GT ya da gerçek akış,
kalanı motorun zaten bilinen sınırlarından (proje doğrulayıcıları, nesne alanlarının ayrı izlenmemesi, liste
süzgeçleri). Bunlar ayrı PR'ların konusu; burada gizlenmedi. Held-out'ta 1 vaka daha yakalanıyor (6/13); kesinlik aynı, duyarlılık ve F1 yükseldi.
