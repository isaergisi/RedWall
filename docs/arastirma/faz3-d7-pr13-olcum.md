# Faz 3 D7, PR-13: `request.get_json()` ve `request.get_data()` kaynak

"PR-12" main'deki kod (`c620de0`, PR #19), "PR-13" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `request.json` ve `request.data` kaynaktı, ama Flask kodunda en az onlar kadar sık geçen
  `request.get_json()` ve `request.get_data()` kaynak değildi. Motor bunu `request` nesnesi üzerinde bir metot
  çağrısı olarak değerlendiriyor, `request`'in kendisinde kaynak bulmuyor ve sonucu "bilinmeyen" sayıyordu.
  `open(request.get_json()["path"])` için hiç bulgu yoktu; `os.system(request.get_data())` yalnızca düşük güvenli
  ("bilinmeyen değerden kurulmuş komut") bulgu veriyordu. Artık `request`'in `REQUEST_ATTRS` içindeki adlı bir
  metodu (`get_json`, `get_data`, istek nesnesinde `json()`/`body()`) kaynak; nitelik biçimi zaten öyleydi.
- **Dev:** vaka metrikleri ve GT kademeleri aynı; 8 yeni bulgu (calibre-web, 7'si P1). İnceledim, yanlış pozitif:
  yol veritabanından geliyor (aşağıda). Sebep bu PR değil, motorun başka bir modülden içe aktarılan nesnenin
  metodunu (`calibre_db.get_book`) çözememesi; o düzeltme sırada (PR-17).
- **dev2:** vaka metrikleri: düzeltilmiş sürümde 1 vaka daha bulgu veriyor (bentoml-url-download, açık sürümde
  hâlâ kaçırılıyor; nedeni walrus ataması ve şema kontrolü, PR-14 ve PR-15), bentoml-pickle-body akış seviyesine
  çıktı. 24 yeni bulgu (astrbot-a); çoğu yönetim panelinden gelen değerin dosya yoluna ulaştığı gerçek akışlar.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta
  kötüleşme yok, iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod | PR-12 | PR-13 |
|---|---|---|
| `data = request.get_json(); open(data["path"])` | bulgu yok | yüksek güvenli bulgu |
| `open(request.get_json(silent=True).get("other"))` | bulgu yok | yüksek güvenli bulgu |
| `os.system(request.get_data().decode())` | düşük güvenli bulgu | yüksek güvenli bulgu |
| `open(flask.request.get_json()["path"])` | bulgu yok | yüksek güvenli bulgu |
| `open(request.json["path"])`, `open(request.data.decode())` | yüksek güvenli bulgu | aynı |
| `n = int(request.get_json()["n"]); open("/srv/%d.txt" % n)` | bulgu yok | bulgu yok |

Bir kaynak alanı üzerindeki çağrılar değişmedi: `request.args.get("x")` önceden de kaynağın metodu olarak izleniyordu.
Kural son iki parçaya bakıyor (`...request.<metot>()`), yani `self.request.get_json()` de kaynak; nitelik biçimi
(`request.json`) zaten aynı şekilde adla tanınıyordu.

## Testler

- Bütün takım: 298 geçti, 1 atlandı. Mevcut 293 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_request_method_sources.py`, 5 senaryo (her biri yüksek güvenli bulguya bakıyor):
  - 3'ü "artık bulgu": `request.get_json()`, `request.get_data()`, `flask.request.get_json()`.
  - 1'i "hâlâ bulgu": nitelik biçimleri.
  - 1'i "hâlâ temiz": JSON gövdesinden `int()` ile alınan sayı ve anahtar kontrolü.
- PR-12 koduna karşı: 3 "artık bulgu" senaryosu kalıyor, diğer 2'si geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-12 TP/FN/FP/TN | PR-13 TP/FN/FP/TN | PR-13 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 10/23/5/23 | 10/23/**6/22** | 0,62 / 0,30 / 0,41 |
| dev2 | açık | 9/24/2/26 | 9/24/**3/25** | 0,75 / 0,27 / 0,40 |
| dev2 | tam satır | 9/24/2/26 | 9/24/**3/25** | 0,75 / 0,27 / 0,40 |
| dev2 | akış | 4/29/0/28 | **5/28/1/27** | 0,83 / 0,15 / 0,26 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 9/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00,
ikisi de aynı.

dev2'deki iki vaka değişikliği:

- **bentoml-pickle-body** (akış seviyesi FN → TP): `body = await request.body()` artık kaynak; `pickle.loads()`
  bulgusunun izi istek gövdesinden başlıyor.
- **bentoml-url-download** (düzeltilmiş sürümde FP): düzeltilmiş sürümde `url = body.decode(); if is_http_url(url) and
  is_safe_url(url): client.get(url)` artık bulgu. `is_safe_url()` özel ve yerel adresleri reddeden bir proje
  doğrulayıcısı; motor onu doğrulayıcı olarak tanımıyor. Açık sürümde aynı kod `if is_http_url(url := body.decode())`
  biçiminde ve iki ayrı nedenle hâlâ kaçırılıyor: walrus ile atanan `url` izlenmiyor (PR-14) ve
  `urlparse(url).scheme in {"http", "https"}` URL'yi bütünüyle doğrulamış sayılıyor (PR-15).

### Bulgu sayıları ve P1-P4

| | PR-12 | PR-13 |
|---|---|---|
| Dev, açık sürümler: bulgu | 824 | **832** |
| Dev: P1 / P2 / P3 / P4 | 102 / 80 / 88 / 554 | **109 / 81** / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 805 (93), 15 | 810 (97), 17 |
| Dev, düzeltilmiş sürümler: bulgu | 674 | 682 |
| dev2, açık sürümler: bulgu | 620 | **644** |
| dev2: P1 / P2 / P3 / P4 | 87 / 149 / 177 / 207 | **90 / 164 / 183** / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 598 (84), 15 | 613 (87), 18 |
| dev2, düzeltilmiş sürümler: bulgu | 545 | 570 |
| Held-out, açık sürümler: bulgu | 401 | 401 |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 137 / 120 | 78 / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 391 (72), 6 | 391 (72), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 399 | 399 |

GT kademeleri: dev 17/17, dev2 33/33, held-out 13/13 aynı. Gerçek zafiyetlerin hiçbiri kademe değiştirmedi.
calibreweb-cover-ssrf P1'de kalıyor, sırası 14/45'ten 21/53'e düştü (yeni P1 bulgular yüzünden).

### Değişen bulgular (hepsi elle incelendi)

| Proje, dosya | Sayı | Akış | Değerlendirme |
|---|---|---|---|
| calibre-web `editbooks.py:1300`, `helper.py:347-370` | 8 yüksek (7 P1) | `merge_list_book()`: `request.get_json()` içindeki kitap kimlikleri → `calibre_db.get_book(id)` → kitabın veritabanındaki yolu → `copyfile`, `rmtree`, `os.remove` | **Yanlış pozitif.** Kimlik yalnızca hangi satırın okunacağını seçiyor, yol veritabanından geliyor. `get_book()` kendi başına "temiz" özetleniyor (ORM okuması), ama `calibre_db` başka modülde kurulup içe aktarılan bir nesne; motor metodu çözemeyip argümanı sonuca geçiriyor. Düzeltilmiş sürümde de aynı 8 bulgu var. |
| astrbot-a `core/skills/skill_manager.py:526-527` | 2 yüksek | Panel: `request.get_json()["name"]` → `Path(skills_root) / name` → `exists()`, `rmtree()` | Gerçek akış: adda `..` kontrolü yok (yetkili panel kullanıcısı). |
| astrbot-a `core/star/star_manager.py` | 6 orta | Panel: `dir_name` → `uninstall_failed_plugin()` → yapılandırma ve veri dosyalarının yolu → `os.remove`, `rmtree` | Gerçek akış; ara katmanda doğrulama görmedim, sömürülebilirliği doğrulanmadı. |
| astrbot-a `core/star/updator.py`, `core/zip_updator.py` | 15 orta | Panel: eklenti deposu URL'si → depo adı → eklenti dizini → indirme, açma, silme | Akış gerçek; depo adı GitHub URL'sinden ayrıştırılıyor, `..` gibi bir değerin geçip geçmediği doğrulanmadı. |
| astrbot-a `core/utils/requirements_utils.py:268` | 1 orta | Panel: `proxy` değeri → `install()`'ın döndürdüğü eklenti yolu → `open()` | Büyük olasılıkla yanlış pozitif: dönen yol `proxy`'ye bağlı değil, motor `install()`'ın dönüşünü bütün argümanlardan türetiyor. |

Held-out'ta bulgu değişmedi.

### Süre ve bellek

Sırayla, tek süreçte (`--engine python-ast`):

| Hedef | PR-12 | PR-13 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,1 s | 9,3 s | 223 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 2,0 s | 66 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 23,0 s | 25,1 s | |
| dev2, bütün vakalar (tek koşu) | 78,3 s | 80,0 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,79 s | 3,85 s | |

## Değerlendirme

Doğru ve gerekli bir kaynak düzeltmesi: Flask'ta JSON gövdesi okumanın en yaygın yolu artık izleniyor. Bedeli,
kaynağın arkasındaki bir motor sınırının görünür hâle gelmesi: calibre-web'de 8 yanlış P1/P2 bulgu (içe aktarılan
nesnenin metodu çözülemiyor). Bunu ayrı bir PR'da düzelteceğim; kaynağı tanımamak yerine yanlış yayılımı düzeltmek
doğru yol. Held-out değişmedi; 9 kaçırılan held-out vakasının bu kalıba bağlı olmadığı anlaşılıyor.
