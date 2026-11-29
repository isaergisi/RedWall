# Faz 3 D7, PR-19: yüklenen dosyayı yola kaydetmek ve yoldaki dosyayı göndermek yol sink'i

"PR-18" main'deki kod (`6265f32`, PR #25), "PR-19" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** istek değerinin dosya sistemine ulaşmasının iki yaygın yolu sink değildi:
  - `upload.save(path)`: Flask/werkzeug ve Quart `FileStorage` yüklenen dosyayı `path`'e yazıyor.
    `os.path.join(UPLOAD_DIR, file.filename)` gibi yüklemenin kendi adından kurulan yol `../` ile her yere yazıyor.
    Yalnızca istekten gelen bir değerin (yükleme nesnesinin) `save()`'i sink: `model.save()`, `form.save()` ve
    Django'nun `default_storage.save(name, content)` / `FieldFile.save(name, content)` çağrıları sink değil (Django
    3.2.1'den beri `..` içeren adı reddediyor; içeriği ikinci argüman olarak alan `save()` bu yüzden ayrılıyor).
  - Yoldaki dosyayı gönderen yanıtlar: Starlette/FastAPI ve aiohttp `FileResponse(path)`, Quart `send_file`, Sanic
    `response.file`, CherryPy `serve_file`. Flask `send_file` zaten sink'ti.
- **Dev:** vaka metrikleri ve GT kademeleri aynı; 5 yeni bulgu (aşağıda: 1 gerçek akış test modülünde, 1 yalnızca
  Windows'ta sömürülebilir, 3 yanlış pozitif).
- **dev2:** 3 vaka daha yakalanıyor (khoj-home, astrbot-post-file, rdiffweb-static, üçü de P1 ve tam satır),
  pipecat-files P2'den P1'e çıktı. 17 yanlış bulgu kalktı (astrbot, aşağıda), 10 yeni bulgu.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; 4 yeni P1 bulgu (386 → 390). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- İlk ölçümde arches'te `image_file.path.save(file_name, ContentFile(...))` (Django `FieldFile.save`) bulgu verdi;
  Django adı kendisi doğruladığı için yanlış pozitifti. İçeriği ikinci argüman olarak alan `save()` ayrıldı, test
  eklendi; buradaki ölçümler düzeltilmiş kodla.
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`f = request.files["file"]`, `name` istekten) | PR-18 | PR-19 |
|---|---|---|
| `f.save(os.path.join(UPLOAD_DIR, f.filename))` | bulgu yok | yol bulgusu |
| `await file.save(os.path.join(ATTACH_DIR, file.filename))` (Quart) | bulgu yok | yol bulgusu |
| `return FileResponse(HOME / file_path)` (FastAPI yol parametresi) | bulgu yok | yol bulgusu |
| `return serve_file(os.path.join(ROOT, name))` (CherryPy) | bulgu yok | yol bulgusu |
| `f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))` | bulgu yok | bulgu yok |
| `default_storage.save(name, f)`, `report.save(name)` | bulgu yok | bulgu yok |
| `doc.file.save(name, ContentFile(f.read()))` (Django `FieldFile`) | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 338 geçti, 1 atlandı. Mevcut 330 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_file_save_response.py`, 8 senaryo:
  - 4'ü "artık bulgu": Flask yüklemesi kendi adıyla kaydediliyor, Quart yüklemesi `await` ile, FastAPI ve Starlette
    `FileResponse`, CherryPy `serve_file`;
  - 4'ü "hâlâ temiz": `secure_filename` ve sunucunun ürettiği ad, yükleme olmayan nesnenin `save()`'i, Django
    `FieldFile.save(name, content)`, sabit dosya.
- PR-18 koduna karşı: 4 "artık bulgu" senaryosu kalıyor, diğer 4'ü geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-18 TP/FN/FP/TN | PR-19 TP/FN/FP/TN | PR-19 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 12/21/5/23 | **14/19/5/23** | 0,74 / 0,42 / 0,54 |
| dev2 | açık | 11/22/3/25 | **14/19/3/25** | 0,82 / 0,42 / 0,56 |
| dev2 | tam satır | 11/22/3/25 | **14/19/3/25** | 0,82 / 0,42 / 0,56 |
| dev2 | akış | 7/26/1/27 | **10/23/1/27** | 0,91 / 0,30 / 0,46 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 11/33 → **14/33**, held-out 4/13. OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-18 | PR-19 |
|---|---|---|
| Dev, açık sürümler: bulgu | 817 | **822** |
| Dev: P1 / P2 / P3 / P4 | 97 / 78 / 88 / 554 | **101 / 79 / 88 / 554** |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 799 (88), 14 | **804 (92), 14** |
| Dev, düzeltilmiş sürümler: bulgu | 669 | **670** |
| dev2, açık sürümler: bulgu | 640 | **633** |
| dev2: P1 / P2 / P3 / P4 | 84 / 166 / 183 / 207 | **85 / 158 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 611 (82), 16 | **602 (80), 17** |
| dev2, düzeltilmiş sürümler: bulgu | 556 | **545** |
| Held-out, açık sürümler: bulgu | 386 | **390** |
| Held-out: P1 / P2 / P3 / P4 | 72 / 60 / 134 / 120 | **76 / 60 / 134 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 375 (65), 7 | **378 (68), 7** |
| Held-out, düzeltilmiş sürümler: bulgu | 384 | **388** |

GT kademeleri: Dev 17/17 aynı; dev2 29/33 aynı, 3 yeni yakalanan, 1 kademesi yükselen; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

dev2:

| Bulgu | Değerlendirme |
|---|---|
| khoj `routers/web_client.py:49` `FileResponse`, yüksek (P1) | **GT (khoj-home).** URL'deki `file_path` doğrudan `FileResponse`'a gidiyor. |
| astrbot-a `dashboard/routes/chat.py:350` `.save()`, yüksek (P1) | **GT (astrbot-post-file).** `os.path.join(self.attachments_dir, file.filename)`, adda kontrol yok. |
| rdiffweb `controller/dispatch.py:125` `serve_file`, yüksek (P1) | **GT (rdiffweb-static).** CherryPy `*args` yol parçaları. |
| pipecat `runner/run.py:262` `FileResponse`, yüksek | **GT (pipecat-files)**, vakanın asıl sink'i; vaka P2'den P1'e çıktı. |
| astrbot-b `dashboard/routes/plugin.py:244` `.save()`, yüksek | Gerçek: `f"data/temp/{file.filename}"`. |
| astrbot-a `dashboard/routes/skills.py:410` `send_file`, yüksek | Gerçek akış: ad `^[A-Za-z0-9._-]+$` ile kontrol ediliyor ama `..` bu desene uyuyor. Aynı akış 393-401. satırlarda zaten raporlanıyordu. |
| astrbot-a `knowledge_base.py:731`, `plugin.py:555` `.save()`, yüksek | Akış gerçek, sömürülebilirliği platforma bağlı: ad sabit bir önekten sonra geliyor (`f"plugin_upload_{file.filename}"`). Linux'ta `plugin_upload_..` dizini olmadığı için `..` çözülmüyor; Windows yolu sözcüksel çözdüğü için orada çalışıyor. |
| astrbot-a `dashboard/routes/config.py:1144` `.save()`, yüksek | **Yanlış pozitif:** ad ve yol `relative_to()` ile kontrol ediliyor. PR-21'de kalkıyor. |
| gramps `api/file.py:253` `.save()`, yüksek | **Yanlış pozitif:** yol, yüklenen içeriğin sağlamasından (checksum) kuruluyor. Aynı akış 251. satırda (`os.makedirs`) zaten raporlanıyordu; motor sağlama değerini istek verisi sayıyor. |
| astrbot-a `core/platform/sources/...` (17, kalktı; düzeltilmiş sürümde de) | **Yanlış pozitiflerdi.** `segment.get_file()` (mesaj bileşeni `File.get_file`) adla eşleşip panelin `ChatRoute.get_file()` yoluna çözülüyordu; o yol `send_file(...)` döndürüyor ve dönüş değeri istek verisi gibi görünüyordu. `quart.send_file` artık sink (yolu dönüşe taşımıyor). Adla eşleşmenin kendisi ayrı bir sınır olarak duruyor. |

Dev:

| Bulgu | Değerlendirme |
|---|---|
| ray `modules/test/test_head.py:110` `aiohttp.web.FileResponse`, yüksek (açık ve düzeltilmiş) | Gerçek akış (`req.query.get("path")` doğrudan dosya yanıtı), ama panelin test modülünde. |
| pyload `json_blueprint.py:157` `.save()`, yüksek | Akış gerçek, `"tmp_" + file.filename` önekli: yukarıdaki gibi yalnızca Windows'ta sömürülebilir. |
| calibre-web `editbooks.py:647` `.save()`, yüksek | **Yanlış pozitif:** yolun istekten gelen kısmı uzantı (`filename.rsplit('.', 1)[-1]`): nokta içeremez, `..` oluşamaz. |
| open-webui `apps/webui/routers/files.py:181, 204` `FileResponse`, yüksek | **Yanlış pozitif:** yol, URL'deki kimlikle veritabanından okunan kaydın alanı (`Files.get_file_by_id(id)`). Aynı akış `file_path.is_file()` satırlarında zaten raporlanıyordu; neden olan ORM okuması PR-28'de düzeltiliyor. |

Held-out'ta 4 yeni P1 bulgu (düzeltilmiş sürümlerde de 4); hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-18 | PR-19 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,0 s | 8,7 s | 227 MB, aynı |
| Archery (3 koşu, ortanca) | 2,0 s | 2,0 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 28,1 s | 27,7 s | |
| dev2, bütün vakalar (tek koşu) | 94,7 s | 83,5 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,03 s | 3,85 s | |

## Değerlendirme

Sık kullanılan iki dosya sistemi yolu artık sink: dev2'de 3 vaka daha yakalanıyor, 1 vaka P1'e çıkıyor ve yanlış
bir ad eşleşmesinden gelen 17 bulgu kalkıyor. Bedeli dev'de 3, dev2'de 2 yanlış bulgu; bunların ikisi (open-webui)
PR-28'de, biri (astrbot `config.py`) PR-21'de gidiyor. Held-out'ta vaka sonucu değişmedi.
