# Faz 3 D6, PR-1: skorlama düzeltmesi (güven ve sink gücü)

## Kısa sonuç

- **Yalnızca sıralama değişti.** Bulgu sayısı, yeri, kuralı ve güveni D5 ile aynı. Bu yüzden precision, recall,
  F1, TP/FP/FN ve tam satır doğruluğu dev'de, held-out'ta ve sentetik sette birebir aynı.
- **P1 sayısı:** dev 147 → 86, held-out 152 → 73. Dev'de P1'den çıkan 61 bulgunun 37'si varlık ya da üst veri
  kontrolü, 24'ü hedefi kesin olmayan bir çağrı üzerinden izlenen akış.
- **Gerçek açıkların önem seviyesi tam korunmadı.**
  - Dev: GT satırındaki 19 bulgunun 12'si aynı skorda kaldı. 7'si P1'den P2'ye indi (87 → 72). Bunlar Archery'nin
    6 vakası: GHSL-2022-101, 102, 104, 105, 106 ve 108. Hepsi orta güvenli, çünkü çağrı `get_engine()` fabrikasının
    döndürebileceği birden çok motor sınıfına aday olarak çözülüyor.
  - **Held-out: tespit edilen 4 vakanın 1'i P1'den P2'ye indi.** Held-out'u açmamak için hangisi olduğuna ve
    nedenine bakılmadı. Vaka metrikleri değişmedi, ama önem seviyesi açısından bu bir kötüleşme.
  - Varlık kontrolü olan bir GT bulgusu yok. Dev'deki 7 düşüşün hepsi güven teriminden geliyor.
- **Sırası iyileşen GT'ler:** calibre-web kapak SSRF'i 45 bulgu içinde 26. sıradan 13. sıraya, Open WebUI
  vakası 4. sıradan 3. sıraya çıktı.
- **Süre ve bellek değişmedi.** pgAdmin ortalama 8,2 s'ye karşı 8,2 s, tepe bellek 221 MB.
- Benchmark'a özel kural ya da istisna yok. Held-out kod bittikten sonra bir kez ölçüldü ve hiçbir karar ona
  göre verilmedi. Held-out'taki 6 kayıp bulguya bakılmadı.
- **Açık karar:** aday çağrıları türüne göre ayırmak (aşağıda "B") dev'deki 19 GT bulgusunun hepsini aynı
  kademede tutuyor ve P1'i 103'e indiriyor. Uygulanmadı, onay bekliyor.

## Ne değişti

**Kanıt terimi güveni yansıtıyor** (`redwall/triage/scoring.py`):

| İzlenen akış | D5 | PR-1 |
|---|---|---|
| Kesin çözülen çağrılar, yüksek güven | 30 | 30 |
| Hedefi kesin olmayan çağrı (birden çok aday metot ya da adla eşleşme), orta güven | 30 | 15 |

**Yol sink'lerinin gücü** (`redwall/engines/python_kb.py`, `PATH_METADATA_FUNCS` ve `PATH_METADATA_METHODS`):

| Sink | D5 etki | PR-1 etki |
|---|---|---|
| `os.path.exists`, `lexists`, `isfile`, `isdir`, `getsize`, `os.stat`, `Path.exists/is_file/is_dir/stat` | 40 | 20 ("dosya varlığı bilgisi") |
| Açan, listeleyen, yazan, taşıyan ya da silen her şey (`open`, `os.remove`, `os.listdir`, `shutil.*`, `send_file` ...) | 40 | 40 |

`os.listdir` ve `glob` dosya adlarını sızdırdığı için bilinçli olarak listede değil.

**Çağrı noktasındaki en güçlü sink** (`redwall/engines/python_ast.py`, `_collect` ve `_report_at`):

- Bir yardımcı aynı parametreyi önce varlık kontrolüne, sonra açmaya ya da silmeye veriyorsa
  (`if os.path.exists(p): os.remove(p)`) bulgu çağrının yapıldığı satırda tek kez raporlanıyor.
- D5 burada ilk karşılaştığı sink'i, yani çoğu zaman `os.path.exists()`'i kaydediyordu.
- Sink gücü kuralı tek başına uygulansaydı bu, silme ve yazma akışlarını "dosya varlığı bilgisi" diye aşağı
  çekerdi. Artık çağrı noktası güçlü sink'i taşıyor.
- Bulgu sayısı, yeri, kuralı ve güveni değişmiyor. Dev setinde bu kalıba giren bir bulgu çıkmadı; değişiklik
  bir koruma.

**Açıklama:** `why_open` ve puan gerekçeleri iki etkeni de yazıyor, İngilizce ve Türkçe. Örnek:

> 10\. satırdaki çağrı birden fazla tanıma gidebilir (method svc.Base.handle); RedWall adaylardan biri olan
> `Worker.handle()` içine girdi. Bu yüzden bulgu orta güvenli ve kesin çözülen bir akışın altında sıralanıyor.
>
> `os.path.exists()` yalnızca yolun var olup olmadığına bakıyor ya da üst verisini okuyor; dosyayı açmıyor,
> listelemiyor, değiştirmiyor ya da silmiyor.

D5'te orta güvenli izli bulgular "kural kalıbı bu satırla eşleşiyor" diye açıklanıyordu. Artık izleri de
anlatılıyor.

## Testler: önce ve sonra

Yeni dosya `tests/test_triage_confidence_sink.py`, 21 test. Her senaryo küçük bir projeyi gerçek motorla tarıyor
ve önceliklendiriyor. Tablo hem D5'in verdiği değeri hem beklenen değeri içeriyor. Testler beklenen değeri
doğruluyor; aynı dosya D5 koduna karşı çalıştırıldığında değişim senaryoları tam olarak "D5" sütunundaki
değerlerle düşüyor.

| Senaryo | Güven | D5 | PR-1 |
|---|---|---|---|
| `open()` yardımcıda, kesin çağrı | yüksek | 85 P1 | 85 P1 |
| `os.remove()` görünümde | yüksek | 85 P1 | 85 P1 |
| `os.listdir()` görünümde | yüksek | 85 P1 | 85 P1 |
| `requests.get()` görünümde | yüksek | 83 P1 | 83 P1 |
| `os.system()` ince sarmalayıcı, kesin çağrı | yüksek | 95 P1 | 95 P1 |
| `open()` override arkasında | orta | 85 P1 | 70 P2 |
| `requests.get()` override arkasında | orta | 83 P1 | 68 P2 |
| SQL override içinde kuruluyor | orta | 87 P1 | 72 P2 |
| `os.system()` override arkasında | orta | 95 P1 | 80 P1 |
| `os.path.exists()` görünümde | yüksek | 85 P1 | 65 P2 |
| `os.path.isdir()` yardımcıda, kesin çağrı | yüksek | 85 P1 | 65 P2 |
| `Path.is_file()` | yüksek | 85 P1 | 65 P2 |
| `os.stat()` | yüksek | 85 P1 | 65 P2 |
| `os.path.exists()` override arkasında | orta | 85 P1 | 50 P3 |

Diğer testler:

- Aynı yol için `os.path.exists()` ve `open()`: ikisi de listede; `open()` P1'de kalıyor ve varlık kontrolünün
  üstünde sıralanıyor.
- Aynı akış kesin çözülünce ve aday üzerinden çözülünce: fark tam 15 puan.
- Yardımcı hem varlık kontrolü hem silme yapıyorsa çağrı noktası `os.remove()`'u taşıyor, 85 P1 kalıyor. İki
  seviyeli zincir de deneniyor. D5'te `os.path.exists()` kaydediliyordu.
- Gerekçe metinleri iki etkeni de yazıyor (en, tr). Kesin akışın açıklaması değişmedi.
- Metadata listesi yol sink'lerinin alt kümesi; açan, listeleyen, silen sink'ler listede değil.

**D5 koduna karşı:** 21 testin 6'sı geçiyor (değişmemesi gereken davranış), 15'i beklendiği gibi kalıyor.

**Bütün test takımı:** 153 geçti, 1 atlandı (D5: 132 geçti, 1 atlandı). RedWall'un kendi taraması 0 bulgu.

## Ölçümler

"D5" PR #6'nın head'i (`fe82915`), "PR-1" bu dalın kod commit'i. İki ağaç aynı koşuda ölçüldü. Ham sonuçlar:
`benchmarks/results/faz3/dev-d6pr1.*`, `heldout-d6pr1.*`, `synthetic-d6pr1.*`.

### Bilinen benchmark (dev seti, görülen), 17 vaka

| Seviye | D5 TP/FN/FP/TN | D5 P / R / F1 | PR-1 TP/FN/FP/TN | PR-1 P / R / F1 |
|---|---|---|---|---|
| dosya | 15/2/1/6 | 0,94 / 0,88 / 0,91 | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| açık | 15/2/1/6 | 0,94 / 0,88 / 0,91 | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| tam satır (exact-line) | 12/5/1/6 | 0,92 / 0,71 / 0,80 | 12/5/1/6 | 0,92 / 0,71 / 0,80 |
| akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 | 8/9/1/6 | 0,89 / 0,47 / 0,61 |

### Held-out (görülmeyen), 13 vaka, mühür doğrulandı

| Seviye | D5 TP/FN/FP/TN | D5 P / R / F1 | PR-1 TP/FN/FP/TN | PR-1 P / R / F1 |
|---|---|---|---|---|
| dosya | 5/8/5/8 | 0,50 / 0,39 / 0,43 | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| tam satır (exact-line) | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |

Yalnızca toplamlara bakıldı. 13 vakada bir vaka 7,7 puan ediyor.

### Sentetik çok dosyalı set (görülen), 14 puanlanan senaryo

Dört seviyenin hepsi D5 ile aynı (tam satır 14/0/1/13, 0,93 / 1,00 / 0,97).

### OWASP BenchmarkPython ve mini benchmark

| | D5 | PR-1 |
|---|---|---|
| OWASP BenchmarkPython (1230 vaka) | +0,97 (TPR %100, FPR %3) | +0,97 (TPR %100, FPR %3) |
| mini benchmark (20 vaka) | +1,00 | +1,00 |

### P1-P4 dağılımı ve bulgu sayısı

| Set | | P1 | P2 | P3 | P4 | Toplam |
|---|---|---|---|---|---|---|
| Dev, açık sürümler | D5 | 147 | 51 | 74 | 554 | 826 |
| | PR-1 | 86 | 102 | 84 | 554 | 826 |
| Held-out, açık sürümler | D5 | 152 | 36 | 139 | 120 | 447 |
| | PR-1 | 73 | 102 | 152 | 120 | 447 |

- **Gruplama öncesi ve sonrası bulgu sayısı:** PR-1 gruplama yapmıyor, iki sayı aynı. Dev 826 → 826 (düzeltilmiş
  sürümler 676 → 676), held-out 447 → 447 (düzeltilmiş 445 → 445). Gruplama PR-2'nin konusu.
- Dev'de geçişler: 59 bulgu P1 → P2, 2 bulgu P1 → P3, 8 bulgu P2 → P3. Yukarı çıkan bulgu yok.

### Süre ve bellek

| Ölçüm | D5 | PR-1 |
|---|---|---|
| pgAdmin, 3 koşu (sırayla dönüşümlü) | 7,3 / 8,5 / 8,9 s, ort. 8,2 s | 8,6 / 8,1 / 8,0 s, ort. 8,2 s |
| pgAdmin tepe bellek | 221 MB | 221 MB |
| Dev, açık sürümler toplam (proje başına ort.) | 21,4 s (2,7 s) | 22,8 s (2,9 s) |
| Held-out, açık sürümler toplam (proje başına ort.) | 43,0 s (3,3 s) | 43,4 s (3,3 s) |

Fark ölçüm gürültüsü içinde. Skorlama tarama süresinin çok küçük bir kısmı.

## Önem seviyesi doğrulaması

### Dev GT bulguları

| Vaka | D5 | PR-1 |
|---|---|---|
| Gerapy clone / parse, pgAdmin binary path, Langflow validate | P1 (95), sıra aynı | P1 (95), sıra aynı |
| calibre-web kapak SSRF'i | P1 83, #26/45 | P1 83, **#13/45** |
| Open WebUI model upload | P1 85, #4/47 | P1 85, **#3/47** |
| Gerapy configure, Archery 103 ve 107 | P2 / P3, aynı | aynı |
| **Archery GHSL-2022-101** | P1 87, #13/49 | **P2 72, #19/49** |
| **Archery GHSL-2022-102** | P1 87, #11/49 | **P2 72, #17/49** |
| **Archery GHSL-2022-104** | P1 87, #20/49 | **P2 72, #26/49** |
| **Archery GHSL-2022-105, 106, 108** (ortak sink) | P1 87, #22/49 | **P2 72, #28/49** |

- Bütün vakalar hâlâ tespit ediliyor; düşen yalnızca kademe ve sıra.
- Archery bulgularının izi kesin: `request.POST`'tan motorun `query()`/`cursor.execute()`'una kadar gidiyor.
  Orta güvenin nedeni hedefin belirsizliği: `get_engine()` birden çok motor sınıfı döndürebiliyor ve
  `describe_table()` gibi çağrılar bu sınıflardan herhangi birine gidebiliyor. Hangi motorun çalışacağı
  kurulumdaki veritabanı türüne bağlı.

### Dev'de gerçek görünen diğer bulgular

D6 kök neden raporunda korunması gerektiği yazılan bulgular:

| Bulgu | D5 | PR-1 |
|---|---|---|
| calibre-web kapak SSRF'i (GT) | P1 | P1 |
| Archery `ChartDao` SQL | P1 87 | P1 87 |
| calibre-web yüklenen dosya adından geçici yola (`uploader.process` → `open()`) | P1 85 | P1 85 |
| Open WebUI model indirme (`open(file_path, "ab+")`, `os.remove(file_path)`) | P1 85 | P1 85 |
| **pgAdmin oturum çerezinden dosya yoluna** (`FileBackedSessionManager.exists(sid)`, CVE-2024-2044 bölgesi) | P1 85 | **P3 50** |

pgAdmin'deki bulgu gerçekten bir varlık kontrolü (`os.path.exists(fname)`) ve adla eşleşen bir çağrı üzerinden
geliyor, yani iki kural birlikte uygulanıyor. Ancak o bölgedeki asıl tehlikeli satır (`pickle.load`, 233. satır)
izlenemiyor ve D5'te de P3'tü. Yani bu bölge için D5'teki tek P1 sinyali buydu ve artık P1 değil. Bu sorunu
skorlama değil, oturum dosyasından `pickle.load`'a giden akışın izlenmesi çözer.

### Held-out (yalnızca toplam)

| | D5 | PR-1 |
|---|---|---|
| Tespit edilen vakaların en iyi bulgusu | 2 P1, 1 P2, 1 P3 | 1 P1, 2 P2, 1 P3 |
| Kademesi değişmeyen vaka | | 12 / 13 (9'u zaten kaçıyor) |
| Kademesi düşen vaka | | 1 (P1 → P2) |

**Held-out'ta önem seviyesi kötüleşti:** tespit edilen 4 gerçek açığın 1'i P1'den P2'ye indi. Hangi vaka
olduğuna ve iki nedenden (aday çağrı ya da varlık kontrolü) hangisinin uygulandığına bakılmadı. Bakmak
held-out'u açmak demek.

## P1'den çıkan dev bulguları (elle bakıldı)

| Neden | Sayı | Ayrıntı |
|---|---|---|
| Varlık ya da üst veri kontrolü | 35 (P2'ye) + 2 (P3'e, aday çağrıyla birlikte) | 24'ünün aynı fonksiyonunda yolu açan, listeleyen ya da silen bir P1 bulgusu da var (calibre-web ve pyLoad dosya seçicisindeki `isfile/isdir/getsize` gibi). Kalan 13: pgAdmin `get_complete_file_path()` (4; dönen yol libpq'ya `passfile`/`sslkey` olarak gidiyor, motor bunu sink saymıyor), pgAdmin binary path ön kontrolü (aynı fonksiyondaki komut çalıştırma GT'si P1 95'te), pgAdmin oturum bulgusu (yukarıda), Open WebUI model indirme çağrısı (yardımcının içindeki `open()`/`os.remove()` P1'de), Open WebUI `app.state.config` (2; D6 raporunda çerçeve nesnesi yanlış pozitifi), Archery'de yol sanılan `QuerySet.exists()` (2; yanlış pozitif), calibre-web ve Langflow'da birer varlık kontrolü. |
| Aday çağrı, Archery SQL | 16 | 7'si GT satırında (yukarıdaki 6 vaka). 9'u D6 raporunda "tasarım gereği" diye geçen SQL konsolu akışları. |
| Aday çağrı (adla eşleşme), pgAdmin | 7 | BigAnimal SSRF (5; sunucu sabit, D6 raporunda yanlış pozitif), Azure SDK'nın `check_name_availability.execute()` metodu (1), psycopg3 sürücüsünde `cur.execute(query, params)` (1). |
| Aday çağrı, Ray | 1 | `open(self.get_log_file_path(job_id))`, P2'ye. |

## Değerlendirilen ama uygulanmayan seçenek: aday türünü ayırmak (B)

Motor iki tür belirsiz çağrıyı aynı "orta güven" ile işaretliyor:

- **Tipten gelen adaylar:** alıcının olabileceği sınıflar biliniyor (fabrika dönüş tipleri, `self.m()` için
  override'lar). Her aday çalışma anında gerçekten çağrılabilir; belirsiz olan yalnızca hangisinin çağrılacağı.
  Archery'deki GT'ler böyle.
- **Adla eşleşme:** alıcının tipi bilinmiyor; aynı adlı bir metot bulundu. Burada akışın var olup olmadığı da
  belirsiz.

B'de kanıt yalnızca adla eşleşmede 15'e iner, tipten gelen adaylarda 30 kalır. Bu genel bir kural, projeye özel
değil. **Yalnızca dev'de ölçüldü:**

| | PR-1 (bu PR) | B |
|---|---|---|
| Dev P1 | 86 | 103 |
| Dev GT bulgularından kademesi düşen | 7 / 19 | 0 / 19 |
| Archery GT olmayan 9 SQL konsolu bulgusu | P2 | P1 |

B seçilirse held-out ikinci kez ölçülür. Karar dev'e göre verilmiş olur; held-out yalnızca sonucu raporlar.

## Sınırlar

- Skor değişikliği bulgu silmiyor, ama P2'ye inen gerçek bir açık okuyucunun gözünden kaçabilir. Archery ve
  held-out'taki tek vaka bunun örneği.
- Held-out 13 vaka; tespit edilen 4 vakada bir vakalık değişim büyük görünür.
- D6 tasarımındaki gruplama (PR-2) henüz yok. P1 içindeki tekrarlar (aynı kaynak ya da aynı çağrı noktası) hâlâ
  ayrı satırlar.
