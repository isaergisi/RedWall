# Faz 3 D6, PR-1: skorlama düzeltmesi (güven ve sink gücü)

Bu rapor PR-1'in revize edilmiş hâlini (B) anlatıyor. İlk sürüm (A) her belirsiz çağrıyı orta güvenle
işaretliyordu. B, aday çağrıları türüne göre ayırıyor. Üç ağaç da aynı koşuda ölçüldü: "D5" PR #6'nın head'i
(`fe82915`), "A" PR-1'in ilk kod commit'i (`9cf75be`), "B" bu dalın son kod commit'i (`30144ff`).

## Kısa sonuç

- **Değişen yalnızca güven ve sıralama.** Bulgu sayısı, yeri ve kuralı D5 ile aynı. Bu yüzden precision, recall,
  F1, TP/FP/FN ve tam satır doğruluğu dev'de, held-out'ta, sentetik sette, OWASP'ta ve mini benchmark'ta D5, A ve
  B için birebir aynı.
- **P1 sayısı:** dev 147 → 102 (A'da 86), held-out 152 → 73 (A'da da 73).
- **Dev'de gerçek açıkların önem seviyesi tam korunuyor.** GT satırındaki 19 bulgunun 19'u D5 ile aynı skor ve
  kademede. A'da P2'ye inen Archery'nin 6 vakası (GHSL-2022-101, 102, 104, 105, 106, 108) yeniden P1 87. Bu
  bulgular artık yüksek güvenli.
- **B'nin held-out üzerindeki etkisi yok.** Held-out'ta tipten gelen aday üzerinden raporlanan bulgu yok.
  Orta güvenli izli 32 bulgunun hepsi adla eşleşme ve A'da da aynı şekilde işleniyordu. Bu yüzden A ile B
  held-out'ta her bulguda aynı güven ve kademeyi veriyor.
- **Held-out'taki kötüleşme sürüyor:** tespit edilen 4 vakanın 1'i D5'e göre P1'den P2'ye iniyor. Bu A'da da
  böyleydi. B ile değişmemesi nedenin tipten aday olmadığını gösteriyor: ya adla eşleşme ya da varlık kontrolü.
  Hangi vaka olduğuna bakılmadı.
- **Süre ve bellek:** farklar ölçüm gürültüsü içinde. pgAdmin'de 6 koşunun ortalaması D5 7,2 s, A 8,0 s, B 7,6 s.
  Tepe bellek üçünde de 221 MB.
- Benchmark'a ya da projeye özel kural yok. Held-out kod bittikten sonra bir kez ölçüldü ve hiçbir karar ona göre
  verilmedi. Held-out'taki 6 kayıp bulguya bakılmadı.

## Ne değişti

### Güven ve kanıt, çağrının türüne göre

| İzlenen akış | D5 | A | B (bu revizyon) |
|---|---|---|---|
| Her çağrının tek ve kesin hedefi var | yüksek, 30 | yüksek, 30 | yüksek, 30 |
| Alıcının tipinden bilinen birden çok aday (fabrikanın döndürdüğü sınıflar, `self.m()` için override'lar) | orta, 30 | orta, 15 | **yüksek, 30** |
| Alıcının tipi bilinmiyor, metot yalnızca adıyla eşlendi | orta, 30 | orta, 15 | orta, 15 |

Sayılar triage skorundaki kanıt terimi. Tipten gelen adayların her biri çalışma anında gerçekten çağrılabilir;
belirsiz olan yalnızca hangisinin çağrılacağı. Bu yüzden B'de yalnızca birden fazla aday olduğu için güven
düşmüyor. Adla eşleşmede ise akışın var olup olmadığı da belirsiz: çağrı o metoda hiç gitmiyor olabilir.

**Motor** (`redwall/engines/python_ast.py`):

- `CallTarget.by_name`: çağrı alıcının tipi bilinmeden, yalnızca metot adıyla eşlendi ("any method named m").
- `ParamSink.by_name` bunu zincir boyunca taşıyor. Yoldaki tek bir adla eşleşme yeterli: görünüm → yardımcı
  (kesin) → `obj.handle()` (adla) → `os.system()` orta güvenli.
- Bulgunun güveni yalnızca yolda adla eşleşen bir çağrı varsa orta. Tipten gelen adaylar yüksek güven alıyor.
- `ParamSink.hop` ve bulgudaki `via.hop`: akışı belirsiz yapan çağrının yeri, çözümü ve hedefi. Açıklama bu
  çağrıyı anlatıyor. Dev ölçümünde Ray bulgusunun açıklaması, bulgunun raporlandığı kesin çağrıyı "adla eşlendi"
  diye anlatıyordu; asıl adla eşleşen çağrı zincirin bir adım derinindeydi. Düzeltildi.
- Aynı parametre aynı sink'e hem adla eşleşen hem hedefi bilinen bir çağrıdan gidiyorsa hedefi bilinen akış
  tutuluyor. Önceden önce gelen çağrı kazanıyordu ve sonuç kodun sırasına bağlıydı.

**Skor** (`redwall/triage/scoring.py`): yüksek güvenli izli akış 30, orta güvenli izli akış 15 kanıt puanı alıyor.
Tipten gelen adaylar artık yüksek güvenli olduğu için 30 alıyor; orta güven yalnızca adla eşleşmede kalıyor.
Puan gerekçesi adla eşleşmeyi ayrıca yazıyor.

### Yol sink'lerinin gücü (A'dan değişmedi)

| Sink | D5 etki | PR-1 etki |
|---|---|---|
| `os.path.exists`, `lexists`, `isfile`, `isdir`, `getsize`, `os.stat`, `Path.exists/is_file/is_dir/stat` | 40 | 20 ("dosya varlığı bilgisi") |
| Açan, listeleyen, yazan, taşıyan ya da silen her şey (`open`, `os.remove`, `os.listdir`, `shutil.*`, `send_file` ...) | 40 | 40 |

`os.listdir` ve `glob` dosya adlarını sızdırdığı için bilinçli olarak listede değil. Bir yardımcı aynı parametreyi
önce varlık kontrolüne, sonra açmaya ya da silmeye veriyorsa (`if os.path.exists(p): os.remove(p)`) çağrı noktası
güçlü sink'i taşıyor. Sink gücü sınıflandırması ve testleri B'de değişmedi.

### Açıklama

`why_open` ve puan gerekçeleri iki çağrı türünü ayrı cümlelerle anlatıyor (İngilizce ve Türkçe):

> eng.py:… konumundaki çağrı, nesnenin çalışma anındaki sınıfına göre birden fazla tanıma gidebilir
> (method eng.Mssql/eng.Mysql.tables); akış, nesne o sınıftan olduğunda çalışan `Mssql.tables()` içinde
> raporlanıyor.
>
> relay.py:5 konumundaki çağrı `Worker.handle()` metoduna yalnızca metot adıyla eşlendi (any method named handle);
> nesnenin tipi bilinmiyor, yani çağrı bu metoda hiç gitmiyor olabilir. Bu yüzden bulgu orta güvenli ve hedefi
> bilinen bir akışın altında sıralanıyor.

## Testler

**Bütün test takımı:** 163 geçti, 1 atlandı. RedWall'un kendi taraması 0 bulgu.

**Mevcut 153 test yeniden çalıştırıldı.** B'nin motor değişikliğinden sonra 145'i değişmeden geçti. 8'i,
değiştirilmesi istenen davranışı kodladığı için güncellendi:

- D5'in `test_override_candidates_lower_the_confidence` testi, iki override adayı olduğu için orta güven
  bekliyordu. Bu, B'nin kaldırdığı kuralın kendisi. Test `test_override_candidates_are_runtime_targets` oldu ve
  yüksek güven bekliyor.
- A'nın 7 testi tipten gelen adaylarda orta güven ve 15 puan düşüş bekliyordu. B'nin değerlerine göre güncellendi.

**Yeni testler:** `tests/test_triage_confidence_sink.py` 21 testten 30 teste çıktı. `tests/test_summary_v2.py`'ye
adla eşleşme testi eklendi. Senaryo testleri küçük projeleri gerçek motorla tarayıp önceliklendiriyor:

| Senaryo | D5 | A | B |
|---|---|---|---|
| `open()` yardımcıda, kesin çağrı | yüksek 85 P1 | yüksek 85 P1 | yüksek 85 P1 |
| `os.remove()` / `os.listdir()` görünümde | yüksek 85 P1 | yüksek 85 P1 | yüksek 85 P1 |
| `requests.get()` görünümde | yüksek 83 P1 | yüksek 83 P1 | yüksek 83 P1 |
| `os.system()` ince sarmalayıcı, kesin çağrı | yüksek 95 P1 | yüksek 95 P1 | yüksek 95 P1 |
| `open()` override'da (tipten aday) | orta 85 P1 | orta 70 P2 | **yüksek 85 P1** |
| `requests.get()` override'da | orta 83 P1 | orta 68 P2 | **yüksek 83 P1** |
| SQL override içinde kuruluyor | orta 87 P1 | orta 72 P2 | **yüksek 87 P1** |
| `os.system()` override'da | orta 95 P1 | orta 80 P1 | **yüksek 95 P1** |
| SQL, fabrikanın döndürdüğü sınıflardan birinde | orta 87 P1 | orta 72 P2 | **yüksek 87 P1** |
| `open()` adla eşleşen metotta | orta 85 P1 | orta 70 P2 | orta 70 P2 |
| `requests.get()` adla eşleşen metotta | orta 83 P1 | orta 68 P2 | orta 68 P2 |
| SQL adla eşleşen metotta kuruluyor | orta 87 P1 | orta 72 P2 | orta 72 P2 |
| `os.system()` adla eşleşen metotta | orta 95 P1 | orta 80 P1 | orta 80 P1 |
| `os.path.exists()`, `os.path.isdir()`, `Path.is_file()`, `os.stat()` | yüksek 85 P1 | yüksek 65 P2 | yüksek 65 P2 |
| `os.path.exists()` override'da | orta 85 P1 | orta 50 P3 | yüksek 65 P2 |
| `os.path.exists()` adla eşleşen metotta | orta 85 P1 | orta 50 P3 | orta 50 P3 |

Diğer testler:

- Aynı `open()` akışı kesin hedefle, iki tipten adayla ve adla eşleşmeyle: ilk ikisi yüksek güven ve aynı skor,
  adla eşleşme 15 puan aşağıda.
- Zincir: görünüm → `relay()` (kesin) → `obj.handle()` (adla) → `os.system()`: orta 80 P1. Açıklama `relay.py:5`
  çağrısını anlatıyor, görünümdeki kesin çağrıyı değil. Aynı zincir bilinen tiple yüksek 95 P1.
- `relay()` parametreyi hem `obj.handle()`'a (adla) hem `Worker().handle()`'a (bilinen hedef) veriyor: yüksek
  95 P1. Önceki kodda orta 80'di.
- Tipten aday için açıklama güven cezası yazmıyor; adla eşleşme için yazıyor (en, tr).
- Yol sink'i, en güçlü sink ve metadata listesi testleri A'dan aynen duruyor.

**Önceki kodlara karşı:** bu iki test dosyasının 42 testinden D5 kodunda 26'sı, A kodunda 13'ü kalıyor. Hepsi
tablodaki D5 ve A değerleriyle kalıyor.

## Ölçümler

Ham sonuçlar: `benchmarks/results/faz3/dev-d6pr1.*`, `heldout-d6pr1.*`, `synthetic-d6pr1.*` (üç ağaç bir arada).

### Bilinen benchmark (dev seti, görülen), 17 vaka

D5, A ve B her seviyede aynı:

| Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|
| dosya | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| açık | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| tam satır (exact-line) | 12/5/1/6 | 0,92 / 0,71 / 0,80 |
| akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 |

### Held-out (görülmeyen), 13 vaka, mühür doğrulandı

D5, A ve B her seviyede aynı:

| Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|
| dosya | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| tam satır (exact-line) | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |

Yalnızca toplamlara bakıldı. 13 vakada bir vaka 7,7 puan ediyor.

### Sentetik çok dosyalı set (görülen), 14 puanlanan senaryo

Dört seviyenin hepsi aynı (tam satır 14/0/1/13, 0,93 / 1,00 / 0,97). Sentetik ağaçlardaki 22 bulgunun güveni,
skoru ve kademesi üç ağaçta da aynı: sette tipten aday ya da adla eşleşme üzerinden giden bir akış yok.

### OWASP BenchmarkPython ve mini benchmark

| | D5 | A | B |
|---|---|---|---|
| OWASP BenchmarkPython (1230 vaka) | +0,97 (TPR %100, FPR %3) | +0,97 | +0,97 |
| mini benchmark (20 vaka) | +1,00 | +1,00 | +1,00 |

### P1-P4 dağılımı ve bulgu sayısı

| Set | | P1 | P2 | P3 | P4 | Toplam |
|---|---|---|---|---|---|---|
| Dev, açık sürümler | D5 | 147 | 51 | 74 | 554 | 826 |
| | A | 86 | 102 | 84 | 554 | 826 |
| | **B** | **102** | **86** | **84** | **554** | **826** |
| Held-out, açık sürümler | D5 | 152 | 36 | 139 | 120 | 447 |
| | A | 73 | 102 | 152 | 120 | 447 |
| | **B** | **73** | **102** | **152** | **120** | **447** |

- **Gruplama öncesi ve sonrası bulgu sayısı:** PR-1 gruplama yapmıyor, iki sayı aynı. Dev 826 → 826 (düzeltilmiş
  sürümler 676 → 676), held-out 447 → 447 (düzeltilmiş 445 → 445). Gruplama PR-2'nin konusu.
- Dev, D5 → B: 43 bulgu P1 → P2, 2 bulgu P1 → P3, 8 bulgu P2 → P3. Yukarı çıkan bulgu yok. A → B: 16 bulgu
  P2 → P1 (Archery).
- Held-out, D5 → B: 70 bulgu P1 → P2, 9 bulgu P1 → P3, 4 bulgu P2 → P3. A ile birebir aynı; A → B arasında
  güveni ya da kademesi değişen bulgu yok.

### Süre ve bellek

| Ölçüm | D5 | A | B |
|---|---|---|---|
| pgAdmin, yalnızca Python motoru, 6 koşu (iki sırayla dönüşümlü) | 7,6 / 6,9 / 7,4 / 7,2 / 6,9 / 7,0 s, ort. 7,2 s | 8,6 / 7,7 / 8,3 / 7,9 / 7,9 / 7,8 s, ort. 8,0 s | 7,4 / 7,5 / 7,7 / 8,1 / 7,7 / 7,3 s, ort. 7,6 s |
| pgAdmin, bütün motorlar, 3 koşu | ort. 18,8 s | ort. 18,9 s | ort. 18,0 s |
| pgAdmin tepe bellek | 221 MB | 221 MB | 221 MB |
| Dev, açık sürümler toplam (proje başına ort.) | 23,3 s (2,9 s) | 23,2 s (2,9 s) | 24,7 s (3,1 s) |
| Held-out, açık sürümler toplam (proje başına ort.) | 45,8 s (3,5 s) | 41,3 s (3,2 s) | 40,7 s (3,1 s) |

Ölçümler arasında sıra tutarlı değil: B yalnızca Python motoruyla D5'ten 0,4 s yavaş, bütün motorlarla 0,8 s
hızlı; A, B'den az iş yaptığı halde daha yavaş çıkıyor. Farkları ölçüm gürültüsü olarak değerlendiriyorum.

## Önem seviyesi doğrulaması

### Dev GT bulguları

| Vaka | D5 | A | B |
|---|---|---|---|
| Gerapy clone / parse, pgAdmin binary path, Langflow validate | P1 95 | P1 95 | P1 95 |
| calibre-web kapak SSRF'i | P1 83, #26/45 | P1 83, #13/45 | P1 83, #13/45 |
| Open WebUI model upload | P1 85, #4/47 | P1 85, #3/47 | P1 85, #3/47 |
| Gerapy configure, Archery 103 ve 107 | P2 / P3 | aynı | aynı |
| Archery GHSL-2022-101 | orta, P1 87, #13/49 | orta, P2 72, #19/49 | **yüksek, P1 87, #8/49** |
| Archery GHSL-2022-102 | orta, P1 87, #11/49 | orta, P2 72, #17/49 | **yüksek, P1 87, #6/49** |
| Archery GHSL-2022-104 | orta, P1 87, #20/49 | orta, P2 72, #26/49 | **yüksek, P1 87, #16/49** |
| Archery GHSL-2022-105, 106, 108 (ortak sink) | orta, P1 87, #22/49 | orta, P2 72, #28/49 | **yüksek, P1 87, #18/49** |

- GT satırındaki 19 bulgunun her birinin kademesi ve skoru B'de D5 ile aynı. Bütün vakalar hâlâ tespit ediliyor.
- Archery bulgularının izi `request.POST`'tan motorun `query()`/`cursor.execute()`'una kadar gidiyor. Çağrılar
  `get_engine()` fabrikasının döndürdüğü motor sınıflarına aday olarak çözülüyor: tipten gelen aday, yani B'de
  yüksek güven. Sıraları D5'ten de iyi, çünkü aynı skordaki orta güvenli bulguların önüne geçiyorlar.

### Dev'de gerçek görünen diğer bulgular

| Bulgu | D5 | A | B |
|---|---|---|---|
| Archery `ChartDao` SQL | P1 87 | P1 87 | P1 87 |
| calibre-web yüklenen dosya adından geçici yola (`uploader.process` → `open()`) | P1 85 | P1 85 | P1 85 |
| Open WebUI model indirme (`open(file_path, "ab+")`, `os.remove(file_path)`) | P1 85 | P1 85 | P1 85 |
| pgAdmin oturum çerezinden dosya yoluna (`FileBackedSessionManager.exists(sid)`, CVE-2024-2044 bölgesi) | P1 85 | P3 50 | P3 50 |

pgAdmin'deki bulgu bir varlık kontrolü (`os.path.exists(fname)`) ve adla eşleşen bir çağrı üzerinden geliyor; iki
kural da uygulanıyor ve B bunu değiştirmiyor. O bölgedeki asıl tehlikeli satır (`pickle.load`) izlenemiyor ve
D5'te de P3'tü. Bu sorunu skorlama değil, oturum dosyasından `pickle.load`'a giden akışın izlenmesi çözer.

### Dev'de belirsiz çağrı üzerinden gelen bulgular (B)

| Tür | Sayı | Kademe | Ayrıntı |
|---|---|---|---|
| Tipten gelen aday | 18 | 18 P1 | Hepsi Archery: 16 SQL (7'si GT satırında, 9'u D6 raporunda "tasarım gereği" diye geçen SQL konsolu akışları), Mongo motorunda 1 komut ve 1 kod çalıştırma. D5'teki gibi P1. |
| Adla eşleşme | 10 | 8 P2, 2 P3 | pgAdmin 8 (BigAnimal SSRF 5, Azure SDK'nın `check_name_availability.execute()` metodu 1, psycopg3 `cur.execute(query, params)` 1, oturum bulgusu 1), Langflow 1, Ray 1. |

Ray bulgusunda (`open(self.get_log_file_path(job_id))`) adla eşleşen çağrı `self._log_client.get_logs(job_id)`.
`_log_client`'in tipi `__init__`'te atanıyor, ama çağrı çözücü örnek özniteliklerinin tipini çıkarmıyor; kurala göre
bu bir adla eşleşme ve bulgu orta güvenli (P2 70). İlk karar ölçümünde B'yi yalnızca skorda deneyip dev P1'i 103
bulmuştum; o deneme yalnızca bulgunun raporlandığı çağrıya bakıyordu. Motor zincirin tamamına bakınca bu bulgu
adla eşleşme çıktı ve P1 102 oldu.

### Held-out (yalnızca toplam)

| | D5 | A | B |
|---|---|---|---|
| Tespit edilen vakaların en iyi bulgusu | 2 P1, 1 P2, 1 P3 | 1 P1, 2 P2, 1 P3 | 1 P1, 2 P2, 1 P3 |
| Kademesi D5'e göre düşen vaka | | 1 (P1 → P2) | 1 (P1 → P2) |
| Güveni D5'e göre değişen bulgu | | 0 | 0 |
| Tipten aday üzerinden açıklanan bulgu | | | 0 |
| Adla eşleşme üzerinden açıklanan bulgu | | | 32 |
| Varlık ya da üst veri kontrolü olarak açıklanan bulgu | | 61 | 61 |

**B'nin held-out etkisi:** yok. Held-out'ta B'nin değiştirdiği türde (tipten aday) bir bulgu çıkmadı; bu yüzden
B, A'nın held-out'taki sonucunu ne iyileştirdi ne kötüleştirdi. **Held-out'ta önem seviyesi D5'e göre kötü:**
tespit edilen 4 gerçek açığın 1'i P1'den P2'ye iniyor. A → B'de değişmediği için neden tipten aday değil; adla
eşleşme ya da varlık kontrolü. Hangisi olduğuna bakmak held-out'u açmak demek, bakılmadı.

Held-out toplamları bitmiş kodla (`30144ff`) tek bir koşuda alındı. Güven ve açıklama sayıları aynı ağaçlar
üzerinde yalnızca toplam basan ayrı bir betikle sayıldı; proje, vaka, dosya ya da bulgu yazdırılmadı.

## P1'den çıkan dev bulguları (D5 → B)

| Neden | Sayı | Ayrıntı |
|---|---|---|
| Varlık ya da üst veri kontrolü | 35 (P2'ye) | 24'ünün aynı fonksiyonunda yolu açan, listeleyen ya da silen bir P1 bulgusu da var (calibre-web ve pyLoad dosya seçicisindeki `isfile/isdir/getsize` gibi). Kalanlar: pgAdmin `get_complete_file_path()` (4; dönen yol libpq'ya `passfile`/`sslkey` olarak gidiyor, motor bunu sink saymıyor), pgAdmin binary path ön kontrolü (aynı fonksiyondaki komut çalıştırma GT'si P1 95'te), Open WebUI model indirme çağrısı (yardımcının içindeki `open()`/`os.remove()` P1'de), Open WebUI `app.state.config` (2; D6 raporunda çerçeve nesnesi yanlış pozitifi), Archery'de yol sanılan `QuerySet.exists()` (2; yanlış pozitif) ve calibre-web'de bir varlık kontrolü. |
| Adla eşleşme | 8 (P2'ye) | pgAdmin BigAnimal SSRF (5; sunucu sabit, D6 raporunda yanlış pozitif), Azure SDK `execute()` (1), psycopg3 `execute()` (1), Ray (1). |
| İkisi birlikte | 2 (P3'e) | pgAdmin oturum bulgusu, Langflow yerel depolama. |

Tipten aday yüzünden P1'den çıkan bulgu yok.

## Sınırlar

- Held-out'ta 1 gerçek açık D5'e göre bir kademe aşağıda. B bunu düzeltmedi.
- Çağrı çözücü örnek özniteliklerinin tipini çıkarmıyor (`self._client = Client()`); bu çağrılar adla eşleşme
  sayılıyor ve orta güven alıyor (Ray örneği). Tip çıkarımını geliştirmek ayrı bir iş.
- Tipten gelen adaylar D4'ten beri alfabetik ilk 4 sınıfla sınırlı. Açık 5. ya da sonraki sınıftaysa görülmüyor.
- Archery'nin 9 SQL konsolu akışı D5'teki gibi P1'de. D6 raporunda tasarım gereği SQL çalıştıran akışlar diye
  geçiyorlar; P1 sayısını düşürmek için gizlenmediler. Bunların ele alınması skorlamanın değil, sonraki işlerin konusu.
- Held-out 13 vaka; tespit edilen 4 vakada bir vakalık değişim büyük görünür.
- D6 tasarımındaki gruplama (PR-2) henüz yok. P1 içindeki tekrarlar hâlâ ayrı satırlar.
