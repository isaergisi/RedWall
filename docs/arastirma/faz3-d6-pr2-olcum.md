# Faz 3 D6, PR-2: aynı akışın birden çok sink'ini gruplama

"PR-1" main'e birleşen revize PR-1'in kodu (`30144ff`, PR #7), "PR-2" bu dalın kod commit'i (`dbc7ad7`). İki
ağaç aynı koşuda ölçüldü. Ölçüm, dal main'e taşınmadan önce aynı içerikli `7c61b0c` üzerinde alındı; taşınırken
yalnızca commit kimliği değişti.

## Kısa sonuç

- **Gruplama hiçbir bulguyu değiştirmiyor.** Bulguların puanı, önceliği, sırası, güveni ve durumu aynı; hiçbir
  bulgu silinmiyor ya da gizlenmiyor. Bu yüzden precision, recall, F1, TP/FP/FN, tam satır doğruluğu ve bulguların
  P1-P4 dağılımı dev'de, held-out'ta, sentetik sette, OWASP'ta ve mini benchmark'ta PR-1 ile aynı.
- **Yeni olan bağlantı ve sayım.** Aynı değer aynı yoldan bir fonksiyondaki birden çok sink'e ulaşıyorsa bulgular
  birbirine bağlanıyor. Rapor ayrıca her grubu bir kez sayan "incelenecek kalem" sayısını veriyor.
- **Dev:** 826 bulgu → 808 kalem (14 grup, 32 bulgu). P1'de 102 bulgu, 93 kalem. Düzeltilmiş sürümler 676 → 669.
- **Held-out:** 447 bulgu → 431 kalem (11 grup, 27 bulgu). P1'de 73 bulgu, 67 kalem. Vaka metrikleri ve GT
  kademeleri PR-1 ile aynı; **PR-2 held-out'ta bir kötüleşmeye yol açmıyor.** D5'e göre süren 1 vakalık kademe
  düşüşü PR-1'den geliyor ve PR-2 onu değiştirmiyor.
- **Gerçek açıklar:** dev'deki 19 GT bulgusunun hiçbiri bir grupta değil ve hepsi aynı skor, kademe ve sırada.
- **Süre ve bellek:** pgAdmin'de 6 koşunun ortalaması PR-1 7,3 s, PR-2 7,3 s; tepe bellek ikisinde de 222 MB.
- **D6 tasarımındaki gruplama uygulanmadı.** Tasarım "aynı kaynak ya da aynı çağrı noktası + aynı kural" ile
  gruplayıp üyeleri P3'e indirmeyi öneriyordu. Dev'de bu anahtar Archery'de ClickHouse ve MSSQL motorlarındaki
  farklı sink'leri aynı gruba koyuyor; grubun başı GT olmayan ClickHouse bulgusu olduğu için GHSL-2022-105, 106
  ve 108'in GT bulguları P3'e inerdi. Bu, farklı açıkları sayıyı azaltmak için birleştirmek olurdu. Anahtar
  daraltıldı ve üyelerin önceliği değiştirilmedi (aşağıda).
- Benchmark'a ya da projeye özel kural yok. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca toplamlara
  bakıldı. Held-out'taki 6 kayıp bulguya bakılmadı.

## Ne değişti

### Gruplama kuralı (`redwall/triage/grouping.py`)

İki açık bulgu yalnızca şunların hepsi aynıysa aynı gruba giriyor:

- kural, etki sınıfı (PR-1'in "veri", "dosya varlığı bilgisi" ... sınıfları) ve güven;
- sink'in bulunduğu dosya ve fonksiyon;
- sink'e kadar iz: aynı kaynak, aynı adımlar, aynı çağrılar. Yani aynı değer aynı yolu izliyor.

Örnek: bir istek parametresinden kurulan `path` aynı görünümde `open(path, "wb")`, `open(path, "rb")` ve
`os.remove(path)`'e gidiyorsa üç bulgu bir grup oluyor.

**Hiçbir zaman gruplanmayanlar:**

| Durum | Neden |
|---|---|
| Farklı kural (aynı değer hem komuta hem dosyaya) | Farklı açık türü |
| Farklı etki sınıfı (`os.path.exists(path)` ve `open(path)`) | Farklı güvenlik etkisi |
| Farklı güven (adla eşleşen çağrı ve hedefi bilinen çağrı) | Biri belirsiz |
| Aynı kaynaktan farklı fonksiyonlardaki sink'ler (Archery'nin motor sınıfları) | Her biri ayrı düzeltme gerektiren ayrı kod |
| Aynı fonksiyonda farklı değerler (`use [db]` ve `execute(sql)`) | Farklı enjeksiyon noktaları |
| Aynı alandan türetilen iki ayrı değer | İzler farklı; temkinli davranılıyor |
| Bir sarmalayıcının iki ayrı çağrısı | Farklı çağrılar, farklı değerler |
| İzi olmayan bulgular, satır içinde susturulanlar | Akış bilgisi yok ya da ayrı listede |
| Motorun uzunluk sınırındaki (24 adım) izler | Ortası kısaltılmış olabilir; iki farklı akış aynı görünebilir |

### Öncelik ve sıra değişmiyor

Grubun başı en iyi sıradaki bulgu. Diğerleri ona bağlanıyor, ama her bulgu kendi puanı, önceliği ve sırasıyla
listede kalıyor. Bir grubun üyelerinin kural, etki, güven, kaynak ve dosyası aynı olduğu için skorları da aynı.

### Raporlama

- `Triage.group` grubun başının parmak izini, `Triage.related` diğer üyeleri tutuyor. JSON'da ve SARIF'te
  (`properties.group`, `properties.related`) yalnızca gruplu bulgularda görünüyor; grupsuz bulguların çıktısı
  aynı.
- `why_open` diğer sink'leri yazıyor (en, tr):

  > Aynı girdi aynı yoldan bu fonksiyondaki 2 sink'e daha ulaşıyor: 13. satırdaki `open()`, 15. satırdaki
  > `os.remove()`. Her biri kendi önceliğiyle listeleniyor; bir sink'i düzeltmek diğerlerini düzeltmez, değeri
  > sink'lere ulaşmadan doğrulamak hepsini kapatır.
  >
  > 11\. satırdaki bulguyla (`open()`) aynı akış: aynı girdi aynı yoldan bu fonksiyondaki birden çok sink'e
  > ulaşıyor. Her biri kendi önceliğiyle listeleniyor.

- JSON özetinde `grouping`: bulgu sayısı, kalem sayısı, grup sayısı, gruplu bulgu sayısı ve kalemlerin önceliğe
  göre dağılımı. Metin ve Markdown raporu bunu bir cümleyle yazıyor. Gerçek dünya benchmark'ı kalem sayısını
  toplam satırına ekliyor.

## Testler

**Bütün test takımı:** 185 geçti, 1 atlandı. Mevcut 163 testin hepsi değişmeden geçiyor; hiçbir test
güncellenmedi. RedWall'un kendi taraması 0 bulgu.

**Yeni dosya `tests/test_triage_grouping.py`, 22 test.** Senaryolar küçük projeleri gerçek motorla tarayıp
önceliklendiriyor; her senaryoda en az iki izli bulgu var.

| Senaryo | PR-1 | PR-2 |
|---|---|---|
| Bir değer görünümde `open('wb')`, `open('rb')` ve `os.remove()`'a gidiyor | 3 ayrı bulgu | 3 bulgu, 1 grup |
| Bir değer yardımcının içinde `open()` ve `os.remove()`'a gidiyor | 2 ayrı bulgu | 2 bulgu, 1 grup |
| Aynı yol için varlık kontrolü ve açma | 2 ayrı bulgu | 2 ayrı bulgu |
| Aynı fonksiyonda iki farklı istek alanı | 2 ayrı bulgu | 2 ayrı bulgu |
| Aynı alandan türetilen iki değer | 2 ayrı bulgu | 2 ayrı bulgu |
| Bir değer iki farklı yardımcıya | 2 ayrı bulgu | 2 ayrı bulgu |
| Bir değer komuta ve dosyaya (farklı kural) | 2 ayrı bulgu | 2 ayrı bulgu |
| Bir sarmalayıcının iki çağrısı | 2 ayrı bulgu | 2 ayrı bulgu |

Diğer testler:

- Her senaryoda gruplama açık ve kapalıyken her bulgunun puanı, önceliği, sırası ve durumu aynı.
- Üyeler başı ve birbirini gösteriyor; grup içindeki skorlar aynı.
- Özet her grubu bir kez sayıyor, bulguların P1 sayısı değişmiyor.
- Gerekçe metinleri (en, tr), JSON, SARIF, metin ve Markdown raporu.
- Grup anahtarı: farklı güven ayrı anahtar; izi olmayan ve uzunluk sınırındaki bulgu gruplanmıyor.

**PR-1 koduna karşı:** grup bekleyen 2 senaryo "PR-1 gave {}" ile kalıyor, gruplanmaması gereken 6 senaryo
geçiyor. Kalan 14 test yeni alanları ve modülü kullandığı için PR-1'de çalışamıyor.

## Ölçümler

Ham sonuçlar: `benchmarks/results/faz3/dev-d6pr2.*`, `heldout-d6pr2.*`, `synthetic-d6pr2.*`.

### Bilinen benchmark (dev seti, görülen), 17 vaka

PR-1 ve PR-2 her seviyede aynı:

| Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|
| dosya | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| açık | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| tam satır (exact-line) | 12/5/1/6 | 0,92 / 0,71 / 0,80 |
| akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 |

### Held-out (görülmeyen), 13 vaka, mühür doğrulandı

PR-1 ve PR-2 her seviyede aynı:

| Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|
| dosya | 5/8/5/8 | 0,50 / 0,39 / 0,43 |
| açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| tam satır (exact-line) | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |

### Sentetik set, OWASP ve mini

- Sentetik (14 senaryo): dört seviye aynı (tam satır 14/0/1/13, 0,93 / 1,00 / 0,97). 22 bulgunun puanı, önceliği
  ve sırası aynı; grup yok (22 bulgu, 22 kalem).
- OWASP BenchmarkPython (1230 vaka): +0,97 (TPR %100, FPR %3), ikisinde de.
- mini benchmark (20 vaka): +1,00, ikisinde de.

### P1-P4 dağılımı ve gruplama öncesi/sonrası sayı

| Set | | P1 | P2 | P3 | P4 | Toplam |
|---|---|---|---|---|---|---|
| Dev, açık sürümler | Bulgular (PR-1 ve PR-2 aynı) | 102 | 86 | 84 | 554 | 826 |
| | Kalemler (PR-2, her grup bir kez) | 93 | 81 | 80 | 554 | 808 |
| Held-out, açık sürümler | Bulgular (PR-1 ve PR-2 aynı) | 73 | 102 | 152 | 120 | 447 |
| | Kalemler (PR-2, her grup bir kez) | 67 | 95 | 149 | 120 | 431 |

| | Gruplama öncesi (bulgu) | Gruplama sonrası (kalem) | Grup | Gruplu bulgu |
|---|---|---|---|---|
| Dev, açık sürümler | 826 | 808 | 14 | 32 |
| Dev, düzeltilmiş sürümler | 676 | 669 | | |
| Held-out, açık sürümler | 447 | 431 | 11 | 27 |
| Sentetik | 22 | 22 | 0 | 0 |

### Süre ve bellek

| Ölçüm | PR-1 | PR-2 |
|---|---|---|
| pgAdmin, yalnızca Python motoru, 6 koşu (iki sırayla dönüşümlü) | 7,3 / 7,1 / 7,1 / 7,4 / 7,5 / 7,4 s, ort. 7,3 s | 7,7 / 7,5 / 6,6 / 7,7 / 7,2 / 7,0 s, ort. 7,3 s |
| pgAdmin tepe bellek | 222 MB | 222 MB |
| Dev, açık sürümler toplam | 22 s | 22 s |
| Held-out, açık sürümler toplam (proje başına ort.) | 42,0 s (3,2 s) | 40,5 s (3,1 s) |

## Önem seviyesi doğrulaması

- **Dev, bulgu bulgu:** 826 bulgunun her birinin puanı, önceliği, sırası, güveni ve durumu PR-1 ile aynı.
- **Dev GT:** 17 vakanın satırları birebir aynı; 19 GT bulgusunun hiçbiri bir grupta değil.
- **Held-out:** tespit edilen vakaların en iyi bulgusu ikisinde de 1 P1, 2 P2, 1 P3; 13 vakanın 13'ünde kademe
  aynı. Bulguların P1-P4 dağılımı aynı. Held-out'ta bulgu bulgu karşılaştırma yapılmadı; testler gruplamanın
  hiçbir bulgunun önceliğini değiştirmediğini her senaryoda doğruluyor.

## Dev'deki 14 grup (elle bakıldı)

| Proje | Grup | Bulgular |
|---|---|---|
| Open WebUI | Model yükleme, model indirme ve dosya yükleme görünümleri | 3 grup, 7 bulgu: aynı `file_path` için `open(... "wb"/"ab+"/"rb")` ve `os.remove()` |
| Archery | Veri sözlüğü dışa aktarma ve `views.py` dosya indirme | 2 grup, 4 bulgu: aynı dosya adı önce yazılıyor, sonra `FileResponse(open(...))` ile okunuyor |
| calibre-web | `admin.py` dosya seçici, `server.py` betik yolu, `editbooks.py` yanıtları | 3 grup, 7 bulgu: aynı yolda `isfile`/`getsize` ve `exists`/`isfile` (varlık bilgisi), aynı `ret` değerinin iki dönüşü (XSS) |
| pyLoad | Dosya seçici, betik yolu, `next` yönlendirmesi | 3 grup, 7 bulgu: calibre-web'deki kalıbın aynısı ve aynı `next` değeriyle iki `redirect()` |
| pgAdmin | Sorgu aracının dosya okuması | 1 grup, 2 bulgu: aynı `file` için iki `codecs.open()` (kodlama denemesi) |
| Langflow | `validate.py` kod derleme | 1 grup, 3 bulgu: aynı ayrıştırılmış koddan üç `compile()` |
| Ray | Durum API'si yanıtı | 1 grup, 2 bulgu: aynı `response` değerinin iki dönüşü (XSS) |

Hepsinde tek bir değer aynı yoldan aynı türde birkaç sink'e gidiyor; düzeltme o değerin doğrulanması. Varlık
kontrolleri (P2/P3) açma ve silme gruplarından ayrı kaldı.

## Değerlendirilen ama uygulanmayan seçenekler (yalnızca dev)

| Seçenek | Dev'de sonuç | Neden uygulanmadı |
|---|---|---|
| D6 tasarımı: aynı kaynak + aynı kural, üyeler P3'e | P1 kalem 65; 4 GT bulgusu grubun başı değil | Archery'de ClickHouse ve MSSQL motorlarındaki farklı sink'ler aynı grupta. Baş GT olmayan ClickHouse bulgusu; GHSL-2022-105, 106, 108'in GT bulguları P3'e inerdi. Farklı açıkların birleştirilmesi. |
| Aynı çağrı noktası + aynı kural | P1 kalem 81; 2 GT bulgusu grubun başı değil, 3 grupta farklı etki sınıfları karışıyor | Varlık kontrolü ile açma aynı grupta; farklı etki. |
| Bu PR'ın gruplarında üyeleri P3'e indirmek | P1 bulgu 102 → 93; dev'de GT etkilenmiyor | Bir sink'i satırında düzelten geliştirici diğerlerini açık bırakır; P3'teki üye gözden kaçabilir. Aynı bilgi "P1 kalem" sayısında, hiçbir bulguyu aşağı çekmeden veriliyor. |

## Sınırlar

- Gruplar küçük: dev'de 14, held-out'ta 11. D6 kök neden raporundaki büyük çoğalma kaynakları (aynı kaynaktan
  farklı fonksiyonlardaki sink'ler, aynı çağrı noktasından farklı değerler) bilinçli olarak gruplanmıyor; bunlar
  farklı açıklar olabilir. Bu çoğalmanın asıl çaresi D6c ve D6d'deki kaynak ve bilinmeyen çağrı düzeltmeleri.
- Aynı alandan türetilen iki ayrı değer, kaynakta tek bir düzeltme ikisini de kapatsa bile gruplanmıyor.
- Grubun başı en iyi sıradaki bulgu; LLM katmanı sırayı sonradan değiştirirse grup aynı kalıyor ama baş en üstte
  olmayabilir.
- Satır içinde susturulan bulgular gruplanmıyor.
