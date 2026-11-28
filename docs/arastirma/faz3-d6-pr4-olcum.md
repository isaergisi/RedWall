# Faz 3 D6, PR-4: gRPC servicer girdisi ve asyncio alt süreç sink'leri

"PR-3" main'deki kod (`a7ba5dd`, PR #9), "PR-4" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:**
  - **gRPC servicer metotları giriş noktası.** Üretilmiş bir `...Servicer` tabanından türeyen sınıfın
    `(self, request, context)` imzalı metodunu gRPC sunucusu ağdan gelen mesajla çağırıyor. `request` (akışlı
    çağrılarda `request_iterator`) artık kullanıcı girdisi.
  - **asyncio alt süreçleri sink.** `asyncio.create_subprocess_shell(cmd)` komutu kabukta çalıştırıyor; `os.system`
    gibi değerlendiriliyor. `asyncio.create_subprocess_exec(program, *args)` kabuksuz: yalnızca kabuğu `-c` ile
    başlatıp kullanıcı girdisini komut yapıyorsa ya da programı kullanıcı seçiyorsa bulgu (`subprocess` listesi
    gibi; `*cmd` açılıyor).
- **Dev:** açık düzeyinde recall 0,88 → **0,94**, F1 0,91 → **0,94**; tam satırda recall 0,71 → **0,77**, F1
  0,80 → **0,84**. Ray CVE-2023-6019 artık yakalanıyor (yüksek güven, P1, #2/31) ve düzeltilmiş sürümde temiz.
  Precision aynı (0,94).
- **Sentetik:** akış düzeyi 13/1/0/14 → **14/0/0/14**; dört seviyenin tam satır ve akış metrikleri 1,00.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; bulgu sayısı aynı (446). **5 bulgu P3'ten P1'e çıktı**
  (aşağıda). Vaka düzeyinde kötüleşme yok.
- **Süre:** pgAdmin 8,1 → 7,9 s, Ray dashboard 1,2 → 1,3 s (gürültü düzeyinde); bellek aynı.
- Benchmark'a ya da projeye özel kural yok: kurallar gRPC'nin üretilmiş kod sözleşmesinden ve asyncio'nun
  belgelenmiş davranışından geliyor. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca toplamlara bakıldı.
  6 kayıp bulguya bakılmadı.

## Ne değişti

### gRPC servicer

`grpcio-tools` her servis için `XServicer` adlı bir taban sınıf üretiyor; uygulama bu sınıftan türetip metotları
`(self, request, context)` imzasıyla yazıyor ve sunucuya `add_XServicer_to_server(...)` ile kaydediyor. Kural:

- Sınıfın kendisi ya da projedeki bir atası, adı `Servicer` ile biten (ama yalnızca `Servicer` olmayan) bir
  tabandan türüyor.
- Metodun tam üç konumsal parametresi var ve üçüncüsünün adı `context`.
- Bu durumda ikinci parametre girdi. İz "gRPC isteği `request` üzerinden giren kullanıcı girdisi" diye başlıyor
  ve triage bunu ağdan gelen veri sayıyor (+15 maruziyet).

Servicer'ın başka imzalı yardımcı metotları ve servicer olmayan sınıflardaki `(self, request, context)`
metotları değişmiyor.

**Bilinen sınır:** Protobuf mesajının alan tipleri (`int64`, `bool`) `.proto` dosyasında; motor bunları görmüyor ve
her alanı metin sayıyor. Dev'de Ray'in `trace_dump` bulgusu buna bir örnek: `pid` alanı protobuf'ta tam sayı,
yani gerçekte enjeksiyon taşıyamaz. Bulgu yüksek güvenli P1 olarak raporlanıyor.

### asyncio alt süreçleri

| Çağrı | Davranış |
|---|---|
| `asyncio.create_subprocess_shell(cmd)` | `os.system(cmd)` ile aynı kural |
| `asyncio.create_subprocess_exec("sh", "-c", cmd)`, `create_subprocess_exec(*["bash", "-c", cmd])` | `cmd` girdi ise bulgu |
| `asyncio.create_subprocess_exec(cmd, "--version")` | program girdiden geliyorsa bulgu |
| `asyncio.create_subprocess_exec("convert", "--", girdi)` | bulgu yok (kabuk yok, program sabit) |

Dönen `Process` nesnesi komutun kirini taşımıyor.

## Testler

- Bütün takım: 213 geçti, 1 atlandı. Mevcut 201 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_grpc_asyncio.py`, 12 test: 10 senaryo (7'si "artık bulgu var", 3'ü "hiçbir zaman bulgu yok"),
  gRPC kaynağının uzak maruziyet sayılması ve `Process` nesnesinin kirsiz olması.
- PR-3 koduna karşı: "artık bulgu var" senaryolarının 7'si ve 2 ek test kalıyor, "hiçbir zaman" senaryolarının 3'ü
  geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-3 TP/FN/FP/TN | PR-3 P / R / F1 | PR-4 TP/FN/FP/TN | PR-4 P / R / F1 |
|---|---|---|---|---|---|
| Dev (17) | dosya | 15/2/1/6 | 0,94 / 0,88 / 0,91 | 16/1/1/6 | 0,94 / 0,94 / 0,94 |
| Dev | açık | 15/2/1/6 | 0,94 / 0,88 / 0,91 | 16/1/1/6 | 0,94 / 0,94 / 0,94 |
| Dev | tam satır | 12/5/1/6 | 0,92 / 0,71 / 0,80 | 13/4/1/6 | 0,93 / 0,77 / 0,84 |
| Dev | akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 | 8/9/1/6 | 0,89 / 0,47 / 0,61 |
| Held-out (13, mühür doğrulandı) | dosya | 5/8/5/8 | 0,50 / 0,38 / 0,43 | 5/8/5/8 | 0,50 / 0,38 / 0,43 |
| Held-out | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 13/1/0/14 | 1,00 / 0,93 / 0,96 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Ray vakası akış düzeyinde hâlâ sayılmıyor: danışma kaydının kaynağı panelin HTTP işleyicisi
(`reporter_head.py`), oradan değer gRPC ile başka bir sürece (ajana) gidiyor. Motor süreçler arası çağrıyı
izlemiyor; ajan tarafında gRPC isteğini kaynak olarak buluyor. OWASP +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-3 | PR-4 |
|---|---|---|
| Dev, açık sürümler: bulgu | 826 | 828 |
| Dev: P1 / P2 / P3 / P4 | 101 / 85 / 86 / 554 | 103 / 85 / 86 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem) | 807 (92) | 809 (94) |
| Dev, düzeltilmiş sürümler: bulgu | 678 | 678 |
| Held-out, açık sürümler: bulgu | 446 | 446 |
| Held-out: P1 / P2 / P3 / P4 | 73 / 101 / 152 / 120 | 78 / 101 / 147 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem) | 430 (67) | 430 (72) |
| Held-out, düzeltilmiş sürümler: bulgu | 444 | 444 |

### Dev'de değişen bulgular (elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| Ray `profile_manager.py:104`, `cpu_profile` içinde `create_subprocess_shell`, yüksek güven, P1 | **GT** (CVE-2023-6019). gRPC isteğinden gelen alanlar f-string komuta giriyor. Düzeltilmiş sürüm `create_subprocess_exec` ile liste kullanıyor ve bulgu orada yok. |
| Ray `profile_manager.py:74`, `trace_dump` içinde `create_subprocess_shell`, yüksek güven, P1 | Akış gerçek ama değer protobuf'ta tam sayı olan `pid`; büyük olasılıkla yanlış pozitif (bilinen sınır). |

Dev'deki diğer bütün bulgular aynı. GT bulgularının kademeleri aynı; Ray'in GT'si kaçırılan bir vakadan P1'e
geçti.

### Held-out (yalnızca toplam)

- Vaka metrikleri aynı; tespit edilen vakaların en iyi bulgusu ikisinde de 1 P1, 2 P2, 1 P3; 13 vakanın 13'ünde
  kademe aynı.
- Bulgu sayısı aynı (446) ama **5 bulgu P3'ten P1'e çıktı**. Yeni sink bulgu sayısını artırırdı; sayı aynı
  olduğuna göre bunlar önceden de raporlanan bulgular. En olası açıklama, kaynağı bilinmediği için düşük
  kademede olan bulguların artık bir gRPC isteğine kadar izlenmesi. Held-out protokolü gereği bu bulguların
  hangileri olduğuna ve gerçek olup olmadıklarına bakılmadı. Dev'deki karşılığı 1 gerçek, 1 büyük olasılıkla
  yanlış pozitif P1.

### Süre ve bellek

3'er koşu, sırayla:

| Hedef | PR-3 | PR-4 | Tepe bellek |
|---|---|---|---|
| pgAdmin (`--engine python-ast`) | 8,1 s | 7,9 s | 222 MB, aynı |
| Ray dashboard | 1,2 s | 1,3 s | 54 MB, aynı |

## Değerlendirme

Dev'de bir kaçırılan vaka (Ray) bulundu ve düzeltilmiş sürümde temiz kaldı; precision değişmedi. Sentetik sette
gRPC senaryosunun akışı da artık tam. Held-out'ta vaka metrikleri değişmedi; 5 bulgunun P1'e çıkması izlenmesi
gereken tek yan etki. Protobuf alan tiplerini modellemek bu bulguların bir kısmını ayıklayabilir.
