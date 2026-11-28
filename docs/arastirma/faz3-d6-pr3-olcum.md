# Faz 3 D6, PR-3: FastAPI rota parametrelerinin tipi (D6c)

"PR-2" main'deki kod (`83d5fb3`, PR #8), "PR-3" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** FastAPI rota parametresi artık yalnızca metin taşıyabiliyorsa kirli sayılıyor.
  - `int`, `UUID`, `datetime`, `Literal`, `Enum` tipli parametreler (ve bunların `Optional`, liste ve `Annotated`
    hâlleri) FastAPI tarafından görünümden önce çevriliyor; temiz.
  - `Request` nesnesinde yalnızca istemcinin alanları (sorgu, başlık, çerez, gövde) girdi. `request.app`,
    `request.state` sunucunun.
  - `Depends(...)` parametresi bağımlılığın döndürdüğü değer (oturum, giriş yapmış kullanıcı). Bu kural tip takma
    adının arkasında da (`CurrentUser = Annotated[User, Depends(...)]`, başka modülde tanımlı olsa da) uygulanıyor.
  - `str`, gövde modeli, `UploadFile` ve tipsiz parametreler önceki gibi girdi. Flask ve Django tip ipucunu
    uygulamadığı için orada değişiklik yok.
- **Sentetik:** tam satırda FP 1 → 0, precision 0,93 → 1,00 (s13'ün güvenli ikizi artık temiz). Dosya ve açık
  düzeyinde FP 3 → 2.
- **Dev:** vaka metrikleri aynı. 2 yanlış pozitif kalktı (biri P1 SSRF). Bir FastAPI bağımlılığı artık tipiyle
  çözüldüğü için 2 yeni orta güvenli, P3 varlık kontrolü bulgusu geldi. GT bulgularının kademeleri aynı.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; 447 → 446 bulgu (bir P2 eksik). **Held-out'ta kötüleşme
  yok.**
- **Süre:** pgAdmin 7,3 → 7,5 s, Langflow 3,6 → 3,5 s (gürültü düzeyinde); bellek aynı.
- Benchmark'a ya da projeye özel kural yok; kural çerçeve davranışından (FastAPI'nin tip doğrulaması) geliyor.
  Held-out kod bittikten sonra bir kez ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

### Neden yalnızca FastAPI

FastAPI her parametreyi tipine göre doğruluyor ve çeviriyor; çevrilemeyen istek 422 alıyor ve görünüm hiç
çalışmıyor. `item_id: int` olan bir parametre bu yüzden `"1 OR 1=1"` taşıyamıyor. Flask'ta `def view(v: int)` bir
ipucu: `/x/<v>` rotası yine metin geçiriyor. Bu yüzden kural yalnızca `fastapi` içe aktaran modüllerdeki
rotalara uygulanıyor; Flask'ın kendi dönüştürücüleri (`<int:v>`) önceden olduğu gibi temiz.

### Parametre türleri

| Parametre | Önce | Şimdi |
|---|---|---|
| `v: int`, `Optional[int]`, `int \| None`, `Annotated[int, Query(gt=0)]`, `List[int]` | girdi | temiz |
| `uuid.UUID`, `datetime`, `Decimal`, pydantic'in sayı ve UUID tipleri, `conint(...)` | girdi | temiz |
| `Literal["asc", "desc"]`, projedeki bir `Enum` alt sınıfı | girdi | temiz |
| `request: Request` (ya da `WebSocket`) | bütünüyle girdi | yalnızca `query_params`, `path_params`, `headers`, `cookies`, `json()`, `form()`, `body()`, `stream()` girdi |
| `Response`, `BackgroundTasks`, `SecurityScopes` | girdi | sunucunun nesnesi |
| `x = Depends(f)`, `Annotated[T, Depends(f)]`, bunu taşıyan tip takma adı | girdi | bağımlılığın sonucu (tipi biliniyorsa o sınıfın örneği) |
| `str`, `Optional[str]`, `List[str]`, gövde modeli, `UploadFile`, tipsiz | girdi | girdi |

`Request` nesnesinin alanları parametrenin adından bağımsız: `req: Request` için `req.headers` de girdi ve iz
"`request.headers` üzerinden giren kullanıcı girdisi" diye yazıyor.

### Bilinen sınır

`Depends(...)` her zaman "bağımlılığın sonucu" sayılıyor. Bağımlılık doğrudan bir sorgu parametresini döndürüyorsa
(`def ortak(q: str): return q` kalıbı) o değer artık girdi sayılmıyor. Bağımlılık fonksiyonunu ayrıca özetlemek
sonraki bir adım. Dev'de bu kalıptan kaybolan GT yok.

## Testler

- Bütün takım: 201 geçti, 1 atlandı. Mevcut 185 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_fastapi_params.py`, 16 test: 14 senaryo (6'sı "artık bulgu yok", 8'i "bulgu kalıyor"), izde
  alan adı ve `Depends` sınıfının korunması.
- PR-2 koduna karşı: "artık bulgu yok" senaryolarının 6'sı ve 2 ek test kalıyor, "bulgu kalıyor" senaryolarının
  8'i geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-2 TP/FN/FP/TN | PR-2 P / R / F1 | PR-3 TP/FN/FP/TN | PR-3 P / R / F1 |
|---|---|---|---|---|---|
| Dev (17) | dosya | 15/2/1/6 | 0,94 / 0,88 / 0,91 | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| Dev | açık | 15/2/1/6 | 0,94 / 0,88 / 0,91 | 15/2/1/6 | 0,94 / 0,88 / 0,91 |
| Dev | tam satır | 12/5/1/6 | 0,92 / 0,71 / 0,80 | 12/5/1/6 | 0,92 / 0,71 / 0,80 |
| Dev | akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 | 8/9/1/6 | 0,89 / 0,47 / 0,61 |
| Held-out (13, mühür doğrulandı) | dosya | 5/8/5/8 | 0,50 / 0,38 / 0,43 | 5/8/5/8 | 0,50 / 0,38 / 0,43 |
| Held-out | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | dosya | 14/0/3/11 | 0,82 / 1,00 / 0,90 | 14/0/2/12 | 0,88 / 1,00 / 0,93 |
| Sentetik | tam satır | 14/0/1/13 | 0,93 / 1,00 / 0,97 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 13/1/1/13 | 0,93 / 0,93 / 0,93 | 13/1/0/14 | 1,00 / 0,93 / 0,96 |

OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-2 | PR-3 |
|---|---|---|
| Dev, açık sürümler: bulgu | 826 | 826 |
| Dev: P1 / P2 / P3 / P4 | 102 / 86 / 84 / 554 | 101 / 85 / 86 / 554 |
| Dev: gruplama sonrası kalem (grup) | 808 (14) | 807 (15) |
| Dev, düzeltilmiş sürümler: bulgu | 676 | 678 |
| Held-out, açık sürümler: bulgu | 447 | 446 |
| Held-out: P1 / P2 / P3 / P4 | 73 / 102 / 152 / 120 | 73 / 101 / 152 / 120 |
| Held-out: gruplama sonrası kalem (grup) | 431 (11) | 430 (11) |
| Held-out, düzeltilmiş sürümler: bulgu | 445 | 444 |
| Sentetik, açık ikizler: bulgu (yalnızca `python-ast`) | 18 | 18 |

### Dev'de değişen bulgular (hepsi elle incelendi)

| Bulgu | Değişim | Değerlendirme |
|---|---|---|
| Open WebUI `utils/webhook.py`, SSRF, P1 | kalktı | `request.app.state.config.WEBHOOK_URL` yöneticinin ayarı, saldırganın değil. D6 analizinde yanlış pozitif olarak işaretlenmişti. |
| Open WebUI `main.py` OAuth geri dönüşü, açık yönlendirme, P2 | kalktı | Hedef `request.base_url`, yani sunucunun kendi adresi (Host başlığından). Kurbanın tarayıcısı başka bir Host gönderemediği için klasik açık yönlendirme değil. |
| Langflow `services/storage/local.py` `.exists()` ve `.stat()`, orta güven, P3 (açık ve düzeltilmiş sürümde) | yeni | `storage_service=Depends(get_storage_service)` artık "kullanıcı girdisi" değil, bu yüzden `storage_service.get_file_size(...)` metot adıyla çözülebildi. Yüklenen dosyanın uzantısı (`filename.split(".")[-1]`) dosya yoluna gidiyor. Akış gerçek ama uzantı nokta içeremediği için `..` oluşamıyor; etkisi düşük, kademesi de buna uygun. |

Dev'deki 19 GT bulgusunun hepsi aynı skor, kademe ve sırada. 17 vakanın 17'sinde en iyi bulgunun kademesi aynı.

### Held-out (yalnızca toplam)

Vaka metrikleri aynı. Tespit edilen vakaların en iyi bulgusu ikisinde de 1 P1, 2 P2, 1 P3; 13 vakanın 13'ünde
kademe aynı. Toplamda bir P2 bulgusu eksildi. Hangi bulgu olduğuna bakılmadı.

### Süre ve bellek

3'er koşu, sırayla:

| Hedef | PR-2 | PR-3 | Tepe bellek |
|---|---|---|---|
| pgAdmin (`--engine python-ast`) | 7,3 s | 7,5 s | 222 MB, aynı |
| Langflow (FastAPI) | 3,6 s | 3,5 s | 119 MB, aynı |

## Değerlendirme

Bu PR küçük ve hedefli: FastAPI'nin zaten garanti ettiği şeyi motor da biliyor. Ölçülebilir kazanç sentetik
sette (tam satır precision 1,00) ve dev'deki iki yanlış pozitifte. Vaka düzeyinde dev ve held-out metrikleri
değişmedi; held-out'taki kaçan vakaların bu kuralın ulaştığı yerde olmadığı anlaşılıyor (hangileri olduğuna
bakılmadı).
