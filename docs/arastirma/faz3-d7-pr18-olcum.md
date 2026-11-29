# Faz 3 D7, PR-18: `pathlib.Path(x)` kurmak tek başına dosya erişimi değil

"PR-17" main'deki kod (`bd990e9`, PR #24), "PR-18" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** `pathlib.Path(x)` ve `PurePath(x)` kendileri yol sink'iydi. Bir yol nesnesi kurmak hiçbir şey
  okumuyor, yazmıyor, listelemiyor: `Path(ad).suffix` ya da `Path(ad).stem` yalnızca metne bakıyor; yol
  kullanıldığında da kullanan çağrı (`open(p)`, `p.read_text()`, `p.unlink()`, `send_file(p)`) zaten raporlanıyor.
  İstekten gelen bir değer `Path()`'e girince ya arkasında dosya erişimi olmayan bir bulgu ya da aynı akış için başka
  satırda ikinci bir bulgu çıkıyordu. Artık yalnızca dosya sistemi çağrısı sink; yol nesnesi değeri ona kadar
  taşımaya devam ediyor.
- **Dev:** vaka metrikleri ve GT kademeleri aynı; `Path()` satırındaki 6 bulgu kalktı (P1 103 → 97).
- **dev2:** vaka metrikleri: aitgui'nin düzeltilmiş sürümündeki yanlış bulgu kalktı (PR-16'da gelmişti; açık
  seviyesinde FP 4 → 3). `Path()` satırındaki 20 bulgu kalktı, 2'si aynı akışın gerçek dosya çağrısına (`mkdir()`)
  taşındı. GT kademeleri aynı.
- **Held-out:** vaka metrikleri ve GT kademeleri aynı; 21 bulgu kalktı (407 → 386, P1 84 → 72). **Held-out'ta kötüleşme yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez ölçüldü, yalnızca
  toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (`name` istekten) | PR-17 | PR-18 |
|---|---|---|
| `if Path(name).suffix not in IZINLI: abort(400)` | yol bulgusu | bulgu yok |
| `p = Path(ROOT) / name` (satır 1), `send_file(p)` (satır 2) | 2 bulgu (iki satır) | 1 bulgu (satır 2) |
| `open(Path(ROOT, name))` | yol bulgusu | aynı |
| `(Path(ROOT) / name).read_text()`, `os.remove(Path(name))` | yol bulgusu | aynı |
| `Path('/srv/files/index.txt').read_text()` | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 330 geçti, 1 atlandı. Mevcut 325 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_path_construction.py`, 5 senaryo (yüksek güvenli yol bulgularının tam olarak `# sink` satırları
  olduğuna bakıyor):
  - 2'si "artık yok": yalnızca adın parçalarına bakılan yol, bir satırda kurulup başka satırda açılan yol;
  - 2'si "hâlâ": aynı satırda açılan yol nesnesi, istekten kurulan yolda metotlar ve dosya fonksiyonları;
  - 1'i "hâlâ temiz": sabit yol.
- PR-17 koduna karşı: 2 "artık yok" senaryosu kalıyor, diğer 3'ü geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-17 TP/FN/FP/TN | PR-18 TP/FN/FP/TN | PR-18 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 12/21/6/22 | **12/21/5/23** | 0,71 / 0,36 / 0,48 |
| dev2 | açık | 11/22/4/24 | **11/22/3/25** | 0,79 / 0,33 / 0,47 |
| dev2 | tam satır | 11/22/4/24 | **11/22/3/25** | 0,79 / 0,33 / 0,47 |
| dev2 | akış | 7/26/2/26 | **7/26/1/27** | 0,88 / 0,21 / 0,34 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 11/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-17 | PR-18 |
|---|---|---|
| Dev, açık sürümler: bulgu | 823 | **817** |
| Dev: P1 / P2 / P3 / P4 | 103 / 78 / 88 / 554 | **97 / 78 / 88 / 554** |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 805 (94), 14 | **799 (88), 14** |
| Dev, düzeltilmiş sürümler: bulgu | 673 | **669** |
| dev2, açık sürümler: bulgu | 658 | **640** |
| dev2: P1 / P2 / P3 / P4 | 97 / 171 / 183 / 207 | **84 / 166 / 183 / 207** |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 627 (94), 18 | **611 (82), 16** |
| dev2, düzeltilmiş sürümler: bulgu | 575 | **556** |
| Held-out, açık sürümler: bulgu | 407 | **386** |
| Held-out: P1 / P2 / P3 / P4 | 84 / 68 / 135 / 120 | **72 / 60 / 134 / 120** |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 396 (77), 7 | **375 (65), 7** |
| Held-out, düzeltilmiş sürümler: bulgu | 405 | **384** |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Proje | Sayı | Değerlendirme |
|---|---|---|
| Dev: gerapy, pgAdmin, open-webui (2), langflow (2) | 6 kalktı | `Path()` satırındaki bulgular, hiçbiri dosya erişimi değildi: gerapy'de `Path(address).stem` komut metnine giriyor (komut enjeksiyonu bulgusu, GT, 339. satırda duruyor); pgAdmin'de `Path(orig_path).relative_to(in_dir)` bir sınır kontrolü; langflow'da `Path(new_file.path)` yanıt modeline yazılıyor; open-webui'de aynı akış `file_path.is_file()` satırında raporlanmaya devam ediyor. |
| dev2: contextforge (4), astrbot (11), scancode.io (3), flyto, aitgui | 20 kalktı | Aynı tür: bulgu `Path()` satırındaydı. Arkasında dosya erişimi olan akışlar o erişimin satırında kalıyor. |
| dev2: astrbot `core/knowledge_base/kb_helper.py:140, 141` `.mkdir()` | 2 yeni (137, 138'in yerine) | Aynı akış, artık dizini oluşturan çağrıda raporlanıyor. |
| dev2: aitgui (düzeltilmiş) `__init__.py:1144` | 1 kalktı | PR-16'nın yanlış bulgusu: düzeltme `resolve()` ve `is_relative_to()` kullanıyor. |

Held-out'ta 21 bulgu kalktı (P1 −12, P2 −8, P3 −1); vaka metrikleri aynı, yani hiçbiri yakalanan bir GT'nin tek bulgusu değildi. Hangi bulgular olduğuna bakılmadı.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-17 | PR-18 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 9,0 s | 9,0 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 2,0 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 25,2 s | 25,6 s | |
| dev2, bütün vakalar (tek koşu) | 82,4 s | 83,6 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,92 s | 4,03 s | |

## Değerlendirme

Kesinlik düzeltmesi: yol nesnesi kurmak artık bulgu değil, bulgu dosyaya dokunan satırda. dev'de 6, dev2'de 18 bulgu
azaldı, dev2'deki 1 yanlış pozitif vaka temizlendi; hiçbir gerçek zafiyet kademe değiştirmedi. Held-out'ta da 21 bulgu kalktı, vaka sonucu değişmedi.
