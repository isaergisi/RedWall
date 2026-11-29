# Faz 3 D7, PR-10: fonksiyon özetinde her parametre ve kural için en az bir sink

"PR-9" main'deki kod (`53897c0`, PR #16), "PR-10" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** bir yardımcı fonksiyonun özeti, parametrelerinin içeride ulaştığı sink'leri kaydediyor; görünüm
  yardımcıyı istek verisiyle çağırınca bulgu bunlardan çıkıyor. Özet ilk bulduğu 16 sink'i tutuyor ve gerisini
  atıyordu. Şimdi ilk 16 aynen tutuluyor; sonrakilerden (toplam en çok 48) bir sink, o parametrenin o kuraldaki ilk
  sink'iyse ya da ilk gerçek etkili sink'iyse (yalnızca varlık veya üst veri kontrolü değilse) yine tutuluyor.
- **Neden:** PR-9'da yeni SSRF sink'leri bu 16 yeri doldurunca astrbot-b'de iki yol bulgusu düştü. Sınır PR-8'de
  de vardı: dev ve dev2'de 62 özet sınıra dayanıyor, toplam 1.184 sink atılıyordu (çoğu aynı parametrenin başka
  dosya işlemleri). Atılan sink hangi sırada bulunduğuna bağlıydı; bir parametrenin komut çalıştırma sink'i, önceki
  dosya işlemleri yüzünden hiç raporlanmayabiliyordu.
- **Dev:** vaka metrikleri ve GT kademeleri aynı; 1 yeni bulgu (calibre-web, P1).
- **dev2:** vaka metrikleri ve GT kademeleri aynı; PR-9'da düşen astrbot-b bulguları geri geldi (biri `open()`).
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta
  kötüleşme yok, iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik motorun iç sınırıyla ilgili, benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Durum (16 sink dolduktan sonra) | PR-9 | PR-10 |
|---|---|---|
| Başka bir parametrenin ya da aynı parametrenin başka kuraldaki ilk sink'i (`subprocess.run(name, shell=True)`) | atılıyor | tutuluyor |
| 20 `os.path.exists(p/...)` kontrolünden sonra `open(p/...)` | atılıyor | tutuluyor |
| Aynı parametrenin aynı kuraldaki 17. dosya işlemi | atılıyor | atılıyor |
| Gerçek etkili bir sink'ten sonra gelen varlık kontrolü | atılıyor | atılıyor |

Özet boyutu yine sınırlı (en çok 48 sink). Aynı parametrenin aynı türdeki ek sink'leri eskisi gibi atılıyor;
çoğu aynı yolu kullanan başka bir dosya işlemi ve triage zaten ilkine bakıyor.

## Testler

- Bütün takım: 277 geçti, 1 atlandı. Mevcut 271 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_param_sink_limit.py`, 6 senaryo:
  - 3'ü "artık bulgu": 20 dosya işleminden sonra başka parametrede komut sink'i, aynı parametrede komut sink'i,
    20 varlık kontrolünden sonra `open()`.
  - 3'ü "değişmedi": 16'dan sonra aynı parametrenin ek dosya işlemleri, gerçek etkili sink'ten sonra gelen varlık
    kontrolü, 16'dan az sink'in hepsi.
- PR-9 koduna karşı: 3 "artık bulgu" senaryosu kalıyor, 3 "değişmedi" senaryosu geçiyor.

## Ölçüm

### Vaka metrikleri

Her sette dört seviye de PR-9 ile aynı:

| Set | Seviye | TP/FN/FP/TN | P / R / F1 |
|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 9/8/1/6 | 0,90 / 0,53 / 0,67 |
| dev2 (33) | açık | 9/24/2/26 | 0,82 / 0,27 / 0,41 |
| dev2 | tam satır | 9/24/2/26 | 0,82 / 0,27 / 0,41 |
| dev2 | akış | 4/29/0/28 | 1,00 / 0,12 / 0,22 |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 |
| Sentetik | akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 9/33, held-out 4/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00,
ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-9 | PR-10 |
|---|---|---|
| Dev, açık sürümler: bulgu | 823 | **824** |
| Dev: P1 / P2 / P3 / P4 | 101 / 80 / 88 / 554 | **102** / 80 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 804 (92), 15 | 805 (93), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 673 | 674 |
| dev2, açık sürümler: bulgu | 641 | **643** |
| dev2: P1 / P2 / P3 / P4 | 107 / 151 / 176 / 207 | 107 / **152 / 177** / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 619 (104), 15 | 621 (104), 15 |
| dev2, düzeltilmiş sürümler: bulgu | 566 | 568 |
| Held-out, açık sürümler: bulgu | 402 | 402 |
| Held-out: P1 / P2 / P3 / P4 | 79 / 66 / 137 / 120 | 79 / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 392 (73), 6 | 392 (73), 6 |
| Held-out, düzeltilmiş sürümler: bulgu | 400 | 400 |

GT kademeleri: dev 17/17, dev2 33/33, held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

| Bulgu | Değerlendirme |
|---|---|
| calibre-web `cps/helper.py:537`, `shutil.move()`, P1 yüksek (düzeltilmiş sürümde `:552`) | Yüklenen dosyanın akışı (`request.files` → `meta` → `update_dir_structure()` → `move_files_on_change()`). Yol sunucunun geçici yükleme dosyası; dosya adı yüklemeden geliyor. Aynı akışın başka sink'leri PR-9'da da raporlanıyordu; bu, `original_filepath` parametresinin ilk yol sink'i. Büyük olasılıkla düşük etkili. |
| astrbot-b `core/star/star_manager.py:634`, `os.path.exists()`, orta | PR-9'da düşen bulgu geri geldi. |
| astrbot-b `core/star/star_manager.py:639`, `open()`, orta | Aynı yolun okunması; PR-8'de de sınır yüzünden raporlanmıyordu. Varlık kontrollerinden sonra gelen ilk gerçek etkili sink. |

PR-9'da düşen `star_manager.py:637` (ikinci `os.path.exists()`) geri gelmedi: aynı parametre ve kural için hem
varlık kontrolü hem gerçek etkili sink zaten tutuluyor.

### Held-out (yalnızca toplam)

Vaka metrikleri, bulgu sayısı, P1-P4, gruplama ve GT kademeleri (13 vakanın 13'ü) aynı.

### Süre ve bellek

Sırayla, tek süreçte (`--engine python-ast`):

| Hedef | PR-9 | PR-10 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,3 s | 7,9 s | 223 MB, aynı |
| Archery (3 koşu, ortanca) | 1,6 s | 1,6 s | 66 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 23,9 s | 24,2 s | |
| dev2, bütün vakalar (tek koşu) | 80,3 s | 81,0 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,48 s | 3,49 s | |

## Değerlendirme

Küçük ama sıradan bağımsız bir düzeltme: bir parametrenin ulaştığı her kural en az bir sink'le özetinde kalıyor.
Ölçülen etki az (dev'de 1, dev2'de 2 bulgu), çünkü atılan sink'lerin çoğu aynı parametrenin aynı türden ek dosya
işlemleriydi. Asıl kazanç, sonraki PR'larda yeni sink ve kaynak eklendikçe mevcut bulguların bu sınır yüzünden
sessizce düşmemesi. Held-out değişmedi.
