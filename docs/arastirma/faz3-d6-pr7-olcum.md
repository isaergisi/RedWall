# Faz 3 D6, PR-7: js2py ile JavaScript çalıştırma kod çalıştırma sink'i

"PR-6" main'deki kod (`3088c0d`, PR #12), "PR-7" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:**
  - `js2py.eval_js` ve `js2py.eval_js6` kod çalıştırma sink'i (CWE-94). js2py, JavaScript'i Python sürecinin
    içinde çalıştırıyor ve betiğin Python modüllerini içe aktarmasına izin veriyor (`pyimport os`). Girdiden
    kurulan bir betik `eval` ile aynı etkiye sahip. `js2py.translate_js` yalnızca çeviriyor, sink değil.
  - Koşullu ifade çağrılan fonksiyon olabiliyor: `(js2py.eval_js6 if es6 else js2py.eval_js)(script)` iki
    daldan birini çağırıyor. Bu çağrının adı olmadığı için önceden hiç kontrol edilmiyordu. Artık koşulun izin
    verdiği her dal çağrılan fonksiyon olarak kontrol ediliyor; koşul sabitse yalnızca seçilen dal.
- **Dev:** pyLoad CVE-2023-0297 artık yakalanıyor (P1, projedeki 40 bulgunun 1.'si). Dev'de **17/17 vaka**.
  Açık seviyesinde R 0,94 → 1,00, F1 0,94 → 0,97; tam satırda R 0,77 → 0,82, F1 0,84 → 0,88; akışta R 0,47 → 0,53.
  Precision düşmedi.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, GT kademeleri). **Held-out'ta kötüleşme yok.**
  Held-out projelerinde bu kalıp yok ya da yakalanan akışı değiştirmiyor; hangisi olduğuna bakılmadı.
- **Süre ve bellek:** aynı (pgAdmin 9,2 / 9,1 s, pyLoad 4,5 / 4,6 s).
- Sink bir kütüphanenin belgelenmiş davranışı; benchmark'a özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Testler

- Bütün takım: 243 geçti, 1 atlandı. Mevcut 235 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_js_eval_sink.py`, 8 senaryo: 4'ü "artık bulgu" (`eval_js` ve `eval_js6` ile istek verisi,
  koşullu ifade olan çağrılan fonksiyon, `eval_js`/`eval_js6` arasında seçen başka modüldeki yardımcı), 4'ü
  "bulgu yok" (sabit betik, `translate_js`, dalları sink olmayan koşullu çağrı, sabit koşulun sink olmayan dalı
  seçmesi).
- PR-6 koduna karşı: "artık bulgu" senaryolarının 4'ü kalıyor, "bulgu yok" senaryolarının 4'ü geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-6 TP/FN/FP/TN | PR-6 P / R / F1 | PR-7 TP/FN/FP/TN | PR-7 P / R / F1 |
|---|---|---|---|---|---|
| Dev (17) | açık | 16/1/1/6 | 0,94 / 0,94 / 0,94 | **17/0/1/6** | 0,94 / **1,00 / 0,97** |
| Dev | tam satır | 13/4/1/6 | 0,93 / 0,77 / 0,84 | **14/3/1/6** | 0,93 / **0,82 / 0,88** |
| Dev | akış | 8/9/1/6 | 0,89 / 0,47 / 0,61 | **9/8/1/6** | 0,90 / **0,53 / 0,67** |
| Held-out (13, mühür doğrulandı) | açık | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | aynı |
| Held-out | tam satır | 4/9/4/9 | 0,50 / 0,31 / 0,38 | 4/9/4/9 | aynı |
| Held-out | akış | 3/10/2/11 | 0,60 / 0,23 / 0,33 | 3/10/2/11 | aynı |
| Sentetik (14) | tam satır | 14/0/0/14 | 1,00 / 1,00 / 1,00 | 14/0/0/14 | aynı |
| Sentetik | akış | 14/0/0/14 | 1,00 / 1,00 / 1,00 | 14/0/0/14 | aynı |

OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-6 | PR-7 |
|---|---|---|
| Dev, açık sürümler: bulgu | 818 | 820 |
| Dev: P1 / P2 / P3 / P4 | 99 / 78 / 87 / 554 | 100 / 78 / 88 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem) | 799 (90) | 801 (91) |
| Dev, düzeltilmiş sürümler: bulgu | 671 | 671 |
| Held-out, açık sürümler: bulgu | 401 | 401 |
| Held-out: P1 / P2 / P3 / P4 | 78 / 66 / 137 / 120 | 78 / 66 / 137 / 120 |
| Held-out: gruplama sonrası kalem (grup) | 391 (6) | 391 (6) |
| Held-out, düzeltilmiş sürümler: bulgu | 399 | 399 |

### Dev'de değişen bulgular (hepsi elle incelendi)

| Bulgu | Değişim | Değerlendirme |
|---|---|---|
| pyLoad `webui/app/blueprints/cnl_blueprint.py:124`, kod çalıştırma, P1 yüksek | yeni | GT. `jk = request.form["jk"]` → `eval_js(f"{jk} f()")` → `js2py.eval_js(...)`. İz formdan sink'e kadar tam. |
| pyLoad `core/utils/misc.py:27`, kod çalıştırma, P3 düşük | yeni | `eval_js(script)` yardımcısının içindeki çağrı; değer parametre olduğu için izsiz ve düşük güvenli. Diğer `eval(x)` yardımcıları da böyle raporlanıyor. GT'nin sink aralığında (`misc.py:25-40`). |

Diğer 16 vakada GT bulguları aynı skor, kademe ve sırada; başka bulgu değişmedi.

### Held-out (yalnızca toplam)

Vaka metrikleri, bulgu sayısı, P1-P4 dağılımı ve GT kademeleri (13 vakanın 13'ünde) aynı.

### Süre ve bellek

3'er koşu, sırayla (`--engine python-ast`):

| Hedef | PR-6 | PR-7 | Tepe bellek |
|---|---|---|---|
| pgAdmin | 9,2 s | 9,1 s | 243 MB, aynı |
| pyLoad | 4,5 s | 4,6 s | 105 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 23 s | 23 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 3,36 s | 3,48 s | |

## Değerlendirme

Dev'de kaçırılan son vaka yakalandı ve hiçbir yanlış pozitif eklenmedi. Kazanç dev'e özgü değil, iki genel boşluk
kapandı: bilinen bir kod çalıştırma kütüphanesi sink listesinde yoktu ve adı olmayan çağrılar (koşullu ifade)
hiç kontrol edilmiyordu. Held-out'ta değişiklik olmaması bu iki boşluğun held-out projelerindeki akışları
etkilemediğini gösteriyor; held-out'taki kaçırmaların nedeni başka.
