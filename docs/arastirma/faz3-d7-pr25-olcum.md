# Faz 3 D7, PR-25: Django REST framework serializer'larının veri kancaları istek verisi

"PR-24" main'deki kod (`15c7e55`, PR #31), "PR-25" bu dalın kodu. İki ağaç aynı koşuda ölçüldü.

## Kısa sonuç

- **Ne değişti:** DRF, bir serializer'ın `create(validated_data)`, `update(instance, validated_data)`,
  `validate(attrs)`, `validate_<alan>(value)` ve `to_internal_value(data)` metotlarını isteğin verisiyle çağırıyor.
  Alanların tipi kontrol ediliyor ama `CharField` ya da `URLField` hâlâ istemcinin seçtiği metin. Bu metotları
  projede kimse çağırmadığı için motor `validated_data`'yı bilinmeyen bir parametre sayıyordu: istekteki her URL'yi
  indiren bir serializer'da bulgu yoktu. Artık DRF serializer'ından türeyen sınıflarda (tip argümanıyla yazılan
  `ModelSerializer[Ticket]` dahil) bu parametre ve `self.initial_data` / `self.validated_data` istek verisi.
  `update`'in `instance`'ı kayıtlı nesne, bilinmeyen kalıyor; başka sınıflardaki aynı adlı metotlar değişmiyor.
- **Dev:** bulgular aynı (bulgu bulgu karşılaştırıldı). Akış seviyesinde 1 vaka eksik (archery-102, 10 → 9): bulgu
  aynı satırda, aynı güvenle ve aynı kademede duruyor; aynı satıra artık bir serializer'ın `create()` kancasından
  da ulaşılıyor ve tarayıcı iki bulgudan izi uzun olanı tutuyordu. PR-29 kısa izi seçerek bunu geri alıyor (10/17).
- **dev2:** bulgular aynı. Bu PR firefighter-jira-bot için gereken iki parçadan ilki: `create(validated_data)`'daki
  ek URL'leri artık istek verisi, ama indirme `getattr(self._client, method)(url)` ile yapılıyor; vaka PR-26 ile
  yakalanıyor.
- **Held-out:** her şey aynı (vaka metrikleri, bulgu sayısı, P1-P4, gruplama, GT kademeleri). **Held-out'ta kötüleşme yok, vaka düzeyinde iyileşme de yok.**
- **Süre ve bellek:** aynı (gürültü içinde).
- Değişiklik genel (çatı bilgisi), benchmark'a ya da projeye özel değil. Held-out kod bittikten sonra bir kez
  ölçüldü, yalnızca toplamlara bakıldı. 6 kayıp bulguya bakılmadı.

## Ne değişti

| Kod (DRF serializer sınıfında) | PR-24 | PR-25 |
|---|---|---|
| `def create(self, validated_data): httpx.get(validated_data["url"])` | bulgu yok | SSRF |
| `def validate_name(self, value): os.path.exists(os.path.join(BASE, value))` | bulgu yok | yol bulgusu |
| `def update(self, instance, validated_data): os.remove(os.path.join(BASE, validated_data["old"]))` | bulgu yok | yol bulgusu |
| `open(os.path.join(BASE, self.initial_data["raw"]))` | bulgu yok | yol bulgusu |
| `def update(self, instance, validated_data): open(instance.path)` | bulgu yok | bulgu yok |
| Serializer olmayan bir sınıfta `def create(self, validated_data): open(...)` | bulgu yok | bulgu yok |

## Testler

- Bütün takım: 367 geçti, 1 atlandı. Mevcut 364 test değişmeden geçiyor. RedWall'un kendi taraması 0 bulgu.
- Yeni `tests/test_drf_serializers.py`, 3 senaryo: 2'si "artık bulgu" (`create()` içinde indirme;
  `validate_<alan>`, `validate`, `update` ve `self.initial_data`), 1'i "hâlâ temiz" (aynı adlı metotlar başka bir
  sınıfta).
- PR-24 koduna karşı: 2 "artık bulgu" senaryosu kalıyor, diğeri geçiyor.

## Ölçüm

### Vaka metrikleri

| Set | Seviye | PR-24 TP/FN/FP/TN | PR-25 TP/FN/FP/TN | PR-25 P / R / F1 |
|---|---|---|---|---|
| Dev (17) | açık | 17/0/1/6 | 17/0/1/6 | 0,94 / 1,00 / 0,97 |
| Dev | tam satır | 14/3/1/6 | 14/3/1/6 | 0,93 / 0,82 / 0,88 |
| Dev | akış | 10/7/1/6 | **9/8/1/6** | 0,90 / 0,53 / 0,67 |
| dev2 (33) | dosya | 19/14/7/21 | 19/14/7/21 | 0,73 / 0,58 / 0,64 |
| dev2 | açık | 19/14/6/22 | 19/14/6/22 | 0,76 / 0,58 / 0,66 |
| dev2 | tam satır | 19/14/6/22 | 19/14/6/22 | 0,76 / 0,58 / 0,66 |
| dev2 | akış | 13/20/2/26 | 13/20/2/26 | 0,87 / 0,39 / 0,54 |
| Held-out (13, mühür doğrulandı) | açık | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | tam satır | 6/7/6/7 | 6/7/6/7 | 0,50 / 0,46 / 0,48 |
| Held-out | akış | 5/8/4/9 | 5/8/4/9 | 0,56 / 0,39 / 0,46 |
| Sentetik (14) | tam satır / akış | 14/0/0/14 | 14/0/0/14 | 1,00 / 1,00 / 1,00 |

Tam satır doğruluğu: dev 14/17, dev2 19/33, held-out 6/13 (hepsi aynı). OWASP BenchmarkPython +0,97 ve mini +1,00, ikisi de aynı.

### Bulgu sayıları ve P1-P4

| | PR-24 | PR-25 |
|---|---|---|
| Dev, açık sürümler: bulgu | 837 | 837 |
| Dev: P1 / P2 / P3 / P4 | 111 / 83 / 89 / 554 | 111 / 83 / 89 / 554 |
| Dev: gruplama sonrası kalem (P1 kalem), grup | 817 (100), 15 | 817 (100), 15 |
| Dev, düzeltilmiş sürümler: bulgu | 675 | 675 |
| dev2, açık sürümler: bulgu | 674 | 674 |
| dev2: P1 / P2 / P3 / P4 | 105 / 164 / 198 / 207 | 105 / 164 / 198 / 207 |
| dev2: gruplama sonrası kalem (P1 kalem), grup | 638 (99), 22 | 638 (99), 22 |
| dev2, düzeltilmiş sürümler: bulgu | 571 | 571 |
| Held-out, açık sürümler: bulgu | 414 | 414 |
| Held-out: P1 / P2 / P3 / P4 | 91 / 65 / 138 / 120 | 91 / 65 / 138 / 120 |
| Held-out: gruplama sonrası kalem (P1 kalem), grup | 398 (80), 10 | 398 (80), 10 |
| Held-out, düzeltilmiş sürümler: bulgu | 412 | 412 |

GT kademeleri: Dev 17/17 aynı; dev2 33/33 aynı; Held-out 13/13 aynı.

### Değişen bulgular (hepsi elle incelendi)

Dev ve dev2'de eklenen ya da kalkan bulgu yok. Değişen tek şey archery-102'nin gösterilen izi: `ExecuteCheck`
görünümünün doğrudan geçirdiği değer yerine, aynı `execute_check()` çağrısına iş akışı serializer'ının
`create(validated_data)` kancasından gelen bir adım uzun yol (iki yol da gerçek). Bulgu GT satırında (tam satır),
yüksek güvenli ve P1.

Held-out'ta bulgu değişmedi.

### Süre ve bellek

pgAdmin ve Archery tek süreçte, PR-14..29 ağaçları dönüşümlü koşturularak ölçüldü (`--engine python-ast`; makinede aynı anda iki benchmark koşusu daha çalışıyordu). Set satırları benchmark koşusundan; o sırada makinede başka ölçümler de çalışıyordu, yalnızca iki ağacı birbiriyle karşılaştırmak içindir.

| Hedef | PR-24 | PR-25 | Tepe bellek |
|---|---|---|---|
| pgAdmin (3 koşu, ortanca) | 8,9 s | 9,1 s | 226 MB, aynı |
| Archery (3 koşu, ortanca) | 1,9 s | 2,0 s | 68 MB, aynı |
| Dev, bütün vakalar (tek koşu) | 27,7 s | 28,0 s | |
| dev2, bütün vakalar (tek koşu) | 84,4 s | 84,4 s | |
| Held-out, bütün vakalar (tek koşu, proje başına) | 4,23 s | 4,11 s | |

## Değerlendirme

Tek başına ölçülebilir bir kazanç yok ve dev'de akış seviyesinde geçici bir düşüş var (iz seçimi, PR-29'da
düzeliyor); bulgular ve kademeler aynı. PR, firefighter-jira-bot'u yakalayan PR-26'nın ön koşulu ve DRF
kullanan her projede serializer kancalarına giren istek verisini görünür kılıyor. Held-out değişmedi.
