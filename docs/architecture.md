# Teknik Mimari

## Hedef

Parazit AI Redactor, kurum verisini AI servislerine cikmadan once yerelde
temizleyen kucuk bir anonimlestirme motorudur. Ana hedef, "veri disari cikmadan
once hassas alanlar maskelendi" iddiasini teknik olarak gostermektir.

## Bilesenler

### redactor-core

Rust ile yazilmis bagimsiz motor. WASM, CLI, proxy veya native servis tarafindan
tekrar kullanilabilir. Regex motoru yoktur; her varlik icin el yazimi, UTF-8 guvenli
byte tarayicilari (`detectors`) kullanilir, boylece WASM ciktisi kucuk kalir.

Moduller:

- `detectors` — varlik tarayicilari ve dogrulayicilar (email, IBAN/mod-97,
  TCKN/checksum, telefon, kredi karti/Luhn, IPv4, custom sozluk, pasaport
  [TR: harf+8hane], adres [anahtar-kelime + kapi no, opt-in]).
- `placeholder` — kind-basina maskeleme stratejisi (counter / pseudonymize / mask)
  ve deterministik token icin normalize fonksiyonlari.
- `audit` — value-free `AuditFinding`/`AuditRecord` ve tuzlanmis kanit hash'i.
- `ner` (opsiyonel `ner` feature) — sezgisel kisi/kurum taniyici (unvan/son-ek
  capasi); ileride model-tabanli taniyici icin scaffold, varsayilan/WASM build'i
  etkilemez.

Sorumluluklari:

- Hassas veri adaylarini bulmak ve gecerlilik kontrollerini yapmak.
- Cakismalari cozmek (en erken baslangic; esitlikte daha spesifik/dogrulanmis kind
  oncelikli; sonra daha uzun eslesme).
- Stabil placeholder uretmek.
- Redakte edilmis metni, finding listesini ve value-free audit kaydini dondurmek.

`Finding.value` ham PII tutar ve kurum sinirinin disina **cikmamalidir**.
`RedactionResult::audit_record` / `Finding::audit` value icermeyen gorunum verir.
`RedactorConfig` icin `Debug` elle yazilmistir; secret kazara loglansa bile
`<redacted>` basilir.

### redactor-cli

`redactor` binary'si. stdin veya dosyayi okur, redakte edilmis metni veya value-free
JSON audit kaydini stdout'a yazar. Bayraklarla politika (disable/enable/custom-terms),
pseudonymization secret'i ve kanit hash'leri ayarlanir. Eksik/hatali konfigurasyonda
calismayi reddeder (fail-closed).

### redactor-wasm

`redactor-core` uzerinde ince WebAssembly API'si (browser extension, edge worker,
Node.js, local proxy). `redact_text` ve value-free `redact_json` sunar. Politika
`withConfig(secret?, disabledKinds[], customTerms[])` ile **isimle** belirlenir;
positional boolean yoktur, yanlis kind kazara kapatilamaz. Ham veri uzak sunucuya
gonderilmeden, tamamen yerelde calisir.

### redactor-gateway

Local HTTP gateway ve OpenAI uyumlu LLM upstream proxy (lib + bin; router `build_app`
ile kurulur, testler soket acmadan `oneshot` ile surer).

Endpointler:

- `GET  /health` — durum, pseudonymization, acik kind'lar, vault/proxy/audit durumu.
- `POST /redact` — `text` alanini redakte eder. `includeFindings=true` value-free
  audit listesi; `includeEvidence=true` (+ `AUDIT_SECRET`) tuzlanmis kanit hash'i.
- `POST /redact/batch` — coklu metin (en fazla 256).
- `POST /reidentify` — `x-vault-token` ile korunan ters esleme (token vault).
- `POST /v1/chat/completions` — upstream proxy.
- `GET  /metrics` — Prometheus metrikleri (ham veri yok).

Saglamlik: istek govde limiti (`MAX_BODY_BYTES`), istek timeout'u
(`REQUEST_TIMEOUT_SECS`), graceful shutdown (Ctrl-C/SIGTERM), her istek icin
`target=audit` altinda ham-veri-icermeyen tracing kaydi (tip/adet/zaman/politika).
`counts` aktif kind'lar icin 0 ile on-doldurulur, boylece anahtar kumesi
deterministiktir.

#### LLM upstream proxy

`UPSTREAM_BASE_URL` ayarli ise: gelen `messages[].content` (string veya
`{type:"text", text}` dizisi) yerinde redakte edilir, placeholder->ham-deger ters
haritasi cikarilir, istek yukariya iletilir (caller'in `Authorization` header'i
aynen gecirilir; anahtar gateway'de tutulmaz), donen JSON cevaptaki placeholder'lar
caller icin gercek degerlere geri cevrilir. Redaksiyon/parse hatasinda hicbir sey
iletilmez (fail-closed).

## Placeholder stratejisi

1. **Sayac (varsayilan):** `[EMAIL_1]`, `[IBAN_2]` … istek bazinda artan sayac.
   Hizli ve sade. Numara her olusum icin artar; ayni deger bir dokumanda iki kez
   gecerse farkli token alir ve `redact()` her cagrida sifirlanir — yani sayac modu
   stabil bir deger->token eslemesi sunmaz. Stabil esleme gerekiyorsa pseudonymization
   kullanin.
2. **Pseudonymization (HMAC-SHA256, 128-bit, kisaltilmis hex):**
   `[EMAIL_8720138bc47bec55…]`. Ayni normalize edilmis varlik her zaman ayni token'a
   duser:
   - LLM cevaplari arasinda ve cross-document referans cozumlemesi yapilabilir.
   - Secret kurum sinirinin disina cikmadigi surece kimlik acilmaz.
   - Token 128-bit'e kisaltilir; bu, gercekci korpus boyutlarinda carpisma riskini
     pratik olarak ortadan kaldirir (iki ayri varligin ayni token'a dusmesini onler).

Normalize edilen alanlar (deterministik token):

- Email: lowercase.
- IBAN: bosluk/tire kaldirilir, uppercase.
- Phone: ulusal forma (`5XXXXXXXXX`) indirgenir; `+90 …`, `0 …` ve sade yazimlar tek
  token'a duser.
- Kredi karti: yalnizca rakamlar.
- TCKN: rakamlar.
- Custom: trim + lowercase.

## Audit ve kanit

`AuditRecord` yalnizca toplam, kind bazinda adet ve value-free `AuditFinding`'ler
tutar. Istege bagli olarak her finding icin `HMAC-SHA256(salt, kind|value)` kanit
hash'i uretilir: bilinen bir plaintext'in redakte edildigi sonradan ispatlanabilir,
fakat ham deger hicbir zaman saklanmaz. Kanit anahtari (`AUDIT_SECRET`)
pseudonymization secret'inden ayridir; sayac modunda bile kanit uretilebilir, ama
anahtar yoksa kanit uretilmez (dusuk-entropili degerlerin brute-force'unu onlemek
icin anahtarsiz hash uretilmez).

## Token vault (ters esleme)

Gateway, `VAULT_TOKEN` ayarli ise bellek-ici, token ile korunan bir placeholder->ham
deger haritasi tutar (yalnizca kurum sinirinin icinde). `/reidentify` yetkili rollerin
token'lari geri cozmesini saglar; ayni mekanizma proxy cevaplarini geri cozmek icin
kullanilir. Token karsilastirmasi sabit zamanlidir.

## Guvenlik ilkeleri

- Ham veri merkezi sisteme gonderilmez; tum tespit/maskeleme yereldedir.
- Audit loglari ve metrikler yalnizca tip, adet, zaman, politika ve (istege bagli)
  kanit hash'i tutar.
- Placeholder uretimi deterministik hale getirilebilir, fakat token kasasi/secret
  kurum icinde kalmalidir.
- Fail-closed: motor calismazsa veri disari cikmamali; proxy redaksiyon basarisiz
  olursa istek iletilmez.
- Sertlestirme detaylari ve cok-ajanli guvenlik denetimi bulgulari icin
  `SECURITY.md`'ye bakin (proxy tum govdeyi redakte eder, hedefli yanit
  geri-cozumu, per-caller vault, `CatchPanic`+load-shed, `https` zorunlu, sabit-
  zaman token karsilastirmasi, supply-chain gating).

## Kurumsal dagitim senaryolari

1. Browser extension: calisanlarin AI web arayuzlerine yapistirdigi metni temizler.
2. Local proxy / gateway: LLM API trafigini kurum cihazinda filtreler ve iletir.
3. Edge gateway: kurum cikis noktasinda HTTP govde temizligi yapar.
4. Private app SDK / CLI: kurumun kendi uygulamalari/pipeline'lari redaksiyonu
   dogrudan cagirir.

## MVP disinda kalanlar / gelecek

- Serbest metin NER modeli (opsiyonel `ner` feature'i olarak; varsayilan WASM hafif
  kalir).
- Merkezi policy paneli (UI) ve per-kind maskeleme stratejisi.
- Adres ve pasaport gibi yari-yapili varliklar.
- Performans benchmarklari.
