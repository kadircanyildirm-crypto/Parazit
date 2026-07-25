# Parazit AI Redactor

WASM tabanli nano-ajan. Amac, kurumsal veriyi LLM API'lerine veya dis servislere
cikmadan once **yerelde** anonimlestirmektir. Ham veri kurum sinirinin disina
cikmadan temizlenir; merkezi sisteme yalnizca ham veri icermeyen metrik ve audit
bilgisi gonderilir.

## Yakalanan varliklar

| Kind          | Aciklama                                  | Dogrulama             | Varsayilan |
| ------------- | ----------------------------------------- | --------------------- | ---------- |
| `EMAIL`       | E-posta adresleri                         | Sozdizimi + TLD       | Acik       |
| `IBAN`        | IBAN (tum ISO 13616 ulkeleri)             | mod-97 + ulke uzunluk | Acik       |
| `TCKN`        | T.C. kimlik numarasi                      | Checksum              | Acik       |
| `PHONE`       | Turkiye cep telefonu (`+90`/`0`/sade)     | Format + uzunluk      | Acik       |
| `CREDIT_CARD` | Kredi karti (Visa, MC, Amex, Troy, ...)   | Luhn + marka oneki    | Acik       |
| `IP`          | IPv4 adresi                               | Oktet araligi         | **Kapali** |
| `CUSTOM`      | Kurum sozlugu terimleri (calisan, proje…) | Tam kelime eslesmesi  | Acik\*     |
| `PASSPORT`    | Pasaport no (TR: 1 harf + 8 hane)         | Format                | Acik       |
| `ADDRESS`     | Adres (cadde/sokak/mah. + kapi/kat/daire) | Anahtar kelime + No   | **Kapali** |
| `PERSON`      | Kisi adi (NER, `ner` feature)             | Unvan capasi (Dr./Bay)| **Kapali** |
| `ORG`         | Kurum adi (NER, `ner` feature)            | Sirket son-eki (A.S.) | **Kapali** |

> `PERSON`/`ORG` yalnizca `ner` feature'i ile derlenince calisir (varsayilan/WASM
> build hafif kalsin diye kapali). Ornek: `cargo run -p redactor-cli --features ner`
> veya `cargo run -p redactor-gateway --features ner`. Mevcut tanima sezgiseldir
> (unvan/son-ek capasi); ileride ayni feature arkasinda model-tabanli taniyiciyla
> degistirilebilir.

\* `CUSTOM` yalnizca terim listesi verildiginde eslesir. `IP` varsayilan kapalidir
cunku surum numaralari gibi noktali sayilar yanlis pozitif uretebilir; gerektiginde
acikca acilir.

## Mimari

```text
Kullanici / Uygulama
        |
        v
CLI  |  Browser Extension  |  Local Gateway / LLM Proxy  |  Edge Worker
        |
        v
  redactor-wasm / redactor-core
        |
        v
Anonimlestirilmis metin -> LLM / AI servisi
```

Crate'ler:

- **redactor-core** — bagimsiz, bagimlilik-hafif motor (regex motoru yok; el yazimi,
  UTF-8 guvenli byte tarayicilari). WASM, CLI, proxy ve native servis tarafindan
  paylasilir.
- **redactor-cli** — `redactor` binary'si: stdin/dosya icin yerel redaksiyon araci.
- **redactor-gateway** — local HTTP gateway + OpenAI uyumlu LLM upstream proxy.
- **redactor-wasm** — tarayici/edge/Node icin ince WebAssembly sarmalayicisi.

## Placeholder stratejisi

1. **Sayac (varsayilan):** `[EMAIL_1]`, `[IBAN_2]` … istek bazinda artan sayac.
   Hizli ve sade; dokumanlar arasi join mumkun degildir.
2. **Pseudonymization (HMAC-SHA256, 128-bit):** `[EMAIL_8720138bc47bec55…]`.
   Ayni (normalize edilmis) varlik her zaman ayni token'a duser. Boylece LLM
   cevaplari ve dokumanlar arasinda referans cozumlemesi yapilabilir; secret kurum
   sinirinin disina cikmadigi surece kimlik acilmaz.
3. **Mask (sabit etiket):** `[EMAIL]` — sayac yok, geri cozulemez, oykunulemez;
   tam anonimlik gerektiren alanlar icin.

Strateji **kind basina** ayarlanabilir: gateway `MASK_STRATEGIES`, CLI `--mask`,
WASM `maskStrategies` (ornek: e-postayi tamamen maskele, telefonu pseudonymize et).
Aktif politika `/health` yanitindaki `strategies` alaninda gorunur.

Normalize edilen alanlar (deterministik token icin): Email lowercase; IBAN
bosluk/tire kaldirilir + uppercase; Phone ulusal `5XXXXXXXXX` forma indirgenir
(boylece `+90`, `0` ve sade yazimlar tek token'a duser); Kredi karti yalnizca
rakamlar; Custom trim + lowercase.

## Gelistirme

```powershell
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --release
```

## CLI

```powershell
# stdin -> maskelenmis metin
"Musteri test@example.com, kart 4242 4242 4242 4242" | cargo run -p redactor-cli

# pseudonymization + value-free JSON audit (+ kanit hash'leri)
type rapor.txt | cargo run -p redactor-cli -- -p kurum-anahtar --json --evidence salt

# politika: IP'yi ac, telefon kapali, kurum sozlugu ekle
cargo run -p redactor-cli -- --enable IP --disable PHONE --custom-terms "Proje Falcon,Acme" rapor.txt
```

Bayraklar: `--pseudonymize/-p <secret>`, `--disable <KINDS>`, `--enable <KINDS>`,
`--custom-terms <list>`, `--custom-terms-file <path>`, `--json`, `--evidence <salt>`.

## Gateway

```powershell
cargo run -p redactor-gateway
```

Endpointler:

| Method + Path               | Aciklama                                                                    |
| --------------------------- | --------------------------------------------------------------------------- |
| `GET  /health`              | Servis durumu, aktif politika, vault/proxy/audit durumu.                    |
| `POST /redact`              | Tek metni redakte eder.                                                     |
| `POST /redact/batch`        | Coklu metni tek istekte redakte eder (en fazla 256).                        |
| `POST /reidentify`          | Token-gated ters esleme (token vault).                                      |
| `POST /v1/chat/completions` | OpenAI uyumlu upstream proxy: prompt'u temizler, iletir, cevabi geri cozer. |
| `GET  /metrics`             | Prometheus metrikleri (ham veri icermez).                                   |

Konfigurasyon (ortam degiskenleri):

- `BIND_ADDR` (varsayilan `127.0.0.1:8080`)
- `PSEUDONYMIZATION_SECRET` — dolu ise deterministic HMAC token uretir.
- `DISABLED_KINDS` / `ENABLED_KINDS` — virgullu liste
  (`EMAIL,IBAN,TCKN,PHONE,CREDIT_CARD,IP,CUSTOM`). `ENABLED_KINDS` sonra uygulanir
  (orn. `IP`).
- `CUSTOM_TERMS` — virgullu kurum sozlugu terimleri.
- `MASK_STRATEGIES` — `KIND:strateji` listesi (`counter`|`pseudonymize`|`mask`),
  orn. `EMAIL:mask,PHONE:counter`.
- `AUDIT_SECRET` — `includeEvidence=true` icin ayri kanit-hash anahtari.
- `UPSTREAM_BASE_URL` — `/v1/chat/completions` proxy'sini aktive eder (orn.
  `https://api.openai.com`).
- `VAULT_TOKEN` — `/reidentify` endpoint'ini aktive eder; istemci bu degeri
  `x-vault-token` header'inda gonderir. Vault yalnizca pseudonymization modunda
  doldurulur (sayac modu token'lari istekler arasi cakisir, bu yuzden geri
  cozulemez).
- `MAX_BODY_BYTES` (varsayilan 1 MiB), `REQUEST_TIMEOUT_SECS` (varsayilan 30).
- `RUST_LOG` — tracing seviyesi (orn. `info`). Audit kayitlari `target=audit`
  altinda yalnizca tip/adet/zaman/politika tasir, ham veri tasimaz.

Ornek istek (sayac modu):

```powershell
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/redact" `
  -ContentType "application/json" `
  -Body '{"text":"Musteri test@example.com ve tel +90 532 123 45 67"}'
```

`includeFindings=true` audit listesini de dondurur; bu listede ham veri (`value`)
**yer almaz**, yalnizca kind/konum/placeholder/confidence cikar. `includeEvidence=true`
ve `AUDIT_SECRET` ayarli ise her finding icin tuzlanmis kanit hash'i eklenir.

### LLM upstream proxy

`UPSTREAM_BASE_URL` ayarlandiginda gateway, OpenAI uyumlu `/v1/chat/completions`
isteklerini karsilar: istek govdesindeki **tum** string alanlar (`messages`,
`user`, arac/fonksiyon tanimlari, ...) redakte edilir, istek yukari iletilir
(caller'in `Authorization` header'i aynen gecirilir — anahtar gateway'de
tutulmaz), donen cevaptaki placeholder'lar **yalnizca istemciye donuk alanlarda**
gercek degerlere geri cevrilir. `stream: true` desteklenir: SSE cercevelerindeki
delta'lar ucarken geri cozulur (placeholder iki cerceveye bolunse bile). Redaksiyon
basarisiz olursa veya upstream hata donerse hicbir sey iletilmez (fail-closed).

Cok-kullanicili dagitimda `x-api-key` header'i her cagirani izole bir vault
namespace'ine baglar; bir cagiran `/reidentify` ile yalnizca **kendi** token'larini
geri cozebilir. `UPSTREAM_BASE_URL` `https://` olmali (loopback disinda).

## WASM

```powershell
cargo install wasm-pack

# Node.js demo
wasm-pack build crates/redactor-wasm --target nodejs --release --out-dir ../../pkg
node examples/node-demo.mjs

# Tarayici playground
wasm-pack build crates/redactor-wasm --target web --release --out-dir ../../examples/browser/pkg
# examples/browser/index.html'i bir statik sunucudan acin
```

**Paket boyutu** (web target, `wasm-opt -Oz` sonrasi): ham `.wasm` ~130 KB, **gzip ~55 KB**
— tarayicinin gercekte indirdigi boyut. Motor tamamen yereldedir; hicbir ham veri
tarayicidan cikmaz. CI her push'ta hem `nodejs` hem `web` hedefini kurar ve `web`
bundle'ini headless `initSync` ile calistirir, boylece bir refactor WASM ciktisini
sessizce buyutur veya bozarsa derhal yakalanir.

JS API (`NanoRedactor`): `new NanoRedactor()`, statik
`NanoRedactor.withConfig(secret?, disabledKinds[], customTerms[])`,
`redact_text(input)`, `redact_json(input)`. `redact_json` ciktisi value-free'dir
(ham PII icermez). Politika isimle (positional boolean degil) belirlenir; yanlis
kind'i kazara kapatmak mumkun degildir.

## Ornekler

Sayac modu girdi:

```text
Musteri test@example.com, TCKN 10000000146, IBAN TR330006100519786457841326,
kart 4242 4242 4242 4242, tel +90 532 123 45 67.
```

Cikti:

```text
Musteri [EMAIL_1], TCKN [TCKN_1], IBAN [IBAN_1], kart [CREDIT_CARD_1], tel [PHONE_1].
```

Pseudonymization modu — iki ayri dokuman ayni varligi ayni token'a indirir:

```text
Dok 1: musteri Test@example.com     -> Dok 1: musteri [EMAIL_e5e2bce9fcd5…]
Dok 2: ayni musteri test@EXAMPLE.com -> Dok 2: ayni musteri [EMAIL_e5e2bce9fcd5…]
```

## Guvenlik ilkeleri

- Ham veri merkezi sisteme gonderilmez; tum tespit/maskeleme yereldedir.
- Audit kayitlari ve `/metrics` yalnizca tip, adet, zaman, politika ve (istege bagli)
  tuzlanmis kanit hash'i tutar — hicbir yerde ham deger yoktur.
- Pseudonymization secret'i ve vault, kurum sinirinin disina cikmamalidir.
- Fail-closed: motor calismazsa veri disari cikmamali; proxy redaksiyon basarisiz
  olursa istek iletilmez.

## Yol haritasi

Tamamlanan:

- [x] Varliklar: kredi karti (Luhn), generic IBAN, IPv4, pasaport, adres (opt-in).
- [x] Kurum sozlukleri (custom terms).
- [x] LLM upstream proxy (OpenAI uyumlu) + **SSE streaming** (`stream:true`).
- [x] Audit modu: ham veri saklamadan tuzlanmis kanit hash'i.
- [x] Token vault: per-caller (`x-api-key`) namespace ile `/reidentify`.
- [x] CLI araci, gateway metrikleri, integration testleri, CI.
- [x] Per-kind maskeleme stratejisi (counter / pseudonymize / mask) + `/health` policy.
- [x] Yerel NER scaffold'u (opsiyonel `ner` feature; sezgisel kisi/kurum).
- [x] Performans: native `opt-level=3`, IBAN zero-alloc, criterion benchmark'lari.
- [x] Guvenlik sertlestirme: cok-ajanli denetim, 25/25 bulgu (bkz. `SECURITY.md`).

Sirada:

1. Model-tabanli NER (sezgisel taniyiciyi ayni `ner` feature arkasinda degistirir):
   kisi/kurum + saglik/hukuki hassas alanlar.
2. Policy panel (UI) — engine API'si (`/health` strategies, `MASK_STRATEGIES`) hazir.
3. Daha fazla yari-yapili varlik (ehliyet, vergi no, ...).
