# Güvenlik

Parazit AI Redactor, kurumsal PII'yi LLM/AI servislerine **ham olarak çıkmadan**
maskelemek için tasarlanmıştır. Bu doküman tehdit modelini, sağlanan garantileri,
güvenli dağıtım için zorunlu yapılandırmayı ve çok-boyutlu güvenlik denetiminde
giderilen bulguları özetler.

## Tehdit modeli / temel söz

- Ham PII (e-posta, TCKN, IBAN, kart, telefon, kurum sözlüğü terimleri) kurum
  sınırının dışına **redakte edilmeden** çıkmamalı.
- Ham PII; loglarda, Prometheus metriklerinde, audit kayıtlarında veya HTTP hata
  gövdelerinde **görünmemeli**.
- Pseudonymization secret'i, audit salt'ı ve vault token'ı **sızmamalı**.
- Fail-closed: motor/redaksiyon başarısız olursa veri dışarı çıkmamalı.

## Güvenli dağıtım için zorunlu yapılandırma

| Değişken | Kural |
| --- | --- |
| `UPSTREAM_BASE_URL` | `https://` olmalı. `http://` yalnızca loopback + `UPSTREAM_ALLOW_INSECURE=1` ile (sadece geliştirme). |
| `VAULT_TOKEN` | En az **32 bayt** yüksek-entropili rastgele değer. |
| `PSEUDONYMIZATION_SECRET` | Tanımlıysa boş/boşluk olamaz (aksi halde başlatma reddedilir). |
| `AUDIT_SECRET` | Boş salt audit kanıtı **üretmez** (anahtarsız hash brute-force edilebilir olurdu). |
| `MAX_INFLIGHT` | Eşzamanlı istek tavanı; aşılırsa 503 ile load-shed (varsayılan 512). |
| `REQUEST_TIMEOUT_SECS` | 1..=120 aralığına clamp'lenir. |

## Giderilen denetim bulguları

Çok-ajanlı adversarial denetim 25 doğrulanmış bulgu üretti; 24'ü giderildi:

- **critical** — Proxy artık **tüm istek gövdesini** redakte ediyor (yalnızca
  `messages` değil); `user`/`tools`/`metadata` gibi üst alanlardaki PII upstream'e
  ham gitmiyor.
- **high** — Yanıt geri-çözümü yalnızca istemciye dönük alanlarla sınırlandı
  (`choices[].message.content`, `delta.content`, `tool_calls[].function.arguments`,
  `text`); `/reidentify` O(girdi) tek-geçişe indirildi (CPU DoS giderildi);
  non-ASCII (Türkçe) e-posta local-part'ı artık tamamen redakte; rakamla biten
  e-posta yakalanıyor; overlap çözümü güçlü varlığın kuyruğunu sızdırmıyor.
- **medium** — JSON hata gövdesi PII yansıtmıyor (`SafeJson` sabit mesaj);
  `stream:true` peşinen reddediliyor (faturalı sessiz kayıp yok); `panic=abort`
  yerine `CatchPanicLayer` + recursion-depth siniri; CPU-bound redaksiyon
  `spawn_blocking` + concurrency load-shed; boş audit salt reddediliyor; zayıf
  VAULT_TOKEN reddediliyor; Türkçe büyük/küçük harf custom-term eşleşmesi.
- **low / info** — `redact_json` çıktısında `<>&` kaçışı (script breakout);
  vault token karşılaştırması sabit-boyut SHA-256 digest (uzunluk timing sızıntısı
  giderildi); boş pseudonymization secret'i sessiz downgrade etmiyor; IBAN
  unknown-country over-redaction; supply-chain gating (`deny.toml` + CI
  `cargo-deny`, pinli toolchain); log hijyeni; timeout clamp.

Her fix için regresyon testi eklendi; tüm workspace `cargo test` / `clippy -D warnings`
/ `cargo fmt --check` temiz.

## Bilinen / devam eden

- **Vault per-caller scoping:** `x-api-key` SHA-256 namespace'i + (2026-06-29) vault
  aktifken `x-api-key` **zorunlu** (boş/eksik key reddediliyor; bkz. F1). Bir çağıran
  yalnızca kendi `x-api-key` namespace'indeki token'ları çözer. `VAULT_TOKEN` hâlâ tüm
  çağıranlarda ortak bir kapı; **daha güçlü kimlik** (per-caller token / mTLS / OIDC)
  ileri bir sertleştirme adımı olarak değerlendirilebilir. Token sızarsa rotasyon yapın;
  vault yalnızca pseudonymization modunda ve `VAULT_TOKEN` set iken aktiftir.
- **Tekrarlı `getrandom` (low, build hijyeni):** TLS yığını iki sürüm çekiyor;
  güvenlik açığı değil, `deny.toml` ile izleniyor.

## İkinci denetim turu (2026-06-29) — açık bulgular

Dört ajanlı ikinci adversarial tur (placeholder/restore, SSE streaming, vault/API-key,
log/hata/metrik). Her bulgu kaynaktan elle doğrulandı. **7 bulgunun tamamı 2026-06-29'da
giderildi**, her birine regresyon testi eklendi (workspace `cargo test --all-features`
= 95 test yeşil, `clippy -D warnings` + `fmt --check` temiz). Aşağıda bulgu + uygulanan fix:

### Gizlilik sızıntısı (öncelik 1)

- **F1 — Anonim namespace paylaşımı (HIGH, cross-caller PII).** `x-api-key` yoksa/boşsa
  tüm çağıranlar `SHA-256("")` ile tek ortak namespace'e düşer (`gateway/src/lib.rs:184-194`,
  `.unwrap_or("")` :189). Çağıran A header'sız PII kaydeder, B header'sız `/reidentify`
  ile A'nın token'larını çözer → A'nın ham PII'sini okur. Per-caller scoping sessizce çöker.
  **Düzeltme:** vault aktifken boş/eksik `x-api-key`'i reddet (401), anonim namespace'i
  hem yazılıp hem okunabilir yapma.
- **F2 — Per-kind strateji dallanması yok (HIGH, yanlış PII restore).** Proxy global
  `has_pseudonymization()` bayrağına göre dallanıp (`gateway/src/lib.rs:902`) **her** finding'in
  placeholder'ını vault/map'e yazıyor; finding'in gerçek stratejisini (`Mask`/`Counter`)
  kontrol etmiyor. `Mask` ⇒ `[EMAIL]` (tek token) veya per-kind `Counter` ⇒ her `redact()`
  çağrısında `[EMAIL_1]`'den başlar → iki farklı kişi tek token'a çöker, `/reidentify`
  **başkasının** değerini döndürür. **Düzeltme:** finding bazında etkin stratejiye göre
  dallan; yalnızca gerçek `Pseudonymize` token'ları stabil/geri-çözülebilir say, `Mask`/`Counter`
  request-global sayaç yolundan geçsin ve cross-request vault'a yazılmasın.
- **F3 — Overlap "extend" bayat placeholder (HIGH, pseudonymize modunda).** Güçlü span zayıf
  bir finding'i uzatınca `value` güncelleniyor ama `placeholder` yeniden hesaplanmıyor
  (`core/src/lib.rs:532-537`). Pseudonymize'da iki farklı ham değer aynı HMAC token'ı paylaşır;
  vault token üzerinde çakışır. (Redakte çıktıda cleartext sızmaz; sorun yanlış restore +
  bozuk cross-doc join + bayat audit digest.) **Düzeltme:** birleştirilmiş bölge için
  placeholder'ı yeniden hesapla veya zayıf finding'i düşürüp güçlü span'in kendi placeholder'ını üret.

### DoS / availability (öncelik 2)

- **F4 — `panic = "abort"` `CatchPanicLayer`'ı etkisiz kılıyor (MEDIUM).** `Cargo.toml:23`
  release'te `panic = "abort"` → `catch_unwind` çalışmaz, layer no-op. Tek panic üreten istek
  tüm multi-tenant process'i düşürür. **Düzeltme:** gateway binary'sinde abort'u kaldır
  (WASM ayrı küçültülüyor) veya layer'ı/yorumu kaldırıp abort'u kabullen — kod ve profil uyuşsun.
- **F5 — Vault namespace sınırsız büyüme (MEDIUM, bellek DoS).** `record` cap dolduktan sonra
  bile her yeni caller için `entry(caller).or_default()` ile boş `HashMap` materyalize ediyor
  (`gateway/src/lib.rs:148-167`); `total` artmıyor, eviction/TTL yok. Rastgele `x-api-key`
  spam'i → sınırsız heap → OOM. **Düzeltme:** namespace'i yalnızca gerçek insert olacakken
  ekle, boş namespace'leri buda, namespace sayısını sınırla (LRU/TTL).

### Düşük / defense-in-depth (öncelik 3)

- **F6 — `proxy_chat` `SafeJson` yerine ham `Json` (LOW).** `gateway/src/lib.rs:567`; en çok
  PII taşıyan endpoint, bozuk gövdede serde hata mesajıyla **redaksiyon öncesi** içeriği
  yansıtabilir. **Düzeltme:** `SafeJson<Value>` kullan (tek satır).
- **F7 — Stream tool-call argümanları carry'siz restore (LOW, sızıntı değil).**
  `delta.tool_calls[].function.arguments` cross-frame carry olmadan çözülüyor
  (`gateway/src/lib.rs:1089`) → bölünen placeholder restore edilmez (client `[EMAIL_1]` görür).
  **Düzeltme:** tool-call argümanları için (choice idx + tool-call idx anahtarlı) ikinci carry.
- **F7b — Sınırsız carry / sahte placeholder (LOW).** `safe_split` kapanmayan `[`'i sınırsız
  biriktiriyor (streaming'i bozar, cap'te tail düşer); saldırgan elle `[EMAIL_2]` yazıp token
  sahteleyebilir. **Düzeltme:** carry'yi `MAX_TOKEN_LEN`'e sınırla; girdideki placeholder
  grameri eşleşmelerini nötrle (veya tahmin edilemez nonce token formatı).

> **Doğrulanan temiz yüzeyler:** secret loglama yok; audit kayıtları yalnız anahtarlı hash;
> Prometheus etiketleri sabit enum; disk persist yok; vault token sabit-zaman karşılaştırma
> + auth lookup'tan önce; streaming'de `map`/`carry` request-local (cross-request kontaminasyon yok);
> outbound gövde stream/non-stream aynı şekilde tam redakte; upstream hata gövdesi yansıtılmıyor.

## Açık bildirimi

Güvenlik açığı bildirimleri için: (kurumsal güvenlik iletişim kanalını buraya ekleyin).
