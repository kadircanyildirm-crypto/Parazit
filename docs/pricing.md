# Parazit AI Redactor — Fiyatlandırma & Güvenlik Anlatısı

> Taslak, 2026-06-29. Rakip manzarası: `docs/competitive-analysis.md`.

## Fiyat paketleri (aylık)

| Katman | Fiyat | Hedef | Kapsam (örnek sınırlar) |
|--------|-------|-------|--------------------------|
| **Open Core / CLI** | $0 | Geliştirici, deneme, küçük ekip | Açık kaynak `core` + `cli`. Self-host. Topluluk desteği. |
| **Starter** | **$180/ay** | Küçük–orta şirket | 1 gateway, ~500k istek/ay, standart TR entity'leri (TCKN, IBAN, telefon, kart, e-posta), audit log, e-posta destek |
| **Business** | **$450/ay** | Orta–büyük şirket | 3 gateway, ~3M istek/ay, custom sözlük (CUSTOM entity), pseudonymize+vault, audit export, öncelikli destek |
| **Enterprise** | Custom (~$10–20k/yıl) | Banka, hastane, kamu | On-prem/air-gapped, SLA, mTLS/OIDC kimlik, özel entity geliştirme, güvenlik denetim raporu |

**Çekirdek karar (kullanıcı):** Starter $180 + Business $450 aylık. Altına ücretsiz open-core
(bedava rakiplere panzehir + funnel), üstüne Enterprise custom (büyük hesaplar para masada kalmasın).

**Yıllık indirim:** Yıllık peşin = 2 ay bedava (~%17). Nakit akışı + bağlılık.

(İstek/gateway sınırları örnek — netleştirilecek. Paketler arası fark "daha çok"tan ibaret
olmamalı: üst pakette ek YETENEK olmalı — custom sözlük, vault, audit export, öncelik.)

## Neden bedava değil? ("$0 Presidio / OpenAI Privacy Filter varken neden $180?")

Bu pazarın ana itirazı bu. Cevap **güvenlik ve denetlenebilirlik**:

| Bedava araçlar (Presidio, OpenAI Privacy Filter) | Parazit AI Redactor |
|---|---|
| "PII buluyorum" der | "PII'yi denetlenebilir şekilde maskeliyorum ve ispatlıyorum" der |
| Audit/kanıt yok | Anahtarlı hash audit kaydı (ham değer yok), export |
| Sertleştirme belgesi yok | Çok-ajanlı adversarial denetim, 25/25 bulgu giderildi (`SECURITY.md`) |
| Kurulum/bakım kurumda | Hazır gateway, "tek satır adres değiştir", destek + güncelleme |
| TR entity'leri zayıf | TCKN checksum, TR IBAN mod-97, TR telefon, TR adres, TR-aware custom term |
| Fail-open riski belirsiz | Fail-closed garantisi: redaksiyon başarısızsa veri çıkmaz |

**Satılan şey yazılım değil, "içim rahat" garantisi.** Tek bir KVKK cezası ($1M+) veya
bir sızıntı skandalı, yıllık lisansı kat kat aşar. Fiyat bu riskin yanında önemsiz.

## Güvenlik = asıl değer önermesi

Hız (X MB/s) ve boyut (45 KB) "bonus"; cüzdan açtıran cümle şu:
**"Bu veri %100 kurum sınırının dışına ham çıkmıyor ve bunu sana kanıtlayabiliyorum."**

Mevcut güvenlik kozları (satışta öne çıkar):
- Ham PII loglarda / metriklerde / audit'te / HTTP hata gövdesinde görünmez.
- Per-caller API key scoping: bir çağıran yalnızca kendi token'larını çözer.
- Fail-closed mimari; `CatchPanicLayer`, recursion-depth sınırı, concurrency load-shed.
- Supply-chain gating (`deny.toml` + CI `cargo-deny`, pinli toolchain).
- HTTPS zorunlu upstream, sabit-zaman token karşılaştırması.

> Sürmekte: ek derin denetim turu (placeholder collision, stream'de yarım PII, vault leak,
> log sızıntısı senaryoları) — sonuçları `SECURITY.md`'ye işlenecek. Satışta
> "şu kadar saldırı senaryosuna karşı test edildi" demek için.

## Konumlandırma tek cümle

> "Rust ile yazılmış, her yerde çalışan (45 KB WASM), Türkiye/KVKK odaklı, denetlenebilir
> güvenlikli PII kalkanı — bedava araçların bıraktığı 'ya kaçarsa?' boşluğunu kapatır."
