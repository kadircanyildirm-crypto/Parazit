# Parazit AI Redactor — Rakip Analizi & Fiyatlandırma

> Araştırma tarihi: 2026-06-29. Fiyatlar zamanla değişir; satıştan önce doğrula.

## Konum

Parazit AI Redactor = LLM'lere giden metinden PII'yi **yerelde** temizleyen redaksiyon
katmanı (Rust workspace: core / wasm / gateway / cli). Pitch: "45 KB, her yerde çalışır,
X MB/s, KVKK uyumlu". İki cephede rekabet var: (1) PII redaksiyon motoru, (2) LLM gateway/proxy.

## 1. Doğrudan rakipler — PII redaksiyon motoru (`core` muadili)

| Rakip | Model | Fiyat | Not |
|-------|-------|-------|-----|
| Microsoft Presidio | Açık kaynak | Ücretsiz | En büyük rakip. Python, ağır, kurulum derdi |
| OpenAI Privacy Filter | Açık ağırlık (Apache) | Ücretsiz | Nisan 2026 çıktı, lokal çalışır — "lokal PII" iddiasına darbe |
| Private AI | SaaS / on-prem | Custom (free tier yok) | Premium PII oyuncusu |
| Grepture | API | Free → €49/ay (100k istek) → €299/ay (1M istek) | Açık, hacim bazlı fiyat |
| Limina AI | SaaS | Custom | Yeni oyuncu |

## 2. Gateway / proxy rakipleri (`gateway` muadili)

| Rakip | Fiyat | Not |
|-------|-------|-----|
| Portkey (lider, en ciddi rakip) | Free → $49/ay (prod) → ~$30.000/yıl enterprise | PII + guardrail + audit paketli |
| Kong AI Gateway | Custom | API yönetimi + PII |
| Gravitee | Custom | API gateway + PII redaksiyon |
| Strac (DLP) | Custom (kullanıcı + hacim) | Geniş DLP, PII bir parçası |

## 3. Kurumsal AI fiyat tabanı (bağlam)

- ChatGPT Enterprise: ~$60/kullanıcı/ay, min 150 koltuk → ~$108.000/yıl taban
- Microsoft Copilot: bunun ~yarısı per-seat

## Çıkarımlar

- **Saf per-seat fiyat veren yok denecek kadar az** → pazar "custom quote" dolu.
  Fiyat şeffaflığı sunmak ayrıştırıcı olabilir.
- **Tehdit:** OpenAI Privacy Filter + Presidio bedava ve "lokal PII" vaat ediyor.
  Tek başına "lokal redaksiyon" artık satılmıyor.
- **Asıl rakip Portkey** — proxy + PII + audit paketliyor ($49/ay → $30k/yıl).
- **Niş kale:** Rust ile çok daha hafif/hızlı + Türkiye/KVKK entity odağı
  (TCKN, TR IBAN, TR telefon, TR adres). Presidio/Portkey TR entity'lerinde zayıf.

## Önerilen fiyat modeli (taslak — karar verilmedi)

Per-seat değil, **kurum/gateway başına lisans**:

- Açık kaynak core + ücretsiz CLI (Presidio'ya karşı koz)
- Gateway: kurum başı ~$200–500/ay ("uygun ama ciddi" bandı; Portkey $49 üstü, $30k altı)
- Enterprise on-prem + destek: yıllık ~$10–20k

## Kaynaklar

- https://grepture.com/compare/best-pii-redaction-apis-for-llms
- https://openai.com/index/introducing-openai-privacy-filter/
- https://www.strac.io/blog/pii-tools-pricing-reviews-alternatives
- https://portkey.ai/buyers-guide/leading-llm-gateway-platforms
- https://www.gravitee.io/blog/how-to-prevent-pii-leaks-in-ai-systems-automated-data-redaction-for-llm-prompt
- https://inference.net/content/chatgpt-enterprise-pricing/
- https://privacyscrubber.com/solutions/comparison/top-ai-privacy-tools/
