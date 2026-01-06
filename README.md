# 👻 Ghost-WAF

**Web Application Firewall Tespit & Bypass Test Aracı**

Ghost Security Suite'in bir parçasıdır.

![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

## 🚀 Özellikler

### WAF Tespit Motoru
- **Header Analizi**: HTTP yanıt başlıklarında WAF imzalarını tespit eder
- **Cookie Analizi**: WAF'a özgü cookie'leri tanımlar
- **Body Analizi**: Yanıt gövdelerinde blok sayfası imzalarını tarar

### Desteklenen WAF'lar
| WAF | Tespit Yöntemi |
|-----|----------------|
| Cloudflare | Headers (cf-ray), Cookies (__cfduid) |
| AWS WAF | Headers (x-amzn-requestid) |
| Akamai | Headers (x-akamai-*), Cookies (ak_bmsc) |
| Imperva/Incapsula | Cookies (visid_incap), Headers (x-iinfo) |
| F5 Big-IP ASM | Cookies (BIGipServer), Headers (x-cnection) |
| ModSecurity | Body patterns, Headers |
| Sucuri | Headers (x-sucuri-id), Cookies |
| Barracuda | Headers, Body patterns |

### Payload Testi
- Normal baseline istekler gönderir
- Tetikleyici payload'lar test eder (XSS, SQLi, LFI, RCE)
- WAF engelleme davranışını analiz eder

### Bypass Modülleri
- **Header Manipülasyonu**: Rastgele User-Agent, sahte IP header'ları (X-Forwarded-For)
- **Encoding**: URL, Çift URL, Unicode, HTML Entity encoding
- **HTTP Method'ları**: GET, POST, PUT, PATCH, OPTIONS, HEAD testleri

## 📦 Kurulum

```bash
# Repository'yi klonla
git clone https://github.com/egnake/Ghost-WAF.git
cd Ghost-WAF

# Bağımlılıkları yükle
pip install -r requirements.txt
```

## 🔧 Kullanım

### Basit Tarama
```bash
python ghost_waf.py -u https://example.com
```

### Tam Tarama (Çıktı ile)
```bash
python ghost_waf.py -u https://example.com -o sonuclar --verbose
```

### Sadece Tespit (Bypass Testi Olmadan)
```bash
python ghost_waf.py -u https://example.com --no-bypass
```

### Özel Thread ve Timeout
```bash
python ghost_waf.py -u https://example.com -t 10 --timeout 15
```

## ⚙️ Parametreler

| Parametre | Açıklama | Varsayılan |
|-----------|----------|------------|
| `-u, --url` | Hedef URL (zorunlu) | - |
| `-t, --threads` | Eşzamanlı thread sayısı | 5 |
| `--timeout` | İstek zaman aşımı (saniye) | 10 |
| `-o, --output` | Çıktı dosya adı | None |
| `-v, --verbose` | Ayrıntılı çıktı | False |
| `--no-bypass` | Bypass test fazını atla | False |
| `--no-ssl-verify` | SSL doğrulamayı kapat | False |
| `--version` | Versiyon göster | - |

## 📊 Çıktı

Ghost-WAF `-o` parametresi ile iki dosya oluşturur:

- **`<çıktı>.json`**: Makine tarafından okunabilir JSON
- **`<çıktı>.txt`**: İnsan tarafından okunabilir rapor

### Örnek JSON Çıktısı
```json
{
  "url": "https://example.com",
  "timestamp": "2026-01-06T23:30:00",
  "author": "egnake",
  "waf_detection": {
    "detected": true,
    "waf_name": "Cloudflare",
    "confidence": "High",
    "evidence": ["Header 'cf-ray': abc123"]
  },
  "bypass_results": [
    {"technique": "Header: Googlebot UA", "success": true}
  ]
}
```

## 🎯 Örnek Çıktı

```
   ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗    ██╗    ██╗ █████╗ ███████╗
  ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝    ██║    ██║██╔══██╗██╔════╝
  ...

🔍 Faz 1: WAF Tespiti
✓ WAF Tespit Edildi: Cloudflare
  Güven: High
  Yöntem: Header Analizi

🎯 Faz 2: Payload Provokasyonu
┌─────────────────┬────────┬───────────┬──────────┐
│ Payload         │ Durum  │ Engellendi│ Tip      │
├─────────────────┼────────┼───────────┼──────────┤
│ xss_basic       │ 403    │ ✓         │ Status   │
│ sqli_basic      │ 403    │ ✓         │ Status   │
└─────────────────┴────────┴───────────┴──────────┘

🔓 Faz 3: Bypass Testleri
┌──────────────────────┬────────┬───────────────┐
│ Teknik               │ Durum  │ Başarı        │
├──────────────────────┼────────┼───────────────┤
│ Header: Googlebot UA │ 200    │ ✓ BYPASS      │
│ Encoding: unicode    │ 403    │ ✗ ENGELLENDİ  │
└──────────────────────┴────────┴───────────────┘
```

## ⚠️ Sorumluluk Reddi

Bu araç **sadece yetkili güvenlik testleri** için tasarlanmıştır. Herhangi bir web uygulamasını test etmeden önce mutlaka uygun yetki alın. Yetkisiz test yasa dışıdır ve etik değildir.

## 👨‍💻 Geliştirici

**egnake** - Ghost Security Suite

## 📝 Lisans

MIT License - Detaylar için LICENSE dosyasına bakın.

---

**Ghost Security Suite** - Profesyonel Güvenlik Araçları
