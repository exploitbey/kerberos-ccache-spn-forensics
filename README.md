# kerberos-ccache-spn-forensics

![C11](https://img.shields.io/badge/C-C11-555555?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.10%2B-555555?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-555555?style=flat-square)

[English](#overview) · [Türkçe](#genel-bakış)

---

## Overview

Research notes and standalone tools covering two low-level quirks in Kerberos v5 credential caches (`.ccache`):

1. **3-part MS-KILE SPN parsing bugs:** Under `[MS-KILE]`, service principals in multi-domain Active Directory forests (especially LDAP / Global Catalog tickets) can carry three components (`serviceclass/hostname[:port]/servicename@REALM`). Naive parsers that assume `spn.split('/')[1]` always contains `@REALM` (such as Impacket `<= 0.13.1` `ccache.py` under `anySPN=True`) throw an `IndexError` on the first 3-part entry, preventing access to valid TGT/TGS entries stored later in the same cache.
2. **MIT `.ccache` binary layout (`0x0503` vs `0x0504`):** Unlike ELF or ZIP headers, `.ccache` uses big-endian integers and differs subtly between v3 and v4 in the `keyblock` record (v3 stores an extra `uint16 etype` field that v4 omits).

All tools in this repository parse raw bytes directly without external Kerberos libraries (`krb5`, `impacket`, etc.).

### Binary Layout (`0x0504`, Big-Endian)

```text
[0x00] uint16  version      (0x0504 = v4, 0x0503 = v3)
[0x02] uint16  headerlen    (v4 only; tagged header fields, e.g. deltatime)
[...]  Principal            default_principal
[...]  Credential[]         repeated until EOF:
         - client           Principal (name_type, num_components, realm, components[])
         - server           Principal (num_components == 3 on 3-part MS-KILE SPNs)
         - keyblock         uint16 keytype + [uint16 etype in v3 only] + octet_string key
         - times            4 x uint32 (authtime, starttime, endtime, renew_till)
         - is_skey          uint8
         - tktflags         uint32 (RFC 4120 bitmask)
         - addresses        uint32 count + entries
         - authdata         uint32 count + entries
         - ticket           octet_string
         - second_ticket    octet_string
```

### Build & Run

Tested with `gcc 15.2.0` and `Python 3.11+` on Linux (`x86_64`).

```bash
make all
make test

# Run the DFIR ticket auditor (returns exit code 2 when anomalies are found, 0 if clean)
python3 ccache_dfir_denetci.py test_biletleri/standart_2parca.ccache
python3 ccache_dfir_denetci.py test_biletleri/anormal_dfir.ccache --json
```

### Files

| File | Purpose |
| :--- | :--- |
| `ccache_okuyucu.c` | Bounds-checked C11 big-endian `.ccache` (v3/v4) reader |
| `ccache_dfir_denetci.py` | DFIR anomaly scanner (ticket lifetime > 24h, `RC4-HMAC`, 3-part SPNs, `OK_AS_DELEGATE`, expired tickets) |
| `spn_ayristirici_lab.py` | Side-by-side reproduction of the `IndexError` crash vs `rsplit('@', 1)` MS-KILE parsing |
| `ccache_test_uretici.py` | Generates synthetic v4 `.ccache` samples with dummy keys for testing |
| `Makefile` | Build and test targets |

---

## Genel Bakış

MIT Kerberos v5 önbellek dosyalarının (`.ccache`) ikili yapısı ve **MS-KILE 3 parçalı SPN** kayıtlarının ayrıştırıcılar üzerindeki etkisi üzerine hazırlanmış bağımsız analiz araçları:

1. **3 Parçalı SPN Ayrıştırma Hatası:** Çoklu domain barındıran Active Directory ormanlarında `LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL` biçiminde 3 bileşenli SPN biletleri üretilebilir. `@REALM` bilgisini `split('/')[1]` içinde arayan eski araçlar ilk kayıtta `IndexError` ile çöker ve aynı önbellekteki diğer geçerli biletlerin okunmasını da engeller.
2. **Ham Big-Endian `.ccache` Ayrıştırma ve DFIR Taraması:** Harici kütüphane kullanmadan `0x0503` (v3) ve `0x0504` (v4) önbelleklerini doğrudan bayt akışından okur; aşırı uzun ömürlü biletleri (>24 saat / 10 yıl), `RC4-HMAC` (`etype=23`) kullanımını, `OK_AS_DELEGATE` bayrağını ve zaman tutarsızlıklarını tespit eder.

### Derleme ve Kullanım

```bash
# C11 okuyucuyu derle ve sentetik test senaryolarını çalıştır
make test

# DFIR denetçisi (bulgu varsa exit code 2, temizse 0 döner)
python3 ccache_dfir_denetci.py test_biletleri/standart_2parca.ccache
python3 ccache_dfir_denetci.py test_biletleri/anormal_dfir.ccache
```

### Dosyalar

| Dosya | Açıklama |
| :--- | :--- |
| `ccache_okuyucu.c` | Sınır kontrollü, sıfır bağımlılıklı C11 Big-Endian `.ccache` (v3/v4) okuyucu |
| `ccache_dfir_denetci.py` | DFIR bilet anomali tarayıcısı (`--json` çıktısı destekli) |
| `spn_ayristirici_lab.py` | Hatalı `split` mantığı ile MS-KILE uyumlu SPN ayrıştırıcı karşılaştırması |
| `ccache_test_uretici.py` | Sahte anahtarlarla sentetik `.ccache v4` test dosyaları üretir |
| `Makefile` | Derleme, test ve temizlik hedefleri |

---

*For protocol research, parser testing, and defensive forensics (DFIR) only.*
