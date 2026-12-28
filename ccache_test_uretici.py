#!/usr/bin/env python3
"""
ccache_test_uretici.py — Sentetik MIT Kerberos v5 (.ccache v4) Test Arşivi Üreticisi
Yazar: expo

MIT krb5 .ccache v4 (0x0504, Big-Endian) ikili spesifikasyonuna birebir uygun,
tamamen zararsız sahte oturum anahtarları ve örnek bilet verileri içeren 3 adet
laboratuvar test dosyası üretir:

  1. standart_2parca.ccache -> Temiz 2 parçalı SPN (cifs/dosya01.ornek.local@ORNEK.LOCAL),
                               AES256-CTS (etype=18), 10 saat ömür
  2. coklu_3parca_spn.ccache-> İlk sırada 3 parçalı MS-KILE SPN
                               (LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL),
                               ikinci sırada geçerli TGT (krbtgt/ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL)
  3. anormal_dfir.ccache    -> DFIR test dosyası:
                               - Bilet #1: 3 parçalı portlu SPN, RC4-HMAC (23), 10 yıl ömür
                               - Bilet #2: OK_AS_DELEGATE bayraklı, süresi dolmuş HOST bileti

Kullanım:
    python3 ccache_test_uretici.py <cikti_klasoru>
"""

import struct
import sys
import time
from pathlib import Path

# RFC 4120 Bilet Bayrakları (Big-Endian 32-bit bitmask)
FLAG_FORWARDABLE = 0x40000000
FLAG_RENEWABLE = 0x00800000
FLAG_INITIAL = 0x00400000
FLAG_PRE_AUTHENT = 0x00200000
FLAG_OK_AS_DELEGATE = 0x00040000

# Principal Name Types
NT_PRINCIPAL = 1
NT_SRV_INST = 2
NT_SRV_HST = 3


def octet_string_paketle(veri: bytes) -> bytes:
    """MIT ccache counted_octet_string (uint32 BE uzunluk + ham veri)."""
    return struct.pack(">I", len(veri)) + veri


def principal_paketle(ad_tipi: int, realm: str, bilesenler: list[str]) -> bytes:
    """MIT ccache Principal yapısını Big-Endian ikili baytlara çevirir."""
    parcalar = [
        struct.pack(">II", ad_tipi, len(bilesenler)),
        octet_string_paketle(realm.encode("utf-8")),
    ]
    for bilesen in bilesenler:
        parcalar.append(octet_string_paketle(bilesen.encode("utf-8")))
    return b"".join(parcalar)


def credential_v4_paketle(
    istemci_realm: str,
    istemci_bilesenler: list[str],
    sunucu_tipi: int,
    sunucu_realm: str,
    sunucu_bilesenler: list[str],
    etype: int,
    anahtar_baytlari: bytes,
    auth_zaman: int,
    baslangic_zaman: int,
    bitis_zaman: int,
    yenileme_zaman: int,
    bayraklar: int,
    bilet_etiketi: bytes,
) -> bytes:
    """MIT ccache v4 (0x0504) Credential kaydı üretir (keyblock'ta tek uint16 keytype)."""
    parcalar = [
        principal_paketle(NT_PRINCIPAL, istemci_realm, istemci_bilesenler),
        principal_paketle(sunucu_tipi, sunucu_realm, sunucu_bilesenler),
        # v4 keyblock: uint16 keytype + counted_octet_string keyvalue (v3'teki çift etype YOK)
        struct.pack(">H", etype),
        octet_string_paketle(anahtar_baytlari),
        # Times: authtime, starttime, endtime, renew_till
        struct.pack(">IIII", auth_zaman, baslangic_zaman, bitis_zaman, yenileme_zaman),
        # is_skey (uint8) + tktflags (uint32 BE)
        struct.pack(">BI", 0, bayraklar),
        # num_address = 0, num_authdata = 0
        struct.pack(">II", 0, 0),
        # ticket + second_ticket (sentetik test verisi)
        octet_string_paketle(bilet_etiketi),
        octet_string_paketle(b""),
    ]
    return b"".join(parcalar)


def ccache_v4_insa_et(varsayilan_realm: str, varsayilan_bilesenler: list[str], kayitlar: list[bytes]) -> bytes:
    """Standart deltatime etiketli MIT krb5 ccache v4 (0x0504) dosyası inşa eder."""
    # Standart 12 baytlık Header Tag (tag=1 deltatime, taglen=8, time_offset=0, usec_offset=0)
    header_tag = struct.pack(">HHII", 1, 8, 0, 0)
    baslik = struct.pack(">HH", 0x0504, len(header_tag)) + header_tag
    varsayilan_principal = principal_paketle(NT_PRINCIPAL, varsayilan_realm, varsayilan_bilesenler)
    return baslik + varsayilan_principal + b"".join(kayitlar)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Kullanım: {sys.argv[0]} <cikti_klasoru>")
        return 1

    hedef = Path(sys.argv[1])
    hedef.mkdir(parents=True, exist_ok=True)

    simdi = int(time.time())
    on_saat = 10 * 3600
    yedi_gun = 7 * 86400
    on_yil = 10 * 365 * 86400

    # Sentetik (sahte) anahtar baytları — gerçek sır içermez
    sahte_aes256_anahtar = bytes((i * 7 + 3) & 0xFF for i in range(32))
    sahte_rc4_anahtar = bytes((i * 11 + 5) & 0xFF for i in range(16))

    temel_bayrak = FLAG_FORWARDABLE | FLAG_RENEWABLE | FLAG_PRE_AUTHENT

    # 1) Temiz 2 parçalı SPN önbelleği
    standart = ccache_v4_insa_et(
        "ORNEK.LOCAL",
        ["analist"],
        [
            credential_v4_paketle(
                "ORNEK.LOCAL",
                ["analist"],
                NT_SRV_HST,
                "ORNEK.LOCAL",
                ["cifs", "dosya01.ornek.local"],
                18,  # AES256-CTS-HMAC-SHA1-96
                sahte_aes256_anahtar,
                simdi,
                simdi,
                simdi + on_saat,
                simdi + yedi_gun,
                temel_bayrak,
                b"SENTETIK_KERBEROS_BILET_CIFS_001",
            )
        ],
    )
    (hedef / "standart_2parca.ccache").write_bytes(standart)

    # 2) Çoklu bilet: ilk sırada 3 parçalı SPN, ikinci sırada geçerli TGT
    coklu = ccache_v4_insa_et(
        "ALT.ORNEK.LOCAL",
        ["yonetici"],
        [
            credential_v4_paketle(
                "ALT.ORNEK.LOCAL",
                ["yonetici"],
                NT_SRV_INST,
                "ALT.ORNEK.LOCAL",
                ["LDAP", "dc01.alt.ornek.local", "alt.ornek.local"],
                18,
                sahte_aes256_anahtar,
                simdi,
                simdi,
                simdi + on_saat,
                simdi + yedi_gun,
                temel_bayrak,
                b"SENTETIK_KERBEROS_BILET_LDAP_3PARCA_001",
            ),
            credential_v4_paketle(
                "ALT.ORNEK.LOCAL",
                ["yonetici"],
                NT_SRV_INST,
                "ALT.ORNEK.LOCAL",
                ["krbtgt", "ALT.ORNEK.LOCAL"],
                18,
                sahte_aes256_anahtar,
                simdi,
                simdi,
                simdi + on_saat,
                simdi + yedi_gun,
                temel_bayrak | FLAG_INITIAL,
                b"SENTETIK_KERBEROS_TGT_ALT_ORNEK_002",
            ),
        ],
    )
    (hedef / "coklu_3parca_spn.ccache").write_bytes(coklu)

    # 3) Anormal DFIR test önbelleği (10 yıllık RC4 3-parça SPN + süresi dolmuş delegasyonlu bilet)
    anormal = ccache_v4_insa_et(
        "ORNEK.LOCAL",
        ["destek_hesabi"],
        [
            credential_v4_paketle(
                "ORNEK.LOCAL",
                ["destek_hesabi"],
                NT_SRV_INST,
                "ORNEK.LOCAL",
                ["LDAP", "dc01.ornek.local:389", "ornek.local"],
                23,  # RC4-HMAC (zayıf/eski şifreleme göstergesi)
                sahte_rc4_anahtar,
                simdi,
                simdi,
                simdi + on_yil,
                simdi + on_yil,
                temel_bayrak,
                b"SENTETIK_DFIR_ANOMALI_RC4_10YIL_001",
            ),
            credential_v4_paketle(
                "ORNEK.LOCAL",
                ["destek_hesabi"],
                NT_SRV_HST,
                "ORNEK.LOCAL",
                ["HOST", "web01.ornek.local"],
                18,
                sahte_aes256_anahtar,
                simdi - 172800,
                simdi - 172800,
                simdi - 86400,  # 24 saat önce süresi dolmuş
                simdi - 3600,
                temel_bayrak | FLAG_OK_AS_DELEGATE,
                b"SENTETIK_DFIR_DELEGASYON_SURESI_DOLMUS_002",
            ),
        ],
    )
    (hedef / "anormal_dfir.ccache").write_bytes(anormal)

    print(f"[+] 3 adet sentetik Kerberos v4 (.ccache) dosyası '{hedef}' klasörüne üretildi:")
    for ad in ["standart_2parca.ccache", "coklu_3parca_spn.ccache", "anormal_dfir.ccache"]:
        boyut = (hedef / ad).stat().st_size
        print(f"    - {ad:<28} ({boyut} bayt)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
