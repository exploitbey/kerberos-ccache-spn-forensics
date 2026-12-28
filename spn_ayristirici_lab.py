#!/usr/bin/env python3
"""
spn_ayristirici_lab.py — MS-KILE 3 Parçalı SPN Ayrıştırıcı Hatası ve Güvenli Çözüm Labı
Yazar: expo

Impacket (<= v0.13.1) ccache.py içindeki klasik anySPN karşılaştırma hatasının
neden 3 parçalı MS-KILE SPN'lerinde (ör. LDAP/dc01.alt.ornek.local/alt.ornek.local@REALM)
'IndexError: list index out of range' ürettiğini ve ardındaki geçerli biletlerin
okunmasını nasıl tamamen bloke ettiğini canlı gösterir.

Ardından MS-KILE formatına tam uyumlu spn_guvenli_coz() fonksiyonuyla aynı örnekleri
sorunsuz ayrıştırır.

Kullanım:
    python3 spn_ayristirici_lab.py
"""

import sys


def impacket_eski_spn_coz(spn: str) -> str:
    """
    Hatalı eski ayrıştırma mantığının birebir karşılığı:
      spn.upper().split('/')[1].split('@')[0].split(':')[0] + '@' +
      spn.upper().split('/')[1].split('@')[1]

    3 parçalı SPN geldiğinde split('/')[1] yalnızca hostname döndürür;
    '@REALM' kısmı split('/')[2] içinde kaldığı için split('@')[1] IndexError fırlatır!
    """
    buyuk = spn.upper()
    if "/" not in buyuk:
        return buyuk
    orta_parca = buyuk.split("/")[1]
    return orta_parca.split("@")[0].split(":")[0] + "@" + orta_parca.split("@")[1]


def spn_guvenli_coz(spn: str) -> dict:
    """
    MS-KILE spesifikasyonuna tam uyumlu SPN ayrıştırıcısı:
      SPN = serviceclass "/" hostname [":"port] ["/" servicename] ["@" REALM]
    """
    temiz = spn.strip()
    if "@" in temiz:
        govde, realm = temiz.rsplit("@", 1)
    else:
        govde, realm = temiz, ""

    bilesenler = govde.split("/")
    parca_sayisi = len(bilesenler)

    servis_sinifi = ""
    sunucu_ham = ""
    servis_adi = ""

    if parca_sayisi == 1:
        sunucu_ham = bilesenler[0]
    elif parca_sayisi == 2:
        servis_sinifi, sunucu_ham = bilesenler
    else:
        servis_sinifi = bilesenler[0]
        sunucu_ham = bilesenler[1]
        servis_adi = "/".join(bilesenler[2:])

    if ":" in sunucu_ham:
        sunucu, port = sunucu_ham.rsplit(":", 1)
    else:
        sunucu, port = sunucu_ham, ""

    return {
        "ham": spn,
        "parca_sayisi": parca_sayisi,
        "servis_sinifi": servis_sinifi,
        "sunucu": sunucu,
        "port": port,
        "servis_adi": servis_adi,
        "realm": realm.upper(),
        "karsilastirma_anahtari": f"{sunucu.upper()}@{realm.upper()}" if realm else sunucu.upper(),
    }


def main() -> int:
    test_spnler = [
        "cifs/dosya01.ornek.local@ORNEK.LOCAL",
        "HTTP/web01.ornek.local:8443@ORNEK.LOCAL",
        "LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL",
        "LDAP/dc01.ornek.local:389/ornek.local@ORNEK.LOCAL",
        "US-MGMT$@ORNEK.LOCAL",
    ]

    print("=" * 92)
    print("MS-KILE SPN AYRIŞTIRICI KARŞILAŞTIRMASI: ESKİ (HATALI) vs GÜVENLİ (STANDART UYUMLU)")
    print("=" * 92)
    for spn in test_spnler:
        print(f"[*] Girdi SPN : {spn}")
        try:
            eski = impacket_eski_spn_coz(spn)
            print(f"    Eski Yöntem    : [+] {eski}")
        except IndexError as hata:
            print(f"    Eski Yöntem    : [!] ÇÖKTÜ -> IndexError: {hata}")

        yeni = spn_guvenli_coz(spn)
        port_metin = f":{yeni['port']}" if yeni["port"] else ""
        servis_metin = f" | servis_adi='{yeni['servis_adi']}'" if yeni["servis_adi"] else ""
        print(
            f"    Güvenli Yöntem : [+] ({yeni['parca_sayisi']} parça) "
            f"sınıf='{yeni['servis_sinifi']}' sunucu='{yeni['sunucu']}{port_metin}'"
            f"{servis_metin} realm='{yeni['realm']}' -> {yeni['karsilastirma_anahtari']}"
        )
        print("-" * 92)

    # Sıralı önbellek taraması ("zehirli hap" / poison-pill etkisi) gösterimi
    ornek_onbellek = [
        "LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL",  # Sıra 0 (3 parçalı SPN)
        "krbtgt/ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL",                     # Sıra 1 (Geçerli TGT!)
    ]
    print("[*] Sıralı Önbellek Taraması Simülasyonu (2 bilet):")
    eski_bulunan = 0
    try:
        for i, spn in enumerate(ornek_onbellek):
            _ = impacket_eski_spn_coz(spn)
            eski_bulunan += 1
            print(f"    Eski döngü [#{i}] okundu.")
    except IndexError:
        print(
            f"    [!] Eski döngü #0 indeksindeki 3 parçalı SPN'de çöktü! "
            f"Arkasındaki geçerli TGT'ye hiç ulaşılamadı (okunan={eski_bulunan}/2)."
        )

    yeni_sonuclar = [spn_guvenli_coz(s)["karsilastirma_anahtari"] for s in ornek_onbellek]
    print(f"    [+] Güvenli döngü tüm biletleri sorunsuz ayrıştırdı ({len(yeni_sonuclar)}/2): {yeni_sonuclar}")
    print("=" * 92)
    return 0


if __name__ == "__main__":
    sys.exit(main())
