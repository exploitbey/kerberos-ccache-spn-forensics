#!/usr/bin/env python3
"""
ccache_dfir_denetci.py — Blue Team / DFIR Kerberos (.ccache v3/v4) Adli Bilişim Denetçisi
Yazar: expo

Harici bir araç (klist/impacket) çağırmadan MIT Kerberos v5 .ccache dosyalarını
ham Big-Endian bayt düzeyinde ayrıştırır ve aşağıdaki anomalileri raporlar:
  - [KRİTİK] ASIRI_BILET_OMRU   : 24 saati aşan bilet ömrü (Golden/Silver Ticket göstergesi)
  - [KRİTİK] ZAMAN_TUTARSIZLIGI : endtime <= starttime veya renew_till < endtime
  - [YÜKSEK] ZAYIF_SIFRELEME_RC4: etype=23 (RC4-HMAC legacy/downgrade göstergesi)
  - [YÜKSEK] UC_PARCALI_SPN     : MS-KILE 3+ parçalı SPN (multi-domain / parser riski)
  - [ORTA]   DELEGASYON_BAYRAGI : OK_AS_DELEGATE (0x00040000) bayrağı aktif
  - [ORTA]   SURESI_DOLMUS_BILET: endtime < mevcut zaman

Kullanım:
    python3 ccache_dfir_denetci.py <dosya.ccache> [--json]
"""

import argparse
import json
import struct
import sys
import time
from pathlib import Path

ETYPE_ADLARI = {
    17: "AES128-CTS-HMAC-SHA1-96",
    18: "AES256-CTS-HMAC-SHA1-96",
    23: "RC4-HMAC",
    24: "RC4-HMAC-EXP",
}

BAYRAK_HARITASI = [
    (0x40000000, "FORWARDABLE"),
    (0x10000000, "PROXIABLE"),
    (0x00800000, "RENEWABLE"),
    (0x00400000, "INITIAL"),
    (0x00200000, "PRE_AUTHENT"),
    (0x00040000, "OK_AS_DELEGATE"),
]


class GuvenliOkuyucu:
    def __init__(self, veri: bytes) -> None:
        self.veri = veri
        self.imlec = 0

    def _al(self, adet: int) -> bytes:
        if adet < 0 or self.imlec + adet > len(self.veri):
            raise ValueError(
                f"Sınır dışı okuma: ofset=0x{self.imlec:x}, istenen={adet}, toplam={len(self.veri)}"
            )
        parca = self.veri[self.imlec : self.imlec + adet]
        self.imlec += adet
        return parca

    def u8(self) -> int:
        return self._al(1)[0]

    def be16(self) -> int:
        return struct.unpack(">H", self._al(2))[0]

    def be32(self) -> int:
        return struct.unpack(">I", self._al(4))[0]

    def octet_bytes(self) -> bytes:
        uz = self.be32()
        return self._al(uz)

    def atla(self, adet: int) -> None:
        self._al(adet)

    def bitti_mi(self) -> bool:
        return self.imlec >= len(self.veri)


def principal_coz(ok: GuvenliOkuyucu) -> dict:
    ad_tipi = ok.be32()
    bilesen_sayisi = ok.be32()
    if bilesen_sayisi > 64:
        raise ValueError(f"Anormal principal bileşen sayısı: {bilesen_sayisi}")
    realm = ok.octet_bytes().decode("utf-8", errors="replace")
    bilesenler = [ok.octet_bytes().decode("utf-8", errors="replace") for _ in range(bilesen_sayisi)]
    return {
        "ad_tipi": ad_tipi,
        "realm": realm,
        "bilesenler": bilesenler,
        "tam_ad": f"{'/'.join(bilesenler)}@{realm}",
    }


def bayraklari_coz(deger: int) -> list[str]:
    return [ad for maske, ad in BAYRAK_HARITASI if deger & maske]


def ccache_denetle(dosya_yolu: Path) -> dict:
    veri = dosya_yolu.read_bytes()
    ok = GuvenliOkuyucu(veri)

    surum = ok.be16()
    if surum not in (0x0503, 0x0504):
        raise ValueError(f"Desteklenmeyen .ccache sürümü: 0x{surum:04X}")

    if surum == 0x0504:
        header_uz = ok.be16()
        ok.atla(header_uz)

    varsayilan = principal_coz(ok)
    simdi = int(time.time())
    biletler: list[dict] = []
    bulgular: list[dict] = []

    while not ok.bitti_mi():
        istemci = principal_coz(ok)
        sunucu = principal_coz(ok)

        keytype = ok.be16()
        etype_v3 = ok.be16() if surum == 0x0503 else 0
        etkin_etype = etype_v3 if (surum == 0x0503 and etype_v3 != 0) else keytype
        anahtar = ok.octet_bytes()

        auth_t = ok.be32()
        bas_t = ok.be32()
        bit_t = ok.be32()
        yen_t = ok.be32()
        _is_skey = ok.u8()
        bayrak = ok.be32()

        adres_say = ok.be32()
        for _ in range(adres_say):
            _atip = ok.be16()
            _ = ok.octet_bytes()

        authdata_say = ok.be32()
        for _ in range(authdata_say):
            _dtip = ok.be16()
            _ = ok.octet_bytes()

        bilet_veri = ok.octet_bytes()
        _ikinci_bilet = ok.octet_bytes()

        sira = len(biletler) + 1
        omur_sn = bit_t - bas_t
        omur_saat = round(omur_sn / 3600.0, 2)
        bayrak_adlari = bayraklari_coz(bayrak)

        biletler.append(
            {
                "sira": sira,
                "istemci": istemci["tam_ad"],
                "sunucu": sunucu["tam_ad"],
                "parca_sayisi": len(sunucu["bilesenler"]),
                "etype": etkin_etype,
                "etype_adi": ETYPE_ADLARI.get(etkin_etype, f"BILINMEYEN({etkin_etype})"),
                "anahtar_boyutu": len(anahtar),
                "bilet_boyutu": len(bilet_veri),
                "authtime": auth_t,
                "starttime": bas_t,
                "endtime": bit_t,
                "renew_till": yen_t,
                "omur_saat": omur_saat,
                "flags_hex": f"0x{bayrak:08X}",
                "flags": bayrak_adlari,
            }
        )

        # DFIR Anomali Kontrolleri
        if bit_t <= bas_t or (yen_t != 0 and yen_t < bit_t):
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "ZAMAN_TUTARSIZLIGI",
                    "bilet": sira,
                    "detay": f"Bilet #{sira} ({sunucu['tam_ad']}): geçersiz zaman aralığı.",
                }
            )
        elif omur_sn > 86400:
            bulgular.append(
                {
                    "seviye": "KRİTİK",
                    "kod": "ASIRI_BILET_OMRU",
                    "bilet": sira,
                    "detay": (
                        f"Bilet #{sira} ({sunucu['tam_ad']}): {omur_sn // 86400} gün "
                        f"({omur_saat} saat) ömür — Golden/Silver Ticket göstergesi!"
                    ),
                }
            )

        if etkin_etype == 23:
            bulgular.append(
                {
                    "seviye": "YÜKSEK",
                    "kod": "ZAYIF_SIFRELEME_RC4",
                    "bilet": sira,
                    "detay": f"Bilet #{sira} ({sunucu['tam_ad']}): RC4-HMAC (etype=23) tespit edildi.",
                }
            )

        if len(sunucu["bilesenler"]) >= 3:
            bulgular.append(
                {
                    "seviye": "YÜKSEK",
                    "kod": "UC_PARCALI_SPN",
                    "bilet": sira,
                    "detay": (
                        f"Bilet #{sira} ({sunucu['tam_ad']}): MS-KILE 3+ parçalı SPN "
                        "(çoklu domain forest / eski araç çökme riski)."
                    ),
                }
            )

        if bayrak & 0x00040000:
            bulgular.append(
                {
                    "seviye": "ORTA",
                    "kod": "DELEGASYON_BAYRAGI",
                    "bilet": sira,
                    "detay": f"Bilet #{sira} ({sunucu['tam_ad']}): OK_AS_DELEGATE bayrağı aktif.",
                }
            )

        if bit_t < simdi:
            bulgular.append(
                {
                    "seviye": "ORTA",
                    "kod": "SURESI_DOLMUS_BILET",
                    "bilet": sira,
                    "detay": f"Bilet #{sira} ({sunucu['tam_ad']}): geçerlilik süresi dolmuş.",
                }
            )

    return {
        "dosya": str(dosya_yolu),
        "boyut": len(veri),
        "surum": f"0x{surum:04X}",
        "varsayilan_principal": varsayilan["tam_ad"],
        "bilet_sayisi": len(biletler),
        "biletler": biletler,
        "durum": "TEMİZ" if not bulgular else "ŞÜPHELİ",
        "bulgular": bulgular,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Blue Team / DFIR Kerberos (.ccache v3/v4) Adli Bilişim Denetçisi"
    )
    parser.add_argument("hedef", type=Path, help="Denetlenecek .ccache dosyası")
    parser.add_argument("--json", action="store_true", help="SIEM/SOAR uyumlu JSON çıktısı ver")
    args = parser.parse_args()

    if not args.hedef.is_file():
        print(f"[-] Dosya bulunamadı: {args.hedef}", file=sys.stderr)
        return 1

    try:
        rapor = ccache_denetle(args.hedef)
    except (OSError, ValueError, struct.error) as hata:
        print(f"[-] CCACHE ayrıştırma hatası: {hata}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(rapor, ensure_ascii=False, indent=2))
    else:
        print("=" * 84)
        print(f"BLUE TEAM / DFIR — KERBEROS CCACHE DENETİMİ: {Path(rapor['dosya']).name}")
        print("=" * 84)
        print(f"[*] Sürüm / Boyut       : {rapor['surum']} | {rapor['boyut']} bayt")
        print(f"[*] Varsayılan Kimlik   : {rapor['varsayilan_principal']}")
        print(f"[*] Bilet Sayısı        : {rapor['bilet_sayisi']}")
        print("-" * 84)
        for b in rapor["biletler"]:
            print(
                f"  [Bilet #{b['sira']}] {b['sunucu']} | {b['etype_adi']} | "
                f"{b['omur_saat']} saat | {b['flags_hex']} ({', '.join(b['flags'])})"
            )
        print("-" * 84)
        print(f"[*] Durum: {rapor['durum']} | Toplam Bulgu: {len(rapor['bulgular'])}")
        for bul in rapor["bulgular"]:
            print(f"  [!] [{bul['seviye']}] {bul['kod']}: {bul['detay']}")
        if not rapor["bulgular"]:
            print("  [+] Anormal bilet ömrü, RC4 şifreleme, 3 parçalı SPN veya delegasyon tespit edilmedi.")
        print("=" * 84)

    return 2 if rapor["bulgular"] else 0


if __name__ == "__main__":
    sys.exit(main())
