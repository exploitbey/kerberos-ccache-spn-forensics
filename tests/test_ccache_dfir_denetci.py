import struct
import sys
import time

import pytest

import ccache_dfir_denetci as denetci
import ccache_test_uretici as uretici


def _octet(veri):
    return struct.pack(">I", len(veri)) + veri


def _principal(realm, bilesenler, ad_tipi=1):
    govde = struct.pack(">II", ad_tipi, len(bilesenler)) + _octet(realm.encode("utf-8"))
    return govde + b"".join(_octet(parca.encode("utf-8")) for parca in bilesenler)


def _kayit(
    sunucu,
    *,
    etype=18,
    anahtar=b"K" * 32,
    auth=None,
    bas=None,
    bit=None,
    yen=0,
    bayrak=0,
    adresler=(),
    authdata=(),
    bilet=b"BILET",
    ikinci=b"",
    istemci=("analist",),
    istemci_realm="ORNEK.LOCAL",
    sunucu_realm="ORNEK.LOCAL",
    sunucu_tipi=2,
    v3_etype=None,
):
    if auth is None:
        auth = int(time.time())
    if bas is None:
        bas = auth
    if bit is None:
        bit = bas + 36000
    parcalar = [
        _principal(istemci_realm, list(istemci)),
        _principal(sunucu_realm, list(sunucu), sunucu_tipi),
        struct.pack(">H", etype),
    ]
    if v3_etype is not None:
        parcalar.append(struct.pack(">H", v3_etype))
    parcalar.extend(
        [
            _octet(anahtar),
            struct.pack(">IIII", auth, bas, bit, yen),
            struct.pack(">BI", 0, bayrak),
            struct.pack(">I", len(adresler)),
        ]
    )
    for tip, deger in adresler:
        parcalar.append(struct.pack(">H", tip) + _octet(deger))
    parcalar.append(struct.pack(">I", len(authdata)))
    for tip, deger in authdata:
        parcalar.append(struct.pack(">H", tip) + _octet(deger))
    parcalar.extend([_octet(bilet), _octet(ikinci)])
    return b"".join(parcalar)


def _ccache(kayitlar, *, surum=0x0504, varsayilan=("analist", "ORNEK.LOCAL")):
    bilesen, realm = varsayilan
    baslik = struct.pack(">H", surum)
    if surum == 0x0504:
        tag = struct.pack(">HHII", 1, 8, 0, 0)
        baslik += struct.pack(">H", len(tag)) + tag
    return baslik + _principal(realm, [bilesen]) + b"".join(kayitlar)


def _denetle(tmp_path, veri, ad="ornek.ccache"):
    yol = tmp_path / ad
    yol.write_bytes(veri)
    return denetci.ccache_denetle(yol)


def _kodlar(rapor):
    return [(bulgu["seviye"], bulgu["kod"], bulgu["bilet"]) for bulgu in rapor["bulgular"]]


@pytest.fixture
def ornekler(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["ccache_test_uretici.py", str(tmp_path)])
    assert uretici.main() == 0
    return tmp_path


def test_guvenli_okuyucu_temel_tipleri_okur():
    veri = struct.pack(">BHI", 7, 0x1234, 0xDEADBEEF) + _octet(b"abc") + b"xyz"
    ok = denetci.GuvenliOkuyucu(veri)
    assert ok.u8() == 7
    assert ok.be16() == 0x1234
    assert ok.be32() == 0xDEADBEEF
    assert ok.octet_bytes() == b"abc"
    ok.atla(2)
    assert not ok.bitti_mi()
    assert ok.u8() == ord("z")
    assert ok.bitti_mi()


def test_guvenli_okuyucu_bos_veride_bitti_doner():
    assert denetci.GuvenliOkuyucu(b"").bitti_mi()


def test_guvenli_okuyucu_sinir_asiminda_valueerror():
    ok = denetci.GuvenliOkuyucu(b"\x00\x01")
    with pytest.raises(ValueError, match="Sınır dışı okuma"):
        ok.be32()
    assert ok.imlec == 0


def test_guvenli_okuyucu_negatif_atlama_reddedilir():
    ok = denetci.GuvenliOkuyucu(b"abcd")
    with pytest.raises(ValueError, match="Sınır dışı okuma"):
        ok.atla(-1)
    assert ok.imlec == 0


def test_guvenli_okuyucu_octet_uzunlugu_veriyi_asarsa_hata_verir():
    ok = denetci.GuvenliOkuyucu(struct.pack(">I", 100) + b"kisa")
    with pytest.raises(ValueError, match="Sınır dışı okuma"):
        ok.octet_bytes()


def test_principal_coz_uc_parcali_sunucu():
    ham = _principal("ALT.ORNEK.LOCAL", ["LDAP", "dc01.alt.ornek.local", "alt.ornek.local"], ad_tipi=2)
    sonuc = denetci.principal_coz(denetci.GuvenliOkuyucu(ham))
    assert sonuc == {
        "ad_tipi": 2,
        "realm": "ALT.ORNEK.LOCAL",
        "bilesenler": ["LDAP", "dc01.alt.ornek.local", "alt.ornek.local"],
        "tam_ad": "LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL",
    }


def test_principal_coz_gecersiz_utf8_yerine_isaret_koyar():
    ham = struct.pack(">II", 1, 1) + _octet(b"\xff\xfe") + _octet(b"ok\xff")
    sonuc = denetci.principal_coz(denetci.GuvenliOkuyucu(ham))
    assert sonuc["realm"] == "\ufffd\ufffd"
    assert sonuc["bilesenler"] == ["ok\ufffd"]


def test_principal_coz_65_bileseni_reddeder():
    ham = struct.pack(">II", 1, 65)
    with pytest.raises(ValueError, match="Anormal principal bileşen sayısı: 65"):
        denetci.principal_coz(denetci.GuvenliOkuyucu(ham))


def test_principal_coz_64_bileseni_kabul_eder():
    bilesenler = [f"p{i}" for i in range(64)]
    ham = _principal("ORNEK.LOCAL", bilesenler)
    sonuc = denetci.principal_coz(denetci.GuvenliOkuyucu(ham))
    assert len(sonuc["bilesenler"]) == 64
    assert sonuc["tam_ad"] == "/".join(bilesenler) + "@ORNEK.LOCAL"


@pytest.mark.parametrize(
    ("deger", "beklenen"),
    [
        (0, []),
        (0x40000000, ["FORWARDABLE"]),
        (0x10000000, ["PROXIABLE"]),
        (0x00800000, ["RENEWABLE"]),
        (0x00400000, ["INITIAL"]),
        (0x00200000, ["PRE_AUTHENT"]),
        (0x00040000, ["OK_AS_DELEGATE"]),
        (0x40A40000, ["FORWARDABLE", "RENEWABLE", "PRE_AUTHENT", "OK_AS_DELEGATE"]),
    ],
)
def test_bayraklari_coz(deger, beklenen):
    assert denetci.bayraklari_coz(deger) == beklenen


def test_bayraklari_coz_bilinmeyen_bitleri_yok_sayar():
    assert denetci.bayraklari_coz(0xAF1BFFFF) == []
    assert denetci.bayraklari_coz(0xFFFFFFFF) == [
        "FORWARDABLE",
        "PROXIABLE",
        "RENEWABLE",
        "INITIAL",
        "PRE_AUTHENT",
        "OK_AS_DELEGATE",
    ]


def test_denetle_standart_ornek_temiz(ornekler):
    yol = ornekler / "standart_2parca.ccache"
    rapor = denetci.ccache_denetle(yol)
    assert rapor["dosya"] == str(yol)
    assert rapor["boyut"] == 245
    assert rapor["surum"] == "0x0504"
    assert rapor["varsayilan_principal"] == "analist@ORNEK.LOCAL"
    assert rapor["bilet_sayisi"] == 1
    assert rapor["durum"] == "TEMİZ"
    assert rapor["bulgular"] == []
    bilet = rapor["biletler"][0]
    assert bilet["sira"] == 1
    assert bilet["istemci"] == "analist@ORNEK.LOCAL"
    assert bilet["sunucu"] == "cifs/dosya01.ornek.local@ORNEK.LOCAL"
    assert bilet["parca_sayisi"] == 2
    assert bilet["etype"] == 18
    assert bilet["etype_adi"] == "AES256-CTS-HMAC-SHA1-96"
    assert bilet["anahtar_boyutu"] == 32
    assert bilet["bilet_boyutu"] == len(b"SENTETIK_KERBEROS_BILET_CIFS_001")
    assert bilet["authtime"] == bilet["starttime"]
    assert bilet["endtime"] - bilet["starttime"] == 10 * 3600
    assert bilet["renew_till"] > bilet["endtime"]
    assert bilet["omur_saat"] == 10.0
    assert bilet["flags_hex"] == "0x40A00000"
    assert bilet["flags"] == ["FORWARDABLE", "RENEWABLE", "PRE_AUTHENT"]


def test_denetle_coklu_ornek_uc_parcali_spni_isaretler(ornekler):
    rapor = denetci.ccache_denetle(ornekler / "coklu_3parca_spn.ccache")
    assert rapor["varsayilan_principal"] == "yonetici@ALT.ORNEK.LOCAL"
    assert rapor["bilet_sayisi"] == 2
    assert rapor["durum"] == "ŞÜPHELİ"
    assert _kodlar(rapor) == [("YÜKSEK", "UC_PARCALI_SPN", 1)]
    detay = rapor["bulgular"][0]["detay"]
    assert "Bilet #1 (LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL)" in detay
    assert "MS-KILE 3+ parçalı SPN" in detay
    ldap, tgt = rapor["biletler"]
    assert ldap["parca_sayisi"] == 3
    assert ldap["sunucu"] == "LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL"
    assert ldap["anahtar_boyutu"] == 32
    assert tgt["parca_sayisi"] == 2
    assert tgt["sunucu"] == "krbtgt/ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL"
    assert tgt["flags"] == ["FORWARDABLE", "RENEWABLE", "INITIAL", "PRE_AUTHENT"]
    assert tgt["flags_hex"] == "0x40E00000"


def test_denetle_anormal_ornek_bes_bulgu_uretir(ornekler):
    rapor = denetci.ccache_denetle(ornekler / "anormal_dfir.ccache")
    assert rapor["varsayilan_principal"] == "destek_hesabi@ORNEK.LOCAL"
    assert rapor["bilet_sayisi"] == 2
    assert rapor["durum"] == "ŞÜPHELİ"
    assert _kodlar(rapor) == [
        ("KRİTİK", "ASIRI_BILET_OMRU", 1),
        ("YÜKSEK", "ZAYIF_SIFRELEME_RC4", 1),
        ("YÜKSEK", "UC_PARCALI_SPN", 1),
        ("ORTA", "DELEGASYON_BAYRAGI", 2),
        ("ORTA", "SURESI_DOLMUS_BILET", 2),
    ]
    detaylar = {bulgu["kod"]: bulgu["detay"] for bulgu in rapor["bulgular"]}
    assert "3650 gün (87600.0 saat)" in detaylar["ASIRI_BILET_OMRU"]
    assert "Golden/Silver Ticket göstergesi" in detaylar["ASIRI_BILET_OMRU"]
    assert "RC4-HMAC (etype=23)" in detaylar["ZAYIF_SIFRELEME_RC4"]
    assert "çoklu domain forest / eski araç çökme riski" in detaylar["UC_PARCALI_SPN"]
    assert "OK_AS_DELEGATE bayrağı aktif" in detaylar["DELEGASYON_BAYRAGI"]
    assert "geçerlilik süresi dolmuş" in detaylar["SURESI_DOLMUS_BILET"]
    rc4, delegasyon = rapor["biletler"]
    assert rc4["sunucu"] == "LDAP/dc01.ornek.local:389/ornek.local@ORNEK.LOCAL"
    assert rc4["etype_adi"] == "RC4-HMAC"
    assert rc4["anahtar_boyutu"] == 16
    assert rc4["omur_saat"] == 87600.0
    assert rc4["flags"] == ["FORWARDABLE", "RENEWABLE", "PRE_AUTHENT"]
    assert delegasyon["sunucu"] == "HOST/web01.ornek.local@ORNEK.LOCAL"
    assert delegasyon["parca_sayisi"] == 2
    assert delegasyon["etype_adi"] == "AES256-CTS-HMAC-SHA1-96"
    assert delegasyon["omur_saat"] == 24.0
    assert delegasyon["flags_hex"] == "0x40A40000"
    assert delegasyon["flags"] == ["FORWARDABLE", "RENEWABLE", "PRE_AUTHENT", "OK_AS_DELEGATE"]


def test_denetle_v3_ikinci_etype_alanini_kullanir(tmp_path):
    simdi = int(time.time())
    veri = _ccache(
        [_kayit(["cifs", "dosya01.ornek.local"], etype=18, v3_etype=23, auth=simdi, bit=simdi + 3600)],
        surum=0x0503,
    )
    rapor = _denetle(tmp_path, veri)
    assert rapor["surum"] == "0x0503"
    assert rapor["biletler"][0]["etype"] == 23
    assert rapor["biletler"][0]["etype_adi"] == "RC4-HMAC"
    assert _kodlar(rapor) == [("YÜKSEK", "ZAYIF_SIFRELEME_RC4", 1)]


def test_denetle_v3_sifir_ikinci_etypede_keytype_kullanilir(tmp_path):
    simdi = int(time.time())
    veri = _ccache(
        [_kayit(["cifs", "dosya01.ornek.local"], etype=18, v3_etype=0, auth=simdi, bit=simdi + 3600)],
        surum=0x0503,
    )
    rapor = _denetle(tmp_path, veri)
    assert rapor["surum"] == "0x0503"
    assert rapor["biletler"][0]["etype"] == 18
    assert rapor["durum"] == "TEMİZ"
    assert rapor["bulgular"] == []


def test_denetle_v3_basligi_yoktur_ve_bilet_okunur(tmp_path):
    simdi = int(time.time())
    veri = _ccache(
        [
            _kayit(["krbtgt", "ORNEK.LOCAL"], etype=18, v3_etype=18, auth=simdi, bit=simdi + 600, bayrak=0x00400000),
            _kayit(["HOST", "web01.ornek.local"], etype=17, v3_etype=17, auth=simdi, bit=simdi + 1200, bayrak=0),
        ],
        surum=0x0503,
        varsayilan=("yonetici", "ORNEK.LOCAL"),
    )
    rapor = _denetle(tmp_path, veri)
    assert rapor["varsayilan_principal"] == "yonetici@ORNEK.LOCAL"
    assert rapor["bilet_sayisi"] == 2
    assert rapor["biletler"][0]["flags"] == ["INITIAL"]
    assert rapor["biletler"][1]["sunucu"] == "HOST/web01.ornek.local@ORNEK.LOCAL"
    assert rapor["durum"] == "TEMİZ"


def test_denetle_omur_tam_24_saat_temizdir(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bas=simdi, bit=simdi + 86400)])
    rapor = _denetle(tmp_path, veri)
    assert rapor["biletler"][0]["omur_saat"] == 24.0
    assert rapor["bulgular"] == []
    assert rapor["durum"] == "TEMİZ"


def test_denetle_omur_24_saati_bir_saniye_asarsa_bulgu(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bas=simdi, bit=simdi + 86401)])
    rapor = _denetle(tmp_path, veri)
    assert _kodlar(rapor) == [("KRİTİK", "ASIRI_BILET_OMRU", 1)]
    detay = rapor["bulgular"][0]["detay"]
    assert "1 gün (24.0 saat)" in detay
    assert "cifs/dosya01.ornek.local@ORNEK.LOCAL" in detay


def test_denetle_bitis_baslangica_esitse_zaman_tutarsizligi(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], auth=simdi + 1000, bas=simdi + 1000, bit=simdi + 1000)])
    rapor = _denetle(tmp_path, veri)
    assert rapor["biletler"][0]["omur_saat"] == 0.0
    assert _kodlar(rapor) == [("KRİTİK", "ZAMAN_TUTARSIZLIGI", 1)]
    assert "geçersiz zaman aralığı" in rapor["bulgular"][0]["detay"]


def test_denetle_bitis_baslangictan_onceyse_asiri_omur_raporlanmaz(tmp_path):
    simdi = int(time.time())
    veri = _ccache(
        [_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bas=simdi + 5000, bit=simdi + 1000, yen=simdi + 9000)]
    )
    rapor = _denetle(tmp_path, veri)
    assert rapor["biletler"][0]["omur_saat"] == pytest.approx(-1.11)
    assert _kodlar(rapor) == [("KRİTİK", "ZAMAN_TUTARSIZLIGI", 1)]


def test_denetle_renew_till_bitisten_kucukse_zaman_tutarsizligi(tmp_path):
    simdi = int(time.time())
    veri = _ccache(
        [_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bas=simdi, bit=simdi + 3600, yen=simdi + 1800)]
    )
    rapor = _denetle(tmp_path, veri)
    assert _kodlar(rapor) == [("KRİTİK", "ZAMAN_TUTARSIZLIGI", 1)]


def test_denetle_renew_till_sifir_olan_bilet_tutarlidir(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bas=simdi, bit=simdi + 3600, yen=0)])
    rapor = _denetle(tmp_path, veri)
    assert rapor["biletler"][0]["renew_till"] == 0
    assert rapor["bulgular"] == []


def test_denetle_suresi_dolmus_bilet_orta_seviyede_raporlanir(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["HOST", "web01.ornek.local"], auth=simdi - 7200, bas=simdi - 7200, bit=simdi - 3600)])
    rapor = _denetle(tmp_path, veri)
    assert _kodlar(rapor) == [("ORTA", "SURESI_DOLMUS_BILET", 1)]
    assert rapor["durum"] == "ŞÜPHELİ"


def test_denetle_delegasyon_bayragi_tek_basina_bulgu(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["HOST", "web01.ornek.local"], auth=simdi, bit=simdi + 3600, bayrak=0x00040000)])
    rapor = _denetle(tmp_path, veri)
    assert _kodlar(rapor) == [("ORTA", "DELEGASYON_BAYRAGI", 1)]
    assert rapor["biletler"][0]["flags"] == ["OK_AS_DELEGATE"]


def test_denetle_adres_ve_authdata_alanlarini_atlar(tmp_path):
    simdi = int(time.time())
    veri = _ccache(
        [
            _kayit(
                ["cifs", "dosya01.ornek.local"],
                auth=simdi,
                bit=simdi + 3600,
                adresler=[(2, b"\x7f\x00\x00\x01"), (2, b"\x00" * 16)],
                authdata=[(1, b"kimlik"), (2, b"ek-veri")],
                bilet=b"X" * 120,
                ikinci=b"Y" * 9,
            ),
            _kayit(["HOST", "web01.ornek.local"], auth=simdi, bit=simdi + 3600, bilet=b"Z" * 7),
        ]
    )
    rapor = _denetle(tmp_path, veri)
    assert rapor["bilet_sayisi"] == 2
    assert rapor["biletler"][0]["bilet_boyutu"] == 120
    assert rapor["biletler"][1]["bilet_boyutu"] == 7
    assert rapor["durum"] == "TEMİZ"


def test_denetle_bilinmeyen_etype_kendi_adiyla_raporlanir(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], etype=99, auth=simdi, bit=simdi + 3600)])
    rapor = _denetle(tmp_path, veri)
    assert rapor["biletler"][0]["etype"] == 99
    assert rapor["biletler"][0]["etype_adi"] == "BILINMEYEN(99)"
    assert rapor["bulgular"] == []


def test_denetle_desteklenmeyen_surum_valueerror(tmp_path):
    veri = _ccache([], surum=0x0505)
    with pytest.raises(ValueError, match="Desteklenmeyen .ccache sürümü: 0x0505"):
        _denetle(tmp_path, veri)


def test_denetle_bos_dosya_valueerror(tmp_path):
    with pytest.raises(ValueError, match="Sınır dışı okuma"):
        _denetle(tmp_path, b"")


def test_denetle_kirpilmis_bilet_valueerror(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bit=simdi + 3600, bilet=b"B" * 40)])
    with pytest.raises(ValueError, match="Sınır dışı okuma"):
        _denetle(tmp_path, veri[:-5])


def test_denetle_sona_eklenen_cop_valueerror(tmp_path):
    simdi = int(time.time())
    veri = _ccache([_kayit(["cifs", "dosya01.ornek.local"], auth=simdi, bit=simdi + 3600)])
    with pytest.raises(ValueError, match="Sınır dışı okuma"):
        _denetle(tmp_path, veri + b"\x00\x01")


def test_denetle_sisman_bilesen_sayisi_valueerror(tmp_path):
    baslik = struct.pack(">HH", 0x0504, 12) + struct.pack(">HHII", 1, 8, 0, 0)
    veri = baslik + _principal("ORNEK.LOCAL", ["analist"]) + struct.pack(">II", 1, 65)
    with pytest.raises(ValueError, match="Anormal principal bileşen sayısı: 65"):
        _denetle(tmp_path, veri)


def test_denetle_sifir_biletli_ccache_temiz_doner(tmp_path):
    veri = _ccache([])
    rapor = _denetle(tmp_path, veri)
    assert rapor["bilet_sayisi"] == 0
    assert rapor["biletler"] == []
    assert rapor["durum"] == "TEMİZ"
    assert rapor["bulgular"] == []
