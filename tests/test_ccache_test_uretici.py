import struct
import sys
import time

import pytest

import ccache_test_uretici as uretici


class Akis:
    def __init__(self, veri):
        self.veri = veri
        self.imlec = 0

    def al(self, adet):
        parca = self.veri[self.imlec : self.imlec + adet]
        assert len(parca) == adet
        self.imlec += adet
        return parca

    def u8(self):
        return self.al(1)[0]

    def u16(self):
        return struct.unpack(">H", self.al(2))[0]

    def u32(self):
        return struct.unpack(">I", self.al(4))[0]

    def octet(self):
        return self.al(self.u32())

    def principal(self):
        ad_tipi = self.u32()
        bilesen_sayisi = self.u32()
        realm = self.octet().decode("utf-8")
        bilesenler = [self.octet().decode("utf-8") for _ in range(bilesen_sayisi)]
        return {"ad_tipi": ad_tipi, "realm": realm, "bilesenler": bilesenler}

    def kalan(self):
        return len(self.veri) - self.imlec


def _v4_coz(veri):
    ok = Akis(veri)
    surum = ok.u16()
    header_uz = ok.u16()
    header = ok.al(header_uz)
    varsayilan = ok.principal()
    kayitlar = []
    while ok.kalan():
        istemci = ok.principal()
        sunucu = ok.principal()
        etype = ok.u16()
        anahtar = ok.octet()
        auth = ok.u32()
        bas = ok.u32()
        bit = ok.u32()
        yen = ok.u32()
        is_skey = ok.u8()
        bayrak = ok.u32()
        adres_say = ok.u32()
        authdata_say = ok.u32()
        bilet = ok.octet()
        ikinci = ok.octet()
        kayitlar.append(
            {
                "istemci": istemci,
                "sunucu": sunucu,
                "etype": etype,
                "anahtar": anahtar,
                "authtime": auth,
                "starttime": bas,
                "endtime": bit,
                "renew_till": yen,
                "is_skey": is_skey,
                "bayraklar": bayrak,
                "adres_say": adres_say,
                "authdata_say": authdata_say,
                "bilet": bilet,
                "ikinci_bilet": ikinci,
            }
        )
    return {"surum": surum, "header": header, "varsayilan": varsayilan, "kayitlar": kayitlar}


def _uret(monkeypatch, tmp_path, hedef=None):
    klasor = tmp_path if hedef is None else hedef
    monkeypatch.setattr(sys, "argv", ["ccache_test_uretici.py", str(klasor)])
    return uretici.main()


def test_octet_string_paketle_uzunluk_on_ekler():
    assert uretici.octet_string_paketle(b"abc") == b"\x00\x00\x00\x03abc"


def test_octet_string_paketle_bos_veri():
    assert uretici.octet_string_paketle(b"") == b"\x00\x00\x00\x00"


def test_principal_paketle_geri_okunur():
    ham = uretici.principal_paketle(2, "ORNEK.LOCAL", ["LDAP", "dc01.ornek.local", "ornek.local"])
    ok = Akis(ham)
    assert ok.principal() == {
        "ad_tipi": 2,
        "realm": "ORNEK.LOCAL",
        "bilesenler": ["LDAP", "dc01.ornek.local", "ornek.local"],
    }
    assert ok.kalan() == 0


def test_principal_paketle_turkce_karakterleri_utf8_korur():
    ham = uretici.principal_paketle(1, "ÖRNEK.LOCAL", ["şube", "kullanıcı"])
    ok = Akis(ham)
    assert ok.principal() == {"ad_tipi": 1, "realm": "ÖRNEK.LOCAL", "bilesenler": ["şube", "kullanıcı"]}


def test_credential_v4_paketle_tek_etype_alanli_keyblock():
    anahtar = bytes(range(16))
    ham = uretici.credential_v4_paketle(
        "ORNEK.LOCAL",
        ["analist"],
        3,
        "ORNEK.LOCAL",
        ["cifs", "dosya01.ornek.local"],
        18,
        anahtar,
        1000,
        1000,
        46000,
        600000,
        0x40A00000,
        b"BILET",
    )
    ok = Akis(ham)
    assert ok.principal() == {"ad_tipi": 1, "realm": "ORNEK.LOCAL", "bilesenler": ["analist"]}
    assert ok.principal() == {"ad_tipi": 3, "realm": "ORNEK.LOCAL", "bilesenler": ["cifs", "dosya01.ornek.local"]}
    assert ok.u16() == 18
    assert ok.octet() == anahtar
    assert [ok.u32() for _ in range(4)] == [1000, 1000, 46000, 600000]
    assert ok.u8() == 0
    assert ok.u32() == 0x40A00000
    assert ok.u32() == 0
    assert ok.u32() == 0
    assert ok.octet() == b"BILET"
    assert ok.octet() == b""
    assert ok.kalan() == 0


def test_ccache_v4_insa_et_header_ve_varsayilan_principal():
    ham = uretici.ccache_v4_insa_et("ORNEK.LOCAL", ["analist"], [])
    assert ham[:2] == b"\x05\x04"
    assert ham[2:4] == b"\x00\x0c"
    assert struct.unpack(">HHII", ham[4:16]) == (1, 8, 0, 0)
    ok = Akis(ham)
    ok.al(2)
    header_uz = ok.u16()
    ok.al(header_uz)
    assert ok.principal() == {"ad_tipi": 1, "realm": "ORNEK.LOCAL", "bilesenler": ["analist"]}
    assert ok.kalan() == 0


def test_main_arguman_sayisi_yanlissa_1_doner(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["ccache_test_uretici.py"])
    assert uretici.main() == 1
    assert "Kullanım:" in capsys.readouterr().out


def test_main_fazla_arguman_verilirse_calismaz(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(sys, "argv", ["ccache_test_uretici.py", str(tmp_path), "fazla"])
    assert uretici.main() == 1
    assert list(tmp_path.iterdir()) == []


def test_main_uc_dosya_ve_mesaj_uretir(monkeypatch, tmp_path, capsys):
    assert _uret(monkeypatch, tmp_path) == 0
    dosyalar = {p.name: p.stat().st_size for p in tmp_path.iterdir()}
    assert dosyalar == {
        "standart_2parca.ccache": 245,
        "coklu_3parca_spn.ccache": 491,
        "anormal_dfir.ccache": 469,
    }
    cikti = capsys.readouterr().out
    for ad in dosyalar:
        assert ad in cikti


def test_main_olmayan_ic_klasoru_olusturur(monkeypatch, tmp_path):
    hedef = tmp_path / "alt" / "laboratuvar"
    assert _uret(monkeypatch, tmp_path, hedef) == 0
    assert (hedef / "standart_2parca.ccache").is_file()
    assert (hedef / "anormal_dfir.ccache").is_file()


def test_standart_ornek_temiz_iki_parcali_bilet(monkeypatch, tmp_path):
    _uret(monkeypatch, tmp_path)
    cozum = _v4_coz((tmp_path / "standart_2parca.ccache").read_bytes())
    assert cozum["surum"] == 0x0504
    assert cozum["varsayilan"] == {"ad_tipi": 1, "realm": "ORNEK.LOCAL", "bilesenler": ["analist"]}
    assert len(cozum["kayitlar"]) == 1
    bilet = cozum["kayitlar"][0]
    assert bilet["istemci"] == {"ad_tipi": 1, "realm": "ORNEK.LOCAL", "bilesenler": ["analist"]}
    assert bilet["sunucu"] == {"ad_tipi": 3, "realm": "ORNEK.LOCAL", "bilesenler": ["cifs", "dosya01.ornek.local"]}
    assert bilet["etype"] == 18
    assert bilet["anahtar"] == bytes((i * 7 + 3) & 0xFF for i in range(32))
    assert bilet["endtime"] - bilet["starttime"] == 10 * 3600
    assert bilet["renew_till"] - bilet["endtime"] == 7 * 86400 - 10 * 3600
    assert bilet["bayraklar"] == 0x40A00000
    assert bilet["adres_say"] == 0
    assert bilet["authdata_say"] == 0
    assert bilet["bilet"] == b"SENTETIK_KERBEROS_BILET_CIFS_001"
    assert bilet["ikinci_bilet"] == b""


def test_coklu_ornek_once_uc_parcali_sonra_tgt(monkeypatch, tmp_path):
    _uret(monkeypatch, tmp_path)
    cozum = _v4_coz((tmp_path / "coklu_3parca_spn.ccache").read_bytes())
    assert cozum["varsayilan"] == {"ad_tipi": 1, "realm": "ALT.ORNEK.LOCAL", "bilesenler": ["yonetici"]}
    ilk, ikinci = cozum["kayitlar"]
    assert ilk["sunucu"] == {
        "ad_tipi": 2,
        "realm": "ALT.ORNEK.LOCAL",
        "bilesenler": ["LDAP", "dc01.alt.ornek.local", "alt.ornek.local"],
    }
    assert ilk["etype"] == 18
    assert ilk["bayraklar"] == 0x40A00000
    assert ilk["bilet"] == b"SENTETIK_KERBEROS_BILET_LDAP_3PARCA_001"
    assert ikinci["sunucu"] == {
        "ad_tipi": 2,
        "realm": "ALT.ORNEK.LOCAL",
        "bilesenler": ["krbtgt", "ALT.ORNEK.LOCAL"],
    }
    assert ikinci["bayraklar"] == 0x40E00000
    assert ikinci["bilet"] == b"SENTETIK_KERBEROS_TGT_ALT_ORNEK_002"
    assert ikinci["endtime"] - ikinci["starttime"] == 10 * 3600


def test_anormal_ornek_dfir_aykiri_biletler_icerir(monkeypatch, tmp_path):
    once = int(time.time())
    _uret(monkeypatch, tmp_path)
    sonra = int(time.time())
    cozum = _v4_coz((tmp_path / "anormal_dfir.ccache").read_bytes())
    assert cozum["varsayilan"] == {"ad_tipi": 1, "realm": "ORNEK.LOCAL", "bilesenler": ["destek_hesabi"]}
    rc4, delegasyon = cozum["kayitlar"]
    assert rc4["sunucu"] == {
        "ad_tipi": 2,
        "realm": "ORNEK.LOCAL",
        "bilesenler": ["LDAP", "dc01.ornek.local:389", "ornek.local"],
    }
    assert rc4["etype"] == 23
    assert rc4["anahtar"] == bytes((i * 11 + 5) & 0xFF for i in range(16))
    assert rc4["endtime"] - rc4["starttime"] == 10 * 365 * 86400
    assert rc4["renew_till"] == rc4["endtime"]
    assert rc4["bayraklar"] == 0x40A00000
    assert rc4["bilet"] == b"SENTETIK_DFIR_ANOMALI_RC4_10YIL_001"
    assert delegasyon["sunucu"] == {
        "ad_tipi": 3,
        "realm": "ORNEK.LOCAL",
        "bilesenler": ["HOST", "web01.ornek.local"],
    }
    assert delegasyon["etype"] == 18
    assert delegasyon["endtime"] - delegasyon["starttime"] == 86400
    assert delegasyon["bayraklar"] == 0x40A40000
    assert once - 86400 <= delegasyon["endtime"] <= sonra - 86400
    assert once - 3600 <= delegasyon["renew_till"] <= sonra - 3600
    assert delegasyon["bilet"] == b"SENTETIK_DFIR_DELEGASYON_SURESI_DOLMUS_002"
