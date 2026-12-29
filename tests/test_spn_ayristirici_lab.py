import pytest

import spn_ayristirici_lab as lab


def test_eski_cozucu_two_part_spn():
    assert lab.impacket_eski_spn_coz("cifs/dosya01.ornek.local@ORNEK.LOCAL") == "DOSYA01.ORNEK.LOCAL@ORNEK.LOCAL"


def test_eski_cozucu_strips_port():
    assert lab.impacket_eski_spn_coz("HTTP/web01.ornek.local:8443@ORNEK.LOCAL") == "WEB01.ORNEK.LOCAL@ORNEK.LOCAL"


def test_eski_cozucu_uppercases_lowercase_input():
    assert lab.impacket_eski_spn_coz("cifs/dosya01.ornek.local@ornek.local") == "DOSYA01.ORNEK.LOCAL@ORNEK.LOCAL"


def test_eski_cozucu_returns_realm_host_for_user_spn():
    assert lab.impacket_eski_spn_coz("US-MGMT$@ORNEK.LOCAL") == "US-MGMT$@ORNEK.LOCAL"


@pytest.mark.parametrize(
    "spn",
    [
        "LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL",
        "LDAP/dc01.ornek.local:389/ornek.local@ORNEK.LOCAL",
        "ldap/dc01.alt.ornek.local/alt.ornek.local@alt.ornek.local",
        "svc/host/extra/more@REALM.LOCAL",
    ],
)
def test_eski_cozucu_crashes_on_three_or_more_parts(spn):
    with pytest.raises(IndexError):
        lab.impacket_eski_spn_coz(spn)


def test_guvenli_coz_iki_parcali_spn():
    sonuc = lab.spn_guvenli_coz("cifs/dosya01.ornek.local@ORNEK.LOCAL")
    assert sonuc == {
        "ham": "cifs/dosya01.ornek.local@ORNEK.LOCAL",
        "parca_sayisi": 2,
        "servis_sinifi": "cifs",
        "sunucu": "dosya01.ornek.local",
        "port": "",
        "servis_adi": "",
        "realm": "ORNEK.LOCAL",
        "karsilastirma_anahtari": "DOSYA01.ORNEK.LOCAL@ORNEK.LOCAL",
    }


def test_guvenli_coz_portu_ayirir():
    sonuc = lab.spn_guvenli_coz("HTTP/web01.ornek.local:8443@ORNEK.LOCAL")
    assert sonuc["servis_sinifi"] == "HTTP"
    assert sonuc["sunucu"] == "web01.ornek.local"
    assert sonuc["port"] == "8443"
    assert sonuc["servis_adi"] == ""
    assert sonuc["karsilastirma_anahtari"] == "WEB01.ORNEK.LOCAL@ORNEK.LOCAL"


def test_guvenli_coz_uc_parcali_ldap_spn():
    sonuc = lab.spn_guvenli_coz("LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL")
    assert sonuc["parca_sayisi"] == 3
    assert sonuc["servis_sinifi"] == "LDAP"
    assert sonuc["sunucu"] == "dc01.alt.ornek.local"
    assert sonuc["port"] == ""
    assert sonuc["servis_adi"] == "alt.ornek.local"
    assert sonuc["realm"] == "ALT.ORNEK.LOCAL"
    assert sonuc["karsilastirma_anahtari"] == "DC01.ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL"


def test_guvenli_coz_uc_parcali_portlu_spn():
    sonuc = lab.spn_guvenli_coz("LDAP/dc01.ornek.local:389/ornek.local@ORNEK.LOCAL")
    assert sonuc["parca_sayisi"] == 3
    assert sonuc["servis_sinifi"] == "LDAP"
    assert sonuc["sunucu"] == "dc01.ornek.local"
    assert sonuc["port"] == "389"
    assert sonuc["servis_adi"] == "ornek.local"
    assert sonuc["karsilastirma_anahtari"] == "DC01.ORNEK.LOCAL@ORNEK.LOCAL"


def test_guvenli_coz_dort_parcali_servis_adini_birlestirir():
    sonuc = lab.spn_guvenli_coz("svc/host.ornek.local/ek/parca@ORNEK.LOCAL")
    assert sonuc["parca_sayisi"] == 4
    assert sonuc["servis_sinifi"] == "svc"
    assert sonuc["sunucu"] == "host.ornek.local"
    assert sonuc["servis_adi"] == "ek/parca"


def test_guvenli_coz_realm_yoksa_bos_doner():
    sonuc = lab.spn_guvenli_coz("cifs/dosya01.ornek.local")
    assert sonuc["realm"] == ""
    assert sonuc["servis_sinifi"] == "cifs"
    assert sonuc["sunucu"] == "dosya01.ornek.local"
    assert sonuc["karsilastirma_anahtari"] == "DOSYA01.ORNEK.LOCAL"


def test_guvenli_coz_kullanici_spn_tek_parca():
    sonuc = lab.spn_guvenli_coz("US-MGMT$@ORNEK.LOCAL")
    assert sonuc["parca_sayisi"] == 1
    assert sonuc["servis_sinifi"] == ""
    assert sonuc["sunucu"] == "US-MGMT$"
    assert sonuc["servis_adi"] == ""
    assert sonuc["realm"] == "ORNEK.LOCAL"
    assert sonuc["karsilastirma_anahtari"] == "US-MGMT$@ORNEK.LOCAL"


def test_guvenli_coz_realm_buyuk_harfe_cevrilir():
    sonuc = lab.spn_guvenli_coz("cifs/dosya01.ornek.local@ornek.local")
    assert sonuc["realm"] == "ORNEK.LOCAL"
    assert sonuc["karsilastirma_anahtari"] == "DOSYA01.ORNEK.LOCAL@ORNEK.LOCAL"
    assert sonuc["ham"] == "cifs/dosya01.ornek.local@ornek.local"


def test_guvenli_coz_bosluklari_temizler():
    sonuc = lab.spn_guvenli_coz("  cifs/dosya01.ornek.local@ORNEK.LOCAL  ")
    assert sonuc["servis_sinifi"] == "cifs"
    assert sonuc["sunucu"] == "dosya01.ornek.local"
    assert sonuc["realm"] == "ORNEK.LOCAL"


def test_guvenli_coz_host_adindaki_buyuk_harfi_korur():
    sonuc = lab.spn_guvenli_coz("LDAP/DC01.Alt.Ornek.Local/Alt.Ornek.Local@Alt.Ornek.Local")
    assert sonuc["sunucu"] == "DC01.Alt.Ornek.Local"
    assert sonuc["servis_adi"] == "Alt.Ornek.Local"
    assert sonuc["realm"] == "ALT.ORNEK.LOCAL"
    assert sonuc["karsilastirma_anahtari"] == "DC01.ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL"


def test_main_uctan_uca_cikti_ve_donus_kodu(capsys):
    kod = lab.main()
    cikti = capsys.readouterr().out
    assert kod == 0
    assert "ÇÖKTÜ -> IndexError" in cikti
    assert "okunan=0/2" in cikti
    assert "(2/2)" in cikti
    assert "LDAP/dc01.alt.ornek.local/alt.ornek.local@ALT.ORNEK.LOCAL" in cikti
    assert "['DC01.ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL', 'ALT.ORNEK.LOCAL@ALT.ORNEK.LOCAL']" in cikti
