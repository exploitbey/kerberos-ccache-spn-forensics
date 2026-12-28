/*
 * ccache_okuyucu.c — Sıfır Bağımlılıklı C11 Big-Endian Kerberos v5 (.ccache) Okuyucusu
 * Yazar: expo
 *
 * MIT Kerberos v5 .ccache v3 (0x0503) ve v4 (0x0504) dosyalarını harici bir kütüphane
 * olmadan doğrudan ham Big-Endian bayt akışından, her okumadan önce sıkı sınır
 * kontrolü (bounds check) yaparak ayrıştırır.
 *
 * Derleme:
 *   gcc -std=c11 -Wall -Wextra -O2 -o ccache_okuyucu ccache_okuyucu.c
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CCACHE_SURUM_V3 0x0503U
#define CCACHE_SURUM_V4 0x0504U
#define MAX_METIN_UZ    512U

typedef struct {
    const uint8_t *veri;
    size_t boyut;
    size_t imlec;
} Okuyucu;

static int kalan_var_mi(const Okuyucu *ok, size_t n) {
    return (ok->imlec <= ok->boyut) && (n <= ok->boyut - ok->imlec);
}

static int u8_oku(Okuyucu *ok, uint8_t *cikti) {
    if (!kalan_var_mi(ok, 1)) return 0;
    *cikti = ok->veri[ok->imlec++];
    return 1;
}

static int be16_oku(Okuyucu *ok, uint16_t *cikti) {
    if (!kalan_var_mi(ok, 2)) return 0;
    *cikti = ((uint16_t)ok->veri[ok->imlec] << 8) |
             ((uint16_t)ok->veri[ok->imlec + 1]);
    ok->imlec += 2;
    return 1;
}

static int be32_oku(Okuyucu *ok, uint32_t *cikti) {
    if (!kalan_var_mi(ok, 4)) return 0;
    *cikti = ((uint32_t)ok->veri[ok->imlec] << 24) |
             ((uint32_t)ok->veri[ok->imlec + 1] << 16) |
             ((uint32_t)ok->veri[ok->imlec + 2] << 8) |
             ((uint32_t)ok->veri[ok->imlec + 3]);
    ok->imlec += 4;
    return 1;
}

static int bayt_atla(Okuyucu *ok, size_t n) {
    if (!kalan_var_mi(ok, n)) return 0;
    ok->imlec += n;
    return 1;
}

static int octet_metin_oku(Okuyucu *ok, char *hedef, size_t hedef_boyut) {
    uint32_t uzunluk = 0;
    if (!be32_oku(ok, &uzunluk)) return 0;
    if (!kalan_var_mi(ok, uzunluk)) return 0;

    size_t kopya = (uzunluk < hedef_boyut - 1) ? uzunluk : (hedef_boyut - 1);
    if (kopya > 0) {
        memcpy(hedef, ok->veri + ok->imlec, kopya);
    }
    hedef[kopya] = '\0';
    ok->imlec += uzunluk;
    return 1;
}

static int principal_oku(Okuyucu *ok, char *tam_ad, size_t tam_boyut, uint32_t *parca_sayisi) {
    uint32_t ad_tipi = 0;
    uint32_t bilesen_sayisi = 0;
    char realm[256];
    char bilesen[256];

    if (!be32_oku(ok, &ad_tipi)) return 0;
    if (!be32_oku(ok, &bilesen_sayisi)) return 0;
    if (bilesen_sayisi > 64) return 0; /* Bozuk/kötü niyetli dosya koruması */
    if (!octet_metin_oku(ok, realm, sizeof(realm))) return 0;

    size_t pos = 0;
    tam_ad[0] = '\0';

    for (uint32_t i = 0; i < bilesen_sayisi; i++) {
        if (!octet_metin_oku(ok, bilesen, sizeof(bilesen))) return 0;
        if (i > 0 && pos + 1 < tam_boyut) {
            tam_ad[pos++] = '/';
        }
        size_t len = strlen(bilesen);
        size_t alan = (pos < tam_boyut - 1) ? (tam_boyut - 1 - pos) : 0;
        size_t ekle = (len < alan) ? len : alan;
        if (ekle > 0) {
            memcpy(tam_ad + pos, bilesen, ekle);
            pos += ekle;
        }
    }

    if (pos + 1 < tam_boyut) {
        tam_ad[pos++] = '@';
    }
    size_t rlen = strlen(realm);
    size_t ralan = (pos < tam_boyut - 1) ? (tam_boyut - 1 - pos) : 0;
    size_t rekle = (rlen < ralan) ? rlen : ralan;
    if (rekle > 0) {
        memcpy(tam_ad + pos, realm, rekle);
        pos += rekle;
    }
    tam_ad[pos] = '\0';

    if (parca_sayisi) *parca_sayisi = bilesen_sayisi;
    return 1;
}

static const char *etype_adi(uint16_t etype) {
    switch (etype) {
        case 17: return "AES128-CTS-HMAC-SHA1-96";
        case 18: return "AES256-CTS-HMAC-SHA1-96";
        case 23: return "RC4-HMAC";
        case 24: return "RC4-HMAC-EXP";
        default: return "DIGER";
    }
}

static uint8_t *dosyayi_yukle(const char *yol, size_t *boyut_cikti) {
    FILE *fp = fopen(yol, "rb");
    if (!fp) {
        perror("[-] Dosya acilamadi");
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long uzunluk = ftell(fp);
    if (uzunluk <= 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    uint8_t *tampon = (uint8_t *)malloc((size_t)uzunluk);
    if (!tampon) {
        fclose(fp);
        return NULL;
    }
    if (fread(tampon, 1, (size_t)uzunluk, fp) != (size_t)uzunluk) {
        free(tampon);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    *boyut_cikti = (size_t)uzunluk;
    return tampon;
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Kullanim: %s <dosya.ccache>\n", argv[0]);
        return 1;
    }

    size_t boyut = 0;
    uint8_t *veri = dosyayi_yukle(argv[1], &boyut);
    if (!veri) return 1;

    Okuyucu ok = { .veri = veri, .boyut = boyut, .imlec = 0 };
    uint16_t surum = 0;

    if (!be16_oku(&ok, &surum) || (surum != CCACHE_SURUM_V3 && surum != CCACHE_SURUM_V4)) {
        fprintf(stderr, "[-] Desteklenmeyen veya gecersiz ccache surumu: 0x%04X\n", surum);
        free(veri);
        return 1;
    }

    if (surum == CCACHE_SURUM_V4) {
        uint16_t header_uz = 0;
        if (!be16_oku(&ok, &header_uz) || !bayt_atla(&ok, header_uz)) {
            fprintf(stderr, "[-] Gecersiz v4 header uzunlugu.\n");
            free(veri);
            return 1;
        }
    }

    char varsayilan[MAX_METIN_UZ];
    uint32_t vp_parca = 0;
    if (!principal_oku(&ok, varsayilan, sizeof(varsayilan), &vp_parca)) {
        fprintf(stderr, "[-] Varsayilan principal okunamadi.\n");
        free(veri);
        return 1;
    }

    printf("==========================================================================\n");
    printf("C11 BIG-ENDIAN CCACHE OKUYUCU: %s (%zu bayt)\n", argv[1], boyut);
    printf("==========================================================================\n");
    printf("[*] Format Surumu        : 0x%04X (MIT krb5 ccache v%u)\n",
           surum, (surum == CCACHE_SURUM_V4) ? 4U : 3U);
    printf("[*] Varsayilan Principal : %s\n", varsayilan);
    printf("--------------------------------------------------------------------------\n");

    int kayit_no = 0;
    while (ok.imlec < ok.boyut) {
        char istemci[MAX_METIN_UZ];
        char sunucu[MAX_METIN_UZ];
        uint32_t istemci_parca = 0;
        uint32_t sunucu_parca = 0;
        uint16_t keytype = 0, etype_v3 = 0;
        uint32_t key_uz = 0, t_auth = 0, t_bas = 0, t_bit = 0, t_yen = 0;
        uint8_t is_skey = 0;
        uint32_t bayraklar = 0, adres_say = 0, authdata_say = 0;
        uint32_t bilet_uz = 0, ikinci_bilet_uz = 0;

        if (!principal_oku(&ok, istemci, sizeof(istemci), &istemci_parca) ||
            !principal_oku(&ok, sunucu, sizeof(sunucu), &sunucu_parca) ||
            !be16_oku(&ok, &keytype) ||
            (surum == CCACHE_SURUM_V3 && !be16_oku(&ok, &etype_v3)) ||
            !be32_oku(&ok, &key_uz) || !bayt_atla(&ok, key_uz) ||
            !be32_oku(&ok, &t_auth) || !be32_oku(&ok, &t_bas) ||
            !be32_oku(&ok, &t_bit)  || !be32_oku(&ok, &t_yen) ||
            !u8_oku(&ok, &is_skey)  || !be32_oku(&ok, &bayraklar) ||
            !be32_oku(&ok, &adres_say)) {
            fprintf(stderr, "[-] Bilet #%d basligi bozuk veya kirpilmis.\n", kayit_no + 1);
            free(veri);
            return 1;
        }

        for (uint32_t i = 0; i < adres_say; i++) {
            uint16_t tip = 0;
            uint32_t uz = 0;
            if (!be16_oku(&ok, &tip) || !be32_oku(&ok, &uz) || !bayt_atla(&ok, uz)) {
                fprintf(stderr, "[-] Adres alani okunamadi.\n");
                free(veri);
                return 1;
            }
        }

        if (!be32_oku(&ok, &authdata_say)) {
            fprintf(stderr, "[-] Authdata sayisi okunamadi.\n");
            free(veri);
            return 1;
        }
        for (uint32_t i = 0; i < authdata_say; i++) {
            uint16_t tip = 0;
            uint32_t uz = 0;
            if (!be16_oku(&ok, &tip) || !be32_oku(&ok, &uz) || !bayt_atla(&ok, uz)) {
                fprintf(stderr, "[-] Authdata alani okunamadi.\n");
                free(veri);
                return 1;
            }
        }

        if (!be32_oku(&ok, &bilet_uz) || !bayt_atla(&ok, bilet_uz) ||
            !be32_oku(&ok, &ikinci_bilet_uz) || !bayt_atla(&ok, ikinci_bilet_uz)) {
            fprintf(stderr, "[-] Bilet govdesi sinir disi veya kirpilmis.\n");
            free(veri);
            return 1;
        }

        kayit_no++;
        uint16_t etkin_etype = (surum == CCACHE_SURUM_V3 && etype_v3 != 0) ? etype_v3 : keytype;
        double omur_saat = (t_bit >= t_bas) ? ((double)(t_bit - t_bas) / 3600.0) : -1.0;

        printf("[Bilet #%d]\n", kayit_no);
        printf("  Istemci   : %s\n", istemci);
        printf("  Sunucu    : %s (%u bilesen)\n", sunucu, sunucu_parca);
        if (sunucu_parca >= 3) {
            printf("  [!] 3 PARCALI SPN (MS-KILE): Eski araclar (split('@')[1]) burada cokebilir!\n");
        }
        printf("  Sifreleme : %u (%s) | Anahtar: %u B | Bilet: %u B\n",
               etkin_etype, etype_adi(etkin_etype), key_uz, bilet_uz);
        printf("  Omur/Flag : %.1f saat | Flags=0x%08X\n", omur_saat, bayraklar);
        printf("--------------------------------------------------------------------------\n");
    }

    printf("[+] Toplam %d adet bilet basariyla ayristirildi.\n", kayit_no);
    free(veri);
    return 0;
}
