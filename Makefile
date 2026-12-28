# Makefile — Kerberos v5 (.ccache) İkili Mimarisi, 3 Parçalı SPN ve DFIR Denetim Labı
# Yazar: expo

CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2
PYTHON = python3

.PHONY: all test audit clean

all: ccache_okuyucu

ccache_okuyucu: ccache_okuyucu.c
	$(CC) $(CFLAGS) -o $@ $<

test: all
	$(PYTHON) ccache_test_uretici.py test_biletleri
	$(PYTHON) spn_ayristirici_lab.py
	./ccache_okuyucu test_biletleri/standart_2parca.ccache
	./ccache_okuyucu test_biletleri/coklu_3parca_spn.ccache
	./ccache_okuyucu test_biletleri/anormal_dfir.ccache

# Not: Denetci anomali tespit ettiginde bilerek exit code 2 dondurur (maskeleme yok).
audit:
	$(PYTHON) ccache_test_uretici.py test_biletleri
	$(PYTHON) ccache_dfir_denetci.py test_biletleri/standart_2parca.ccache
	$(PYTHON) ccache_dfir_denetci.py test_biletleri/coklu_3parca_spn.ccache
	$(PYTHON) ccache_dfir_denetci.py test_biletleri/anormal_dfir.ccache

clean:
	rm -rf ccache_okuyucu test_biletleri
