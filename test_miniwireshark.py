import pytest
from miniwireshark import avkoda_ethernet, avkoda_ipv4, avkoda_icmp, avkoda_udp

ETHERNET = bytes.fromhex("020000000210" "020000000110" "0800") + b"resten"


class TestEthernet:
    def test_mac_adresser(self):
        mottagare, avsandare, typ, resten = avkoda_ethernet(ETHERNET)
        assert mottagare == "02:00:00:00:02:10"
        assert avsandare == "02:00:00:00:01:10"


    def test_typ_ar_ipv4(self):
        mottagare, avsandare, typ, resten = avkoda_ethernet(ETHERNET)
        assert typ == 0x0800


    def test_resten(self):
        mottagare, avsandare, typ, resten = avkoda_ethernet(ETHERNET)
        assert resten == b"resten"


IPV4 = bytes.fromhex(
    "45000054"   # byte 0–3: version/längd, tjänstetyp, total längd
    "00004000"   # byte 4–7: fragmentering
    "4001"       # byte 8–9: TTL och protokoll
    "0000"       # byte 10–11: kontrollsumma
    "0a00010a"   # byte 12–15: källadress
    "0a00020a"   # byte 16–19: måladress
) + b"resten"


class TestIpv4:
    def test_version_och_langd(self):
        version, langd, ttl, protokoll, kalla, mal, resten = avkoda_ipv4(IPV4)
        assert version == 4
        assert langd == 20

    def test_ttl_och_protokoll(self):
        version, langd, ttl, protokoll, kalla, mal, resten = avkoda_ipv4(IPV4)
        assert ttl == 64
        assert protokoll == 1

    def test_adresser(self):
        version, langd, ttl, protokoll, kalla, mal, resten = avkoda_ipv4(IPV4)
        assert kalla == "10.0.1.10"
        assert mal == "10.0.2.10"

    def test_resten(self):
        version, langd, ttl, protokoll, kalla, mal, resten = avkoda_ipv4(IPV4)
        assert resten == b"resten"


ICMP_PING = bytes.fromhex(
    "08"     # byte 0: typ 8 (Echo request)
    "00"     # byte 1: kod 0
    "0000"   # byte 2–3: kontrollsumma (nollor i testet)
    "1234"   # byte 4–5: ID
    "0001"   # byte 6–7: sekvensnummer
) + b"hej"


class TestIcmp:
    def test_typ_och_kod(self):
        typ, kod = avkoda_icmp(ICMP_PING)
        assert typ == 8
        assert kod == 0

UDP_DNS = bytes.fromhex(
    "d431"   # byte 0–1: källport 54321
    "0035"   # byte 2–3: målport 53 (DNS)
    "0014"   # byte 4–5: längd 20 (8 byte rubrik + 12 byte data)
    "0000"   # byte 6–7: kontrollsumma (nollor i testet)
) + b"exempeldata!"

class TestUdp:
    def test_kalla_och_mal(self):
        kalla, mal, langd, kontrollsumma, resten = avkoda_udp(UDP_DNS)
        assert kalla == 54321
        assert mal == 53
        assert langd == 20
        assert kontrollsumma == 0
        assert resten == b"exempeldata!"

