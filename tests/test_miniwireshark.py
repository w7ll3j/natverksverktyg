"""Tester för avkodningsfunktionerna i miniwireshark.py.

Avkodarna testas med påhittade bytes, byggda med bytes.fromhex eller
skrivna för hand. DNS-namnet och hantera testas med paket som Scapy
bygger. Inga paket fångas eller skickas, så testerna kräver varken
root eller nätverk.
"""

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from miniwireshark import (
    avkoda_dns_namn,
    avkoda_ethernet,
    avkoda_icmp,
    avkoda_ipv4,
    avkoda_tcp,
    avkoda_udp,
    hantera,
    visa_ethernet,
)

ETHERNET = (
    bytes.fromhex(
        # byte 0-5: mottagarens MAC
        "020000000210"
        # byte 6-11: avsändarens MAC
        "020000000110"
        # byte 12-13: typ (IPv4)
        "0800"
    )
    + b"resten"
)


class TestEthernet:
    """Tester för avkoda_ethernet med en ram med typen IPv4."""

    def test_mac_adresser(self) -> None:
        """Kontrollera att båda MAC-adresserna skrivs med kolon."""
        mottagare, avsandare, _typ, _resten = avkoda_ethernet(ETHERNET)
        assert mottagare == "02:00:00:00:02:10"
        assert avsandare == "02:00:00:00:01:10"

    def test_typ_ar_ipv4(self) -> None:
        """Kontrollera att typfältet tolkas som 0x0800."""
        _mottagare, _avsandare, typ, _resten = avkoda_ethernet(ETHERNET)
        assert typ == 0x0800

    def test_resten(self) -> None:
        """Kontrollera att resten börjar direkt efter de 14 byten."""
        _mottagare, _avsandare, _typ, resten = avkoda_ethernet(ETHERNET)
        assert resten == b"resten"


IPV4 = (
    bytes.fromhex(
        # byte 0-3: version/längd, tjänstetyp, total längd
        "45000054"
        # byte 4-7: fragmentering
        "00004000"
        # byte 8-9: TTL och protokoll
        "4001"
        # byte 10-11: kontrollsumma
        "0000"
        # byte 12-15: källadress
        "0a00010a"
        # byte 16-19: måladress
        "0a00020a"
    )
    + b"resten"
)


class TestIpv4:
    """Tester för avkoda_ipv4 med en IPv4-rubrik utan alterantiv."""

    def test_version_och_langd(self) -> None:
        """Kontrollera att byte 0 delas upp i version 4 och längd 20 byte."""
        version, langd, _ttl, _protokoll, _kalla, _mal, _resten = avkoda_ipv4(IPV4)
        assert version == 4
        assert langd == 20

    def test_ttl_och_protokoll(self) -> None:
        """Kontrollera att TTL blir 64 och protokollet 1 (ICMP)."""
        _version, _langd, ttl, protokoll, _kalla, _mal, _resten = avkoda_ipv4(IPV4)
        assert ttl == 64
        assert protokoll == 1

    def test_adresser(self) -> None:
        """Kontrollera att käll- och måladressen skrivs i punktform."""
        _version, _langd, _ttl, _protokoll, kalla, mal, _resten = avkoda_ipv4(IPV4)
        assert kalla == "10.0.1.10"
        assert mal == "10.0.2.10"

    def test_resten(self) -> None:
        """Kontrollera att resten börjar direkt efter rubriken."""
        _version, _langd, _ttl, _protokoll, _kalla, _mal, resten = avkoda_ipv4(IPV4)
        assert resten == b"resten"


ICMP_PING = (
    bytes.fromhex(
        # byte 0: typ 8 (Echo request)
        "08"
        # byte 1: kod 0
        "00"
        # byte 2-3: kontrollsumma (nollor i testet)
        "0000"
        # byte 4-5: ID
        "1234"
        # byte 6-7: sekvensnummer
        "0001"
    )
    + b"hej"
)


class TestIcmp:
    """Tester för avkoda_icmp med en ping-förfrågan."""

    def test_typ_och_kod(self) -> None:
        """Kontrollera att en ping-förfrågan får typ 8 och kod 0."""
        typ, kod = avkoda_icmp(ICMP_PING)
        assert typ == 8
        assert kod == 0


UDP_DNS = (
    bytes.fromhex(
        # byte 0-1: källport 54321
        "d431"
        # byte 2-3: målport 53 (DNS)
        "0035"
        # byte 4-5: längd 20 (8 byte rubrik + 12 byte data)
        "0014"
        # byte 6-7: kontrollsumma (nollor i testet)
        "0000"
    )
    + b"exempeldata!"
)


class TestUdp:
    """Tester för avkoda_udp med ett DNS-liknande datagram."""

    def test_alla_falt(self) -> None:
        """Kontrollera portar, längd, kontrollsumma och data i ett datagram."""
        kallport, malport, langd, kontrollsumma, resten = avkoda_udp(UDP_DNS)
        assert kallport == 54321
        assert malport == 53
        assert langd == 20
        assert kontrollsumma == 0
        assert resten == b"exempeldata!"


TCP_SYN = bytes.fromhex(
    # byte 0-1: källport 51234
    "c822"
    # byte 2-3: målport 8080
    "1f90"
    # byte 4-7: seq 1000
    "000003e8"
    # byte 8-11: ack 0
    "00000000"
    # byte 12: rubrikens längd 5 (× 4 = 20 byte) i vänstra halvan
    "50"
    # byte 13: flaggor, bara SYN (värde 2)
    "02"
    # byte 14-15: fönsterstorlek
    "faf0"
    # byte 16-17: kontrollsumma
    "0000"
    # byte 18-19: urgent-pekare
    "0000"
)

TCP_SYN_ACK = (
    bytes.fromhex(
        # byte 0-1: källport 8080 (servern svarar)
        "1f90"
        # byte 2-3: målport 51234
        "c822"
        # byte 4-7: seq 2000 (serverns eget startnummer)
        "000007d0"
        # byte 8-11: ack 1001 (klientens seq + 1)
        "000003e9"
        # byte 12: rubrikens längd 20 byte
        "50"
        # byte 13: flaggor, SYN + ACK (2 + 16 = 18 = 0x12)
        "12"
        # byte 14-15: fönsterstorlek
        "faf0"
        # byte 16-17: kontrollsumma
        "0000"
        # byte 18-19: urgent-pekare
        "0000"
    )
    + b"data"
)


class TestDns:
    """Tester för avkoda_dns_namn och utskriften av DNS-namn i hantera."""

    def test_tva_etiketter(self) -> None:
        """Kontrollerar att iths.se avkodas med punkt mellan etiketterna."""
        data = bytes(DNS(qd=DNSQR(qname="iths.se")))
        assert avkoda_dns_namn(data) == "iths.se"

    def test_tre_etiketter(self) -> None:
        """Kontrollerar att ett namn med underdomän avkodas helt."""
        data = bytes(DNS(qd=DNSQR(qname="www.iths.se")))
        assert avkoda_dns_namn(data) == "www.iths.se"

    def test_en_etikett(self) -> None:
        """Kontrollerar att ett namn utan punkt avkodas."""
        data = bytes(DNS(qd=DNSQR(qname="localhost")))
        assert avkoda_dns_namn(data) == "localhost"

    def test_kodat_for_hand(self) -> None:
        """Kontrollerar avkodningen mot byte som är skrivna för hand."""
        data = bytes(12) + b"\x04iths\x02se\x00"
        assert avkoda_dns_namn(data) == "iths.se"

    def test_kapat_namn(self) -> None:
        """Kontrollerar att ett namn som tar slut för tidigt ger IndexError."""
        data = bytes(12) + b"\x04it"
        with pytest.raises(IndexError):
            avkoda_dns_namn(data)

    def test_hantera_visar_dns_namn(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollerar att en DNS-fråga till port 53 visar namnet på raden."""
        paket = (
            Ether()
            / IP(src="10.0.1.10", dst="10.0.2.10")
            / UDP(sport=41234, dport=53)
            / DNS(qd=DNSQR(qname="www.iths.se"))
        )
        hantera(paket)
        utskrift = capsys.readouterr().out
        assert "DNS: www.iths.se" in utskrift

    def test_hantera_vanlig_udp_utan_dns(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollerar att UDP till en annan port inte får någon DNS-text."""
        paket = (
            Ether()
            / IP(src="10.0.1.10", dst="10.0.2.10")
            / UDP(sport=50617, dport=33434)
        )
        hantera(paket)
        utskrift = capsys.readouterr().out
        assert "UDP" in utskrift
        assert "DNS" not in utskrift


class TestTcp:
    """Tester för avkoda_tcp med ett SYN och ett SYN-ACK."""

    def test_syn(self) -> None:
        """Kontrollera alla fält i ett SYN utan data."""
        kallport, malport, seq, ack, flaggor, resten = avkoda_tcp(TCP_SYN)
        assert kallport == 51234
        assert malport == 8080
        assert seq == 1000
        assert ack == 0
        assert flaggor == "S"
        assert resten == b""

    def test_syn_ack(self) -> None:
        """Kontrollera alla fält i ett SYN-ACK med data efter rubriken."""
        kallport, malport, seq, ack, flaggor, resten = avkoda_tcp(TCP_SYN_ACK)
        assert kallport == 8080
        assert malport == 51234
        assert seq == 2000
        assert ack == 1001
        assert flaggor == "SA"
        assert resten == b"data"


class TestVisa:
    """Tester för detaljlägets utskrifter."""

    def test_visa_ethernet(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att Ethernet-lagret visar MAC-adresser och typnamn."""
        visa_ethernet("02:00:00:00:01:01", "02:00:00:00:01:10", 0x0800)
        utskrift = capsys.readouterr().out
        assert "Ethernet" in utskrift
        assert "02:00:00:00:01:10" in utskrift
        assert "IPv4 (0x0800)" in utskrift

    def test_visa_okänd_typ(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att Ethernet-lagret visar 'okänt' när
        typen inte är sparad.
        """
        visa_ethernet("02:00:00:00:01:01", "02:00:00:00:01:10", 0x88CC)
        utskrift = capsys.readouterr().out
        assert "okänd (0x88cc)" in utskrift
