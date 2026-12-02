"""Tester för TCP-handskakningen i handskakning.py.

Testerna byter ut sr1, send och AsyncSniffer mot låtsasversioner med
pytests monkeypatch. De låtsasfunktioner som ersätter send sparar
paketen, så att testerna kan kontrollera flaggor, seq och ack i det
programmet skulle ha skickat. Inget paket skickas ut i nätet och ingen
root behövs.
"""

from typing import ClassVar

import pytest
from scapy.layers.inet import ICMP, IP, TCP
from scapy.all import Packet, Raw

import handskakning

MAL = "10.0.2.10"
PORT = 8080
SPORT = 51234


@pytest.fixture
def skickade(monkeypatch: pytest.MonkeyPatch) -> list[Packet]:
    """Byt ut send mot en låtsasfunktion som sparar paketen i en lista.

    Returnerar listan, som fylls på när testet anropar funktioner som
    skickar paket.
    """
    paket_lista: list[Packet] = []
    monkeypatch.setattr(
        handskakning, "send", lambda paket, **kwargs: paket_lista.append(paket)
    )
    return paket_lista


class TestVisa:
    """Tester för raden som visa skriver ut."""

    def test_visar_adresser_flaggor_seq_och_ack(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollera att raden innehåller adresser, portar, flaggor, seq och ack."""
        paket = IP(src="10.0.1.10", dst=MAL) / TCP(
            sport=SPORT, dport=PORT, flags="SA", seq=1000, ack=2000
        )
        handskakning.visa(paket)
        utskrift = capsys.readouterr().out
        assert "10.0.1.10:51234" in utskrift
        assert "10.0.2.10:8080" in utskrift
        assert "flags=SA" in utskrift
        assert "seq=1000" in utskrift
        assert "ack=2000" in utskrift


class TestHandskaka:
    """Tester för handskaka med sr1 och send utbytta."""

    def test_inget_svar_ger_filtrerad(
        self, monkeypatch: pytest.MonkeyPatch, skickade: list[Packet]
    ) -> None:
        """Kontrollera att inget svar klassas som filtrerad."""
        monkeypatch.setattr(handskakning, "sr1", lambda *args, **kwargs: None)

        resultat = handskakning.handskaka(MAL, SPORT, PORT, timeout=1)

        assert resultat == ("filtrerad", None, None)

    def test_icmp_svar_ger_filtrerad(
        self, monkeypatch: pytest.MonkeyPatch, skickade: list[Packet]
    ) -> None:
        """Kontrollera att ett ICMP-svar utan TCP-lager klassas som filtrerad."""
        svar = IP(src=MAL) / ICMP(type=3, code=3)
        monkeypatch.setattr(handskakning, "sr1", lambda *args, **kwargs: svar)

        resultat = handskakning.handskaka(MAL, SPORT, PORT, timeout=1)

        assert resultat == ("filtrerad", None, None)

    def test_rst_ger_stangd(
        self, monkeypatch: pytest.MonkeyPatch, skickade: list[Packet]
    ) -> None:
        """Kontrollera att ett RST-ACK klassas som stängd och att inget ACK skickas."""
        svar = IP(src=MAL, dst="10.0.1.10") / TCP(
            sport=PORT, dport=SPORT, flags="RA", seq=0, ack=1001
        )
        monkeypatch.setattr(handskakning, "sr1", lambda *args, **kwargs: svar)

        resultat = handskakning.handskaka(MAL, SPORT, PORT, timeout=1)

        assert resultat == ("stängd", None, None)
        assert skickade == []

    def test_syn_ack_ger_oppen_och_skickar_ack(
        self, monkeypatch: pytest.MonkeyPatch, skickade: list[Packet]
    ) -> None:
        """Kontrollera att SYN-ACK ger öppen, rätt nästa nummer och ett korrekt ACK."""
        svar = IP(src=MAL, dst="10.0.1.10") / TCP(
            sport=PORT, dport=SPORT, flags="SA", seq=5000, ack=1001
        )
        monkeypatch.setattr(handskakning, "sr1", lambda *args, **kwargs: svar)

        status, nasta_seq, nasta_ack = handskakning.handskaka(
            MAL, SPORT, PORT, timeout=1
        )

        assert status == "öppen"
        assert nasta_seq == 1001
        assert nasta_ack == 5001
        ack = skickade[0]
        assert str(ack[TCP].flags) == "A"
        assert ack[TCP].seq == 1001
        assert ack[TCP].ack == 5001


class TestStangMedRst:
    """Tester för stang_med_rst med send utbytt."""

    def test_skickar_rst_med_ratt_seq(self, skickade: list[Packet]) -> None:
        """Kontrollera att ett RST skickas med klientens nästa sekvensnummer."""
        handskakning.stang_med_rst(MAL, SPORT, PORT, nasta_seq=1001)

        rst = skickade[0]
        assert str(rst[TCP].flags) == "R"
        assert rst[TCP].seq == 1001
        assert rst[TCP].dport == PORT


class FalskSniffer:
    """Låtsasversion av Scapys AsyncSniffer som aldrig lyssnar på nätet.

    Publika metoder:
        start: Gör ingenting.
        join: Gör ingenting.
        stop: Gör ingenting.

    Attribut:
        running: Alltid False, eftersom inget lyssnar.
        results: Paketen som sniffern låtsas ha fångat.
    """

    resultat: ClassVar[list[Packet]] = []

    def __init__(self, *args: object, **kwargs: object) -> None:
        """Skapa sniffern med de paket som ligger i klassens lista resultat.

        args, kwargs: allt som AsyncSniffer skulle ha fått, ignoreras.
        """
        self.running = False
        self.results = FalskSniffer.resultat

    def start(self) -> None:
        """Gör ingenting."""

    def join(self, timeout: float | None = None) -> None:
        """Gör ingenting.

        timeout: ignoreras.
        """

    def stop(self) -> None:
        """Gör ingenting."""


class TestStangMedFin:
    """Tester för stang_med_fin med send och AsyncSniffer utbytta."""

    def test_skickar_fin_och_kvitterar_serverns_fin(
        self, monkeypatch: pytest.MonkeyPatch, skickade: list[Packet]
    ) -> None:
        """Kontrollera att FIN skickas och att serverns FIN kvitteras med rätt nummer."""
        server_fin = IP(src=MAL, dst="10.0.1.10") / TCP(
            sport=PORT, dport=SPORT, flags="FA", seq=5001, ack=1002
        )
        monkeypatch.setattr(FalskSniffer, "resultat", [server_fin])
        monkeypatch.setattr(handskakning, "AsyncSniffer", FalskSniffer)
        monkeypatch.setattr(handskakning.time, "sleep", lambda sekunder: None)

        handskakning.stang_med_fin(
            MAL, SPORT, PORT, nasta_seq=1001, nasta_ack=5001, timeout=1
        )

        fin, sista = skickade
        assert str(fin[TCP].flags) == "FA"
        assert fin[TCP].seq == 1001
        assert fin[TCP].ack == 5001
        assert str(sista[TCP].flags) == "A"
        assert sista[TCP].seq == 1002
        assert sista[TCP].ack == 5002

    def test_inget_fin_fran_servern(
        self,
        monkeypatch: pytest.MonkeyPatch,
        skickade: list[Packet],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Kontrollera att ett meddelande skrivs ut när servern inte skickar FIN."""
        monkeypatch.setattr(FalskSniffer, "resultat", [])
        monkeypatch.setattr(handskakning, "AsyncSniffer", FalskSniffer)
        monkeypatch.setattr(handskakning.time, "sleep", lambda sekunder: None)

        handskakning.stang_med_fin(
            MAL, SPORT, PORT, nasta_seq=1001, nasta_ack=5001, timeout=1
        )

        assert "Servern skickade inget FIN." in capsys.readouterr().out
        assert len(skickade) == 1


class TestSkickaGet:
    """Tester för skicka_get med send utbytt."""

    def test_skickar_get_med_psh_ack(self, skickade: list[Packet]) -> None:
        """Kontrollera att förfrågan skickas med PSH-ACK och rätt seq och ack."""
        handskakning.skicka_get(MAL, SPORT, PORT, nasta_seq=1001, nasta_ack=5001)

        get = skickade[0]
        assert str(get[TCP].flags) == "PA"
        assert get[TCP].seq == 1001
        assert get[TCP].ack == 5001

    def test_forfragan_har_ratt_format(self, skickade: list[Packet]) -> None:
        """Kontrollera att förfrågan är HTTP/1.0 med Host och avslutande tom rad."""
        handskakning.skicka_get(MAL, SPORT, PORT, nasta_seq=1001, nasta_ack=5001)

        text = bytes(skickade[0][Raw].load)
        assert text.startswith(b"GET / HTTP/1.0\r\n")
        assert b"Host: 10.0.2.10\r\n" in text
        assert text.endswith(b"\r\n\r\n")

    def test_returnerar_seq_plus_antal_byte(self, skickade: list[Packet]) -> None:
        """Kontrollera att nästa seq blir nasta_seq plus antalet byte i förfrågan."""
        ny_seq = handskakning.skicka_get(
            MAL, SPORT, PORT, nasta_seq=1001, nasta_ack=5001
        )

        antal_byte = len(skickade[0][Raw].load)
        assert ny_seq == 1001 + antal_byte
