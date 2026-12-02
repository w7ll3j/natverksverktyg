"""Tester för ARP-varnaren i arpvarnare.py.

Testerna bygger ARP-paket med Scapy och skickar dem direkt till
varnarens funktioner, så inget paket skickas ut i nätet och ingen
root behövs. Både det vanliga läget och DAI-läget testas, och
varnarens minne töms före varje test så att testerna inte påverkar
varandra.

Testerna körs med pytest.
"""

from pathlib import Path

import pytest
from scapy.layers.l2 import ARP, Ether
from scapy.all import Packet

import arpvarnare
from arpvarnare import hantera_paket, kontrollera_mot_lista, las_kanda

KANDA = {"10.0.1.1": "02:00:00:00:00:01"}


def paket(ip: str, mac: str) -> Packet:
    """Bygg ett ARP-svar som påstår att en IP-adress finns hos en MAC-adress.

    Paketet skickas aldrig ut, det skickas bara direkt till varnarens
    funktioner.

    ip: IP-adressen som paketet påstår sig ha.
    mac: MAC-adressen som paketet kommer från.

    Returnerar ARP-svaret i en Ethernet-ram.
    """
    return Ether() / ARP(op="is-at", psrc=ip, hwsrc=mac)


@pytest.fixture(autouse=True)
def tomt_minne() -> None:
    """Töm varnarens minne före varje test.

    autouse=True gör att fixturen körs automatiskt före alla tester,
    så att ett test inte påverkas av vad ett tidigare test har sett.

    Returnerar inget.
    """
    arpvarnare.ip_till_mac.clear()
    arpvarnare.mac_till_ip.clear()
    arpvarnare.finns.clear()


class TestHanteraPaket:
    """Tester för det vanliga läget i hantera_paket."""

    def test_ip_byter_mac_ger_varning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att en IP-adress som byter MAC ger en varning."""
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:02"))
        utskrift = capsys.readouterr().out
        assert "10.0.1.200 bytte MAC" in utskrift

    def test_mac_med_flera_ip_ger_varning(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollera att en MAC-adress med en ny IP-adress ger en varning."""
        hantera_paket(paket("10.0.1.201", "02:00:00:00:00:03"))
        hantera_paket(paket("10.0.1.202", "02:00:00:00:00:03"))
        utskrift = capsys.readouterr().out
        assert "påstår sig även vara 10.0.1.202" in utskrift

    def test_samma_par_tva_ganger_ger_ingen_varning(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollera att samma IP-MAC-par två gånger inte ger någon varning."""
        hantera_paket(paket("10.0.1.203", "02:00:00:00:00:04"))
        hantera_paket(paket("10.0.1.203", "02:00:00:00:00:04"))
        utskrift = capsys.readouterr().out
        assert utskrift == ""

    def test_mac_byter_tillbaka_ger_ny_varning(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollera att ett byte tillbaka till den gamla MAC-adressen också varnas."""
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:02"))
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
        utskrift = capsys.readouterr().out
        assert utskrift.count("10.0.1.200 bytte MAC") == 2


class TestDai:
    """Tester för DAI-läget i kontrollera_mot_lista."""

    def test_ratt_par_ger_ingen_varning(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollera att ett par som finns i listan inte ger någon varning."""
        kontrollera_mot_lista(paket("10.0.1.1", "02:00:00:00:00:01"), KANDA)
        utskrift = capsys.readouterr().out
        assert utskrift == ""

    def test_fel_mac_ger_varning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att en känd IP-adress med fel MAC ger en varning."""
        kontrollera_mot_lista(paket("10.0.1.1", "02:00:00:00:00:99"), KANDA)
        utskrift = capsys.readouterr().out
        assert "10.0.1.1 har fel MAC" in utskrift

    def test_samma_fel_varnas_bara_en_gang(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Kontrollera att samma felaktiga par bara varnas en gång, även efter 254 paket."""
        for _ in range(254):
            kontrollera_mot_lista(paket("10.0.1.1", "02:00:00:00:00:99"), KANDA)
        utskrift = capsys.readouterr().out
        assert utskrift.count("VARNING") == 1

    def test_okand_ip_ger_varning(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att en IP-adress som saknas i listan ger en varning."""
        kontrollera_mot_lista(paket("10.0.1.250", "02:00:00:00:00:05"), KANDA)
        utskrift = capsys.readouterr().out
        assert "10.0.1.250 finns inte i listan" in utskrift


class TestLasKanda:
    """Tester för inläsningen av godkända IP-MAC-par i las_kanda."""

    def test_klarar_tabb_space_och_tomma_rader(self, tmp_path: Path) -> None:
        """Kontrollera att tabb, flera mellanslag och tomma rader läses rätt."""
        fil = tmp_path / "kanda.txt"
        fil.write_text("10.0.1.1\t02:00:00:00:00:01\n\n10.0.1.10   02:00:00:00:00:10\n")
        assert las_kanda(str(fil)) == {
            "10.0.1.1": "02:00:00:00:00:01",
            "10.0.1.10": "02:00:00:00:00:10",
        }
