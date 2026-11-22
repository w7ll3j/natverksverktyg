"""Tester för ARP-varnaren i arpvarnare.py.

Testerna bygger ARP-paket med Scapy och skickar dem direkt till
varnarens funktioner, så inget paket skickas ut i nätet och ingen
root behövs. Både det vanliga läget och DAI-läget testas, och
varnarens minne töms före varje test så att testerna inte påverkar
varandra. Testerna körs med pytest.
"""

import pytest
from scapy.all import ARP, Ether

import arpvarnare
from arpvarnare import hantera_paket, kontrollera_mot_lista, las_kanda

KANDA = {"10.0.1.1": "02:00:00:00:00:01"}


def paket(ip: str, mac: str):
    """Bygg ett ARP-svar som påstår att ip finns hos mac (skickas aldrig ut)."""
    return Ether() / ARP(op="is-at", psrc=ip, hwsrc=mac)


@pytest.fixture(autouse=True)
def tomt_minne():
    """Töm varnarens minne före varje test så att testerna inte påverkar varandra."""
    arpvarnare.ip_till_mac.clear()
    arpvarnare.mac_till_ip.clear()
    arpvarnare.finns.clear()


class TestHanteraPaket:
    def test_ip_byter_mac_ger_varning(self, capsys):
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:02"))
        utskrift = capsys.readouterr().out
        assert "10.0.1.200 bytte MAC" in utskrift

    def test_mac_med_flera_ip_ger_varning(self, capsys):
        hantera_paket(paket("10.0.1.201", "02:00:00:00:00:03"))
        hantera_paket(paket("10.0.1.202", "02:00:00:00:00:03"))
        utskrift = capsys.readouterr().out
        assert "påstår sig även vara 10.0.1.202" in utskrift

    def test_samma_par_tva_ganger_ger_ingen_varning(self, capsys):
        hantera_paket(paket("10.0.1.203", "02:00:00:00:00:04"))
        hantera_paket(paket("10.0.1.203", "02:00:00:00:00:04"))
        utskrift = capsys.readouterr().out
        assert utskrift == ""

    def test_mac_byter_tillbaka_ger_ny_varning(self, capsys):
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:02"))
        hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
        utskrift = capsys.readouterr().out
        assert utskrift.count("10.0.1.200 bytte MAC") == 2


class TestDai:
    def test_ratt_par_ger_ingen_varning(self, capsys):
        kontrollera_mot_lista(paket("10.0.1.1", "02:00:00:00:00:01"), KANDA)
        utskrift = capsys.readouterr().out
        assert utskrift == ""

    def test_fel_mac_ger_varning(self, capsys):
        kontrollera_mot_lista(paket("10.0.1.1", "02:00:00:00:00:99"), KANDA)
        utskrift = capsys.readouterr().out
        assert "10.0.1.1 har fel MAC" in utskrift

    def test__samma_fel_varnas_bara_en_gang(self, capsys):
        for _ in range(254):
            kontrollera_mot_lista(paket("10.0.1.1", "02:00:00:00:00:99"), KANDA)
        utskrift = capsys.readouterr().out
        assert utskrift.count("VARNING") == 1

    def test_okand_ip_ger_varning(self, capsys):
        kontrollera_mot_lista(paket("10.0.1.250", "02:00:00:00:00:05"), KANDA)
        utskrift = capsys.readouterr().out
        assert "10.0.1.250 finns inte i listan" in utskrift


class TestLasKanda:
    def test__klarar_tabb_space_och_tomma_rader(self, tmp_path):
        fil = tmp_path / "kanda.txt"
        fil.write_text("10.0.1.1\t02:00:00:00:00:01\n\n10.0.1.10   02:00:00:00:00:10\n")
        assert las_kanda(str(fil)) == {
            "10.0.1.1": "02:00:00:00:00:01",
            "10.0.1.10": "02:00:00:00:00:10",
        }
