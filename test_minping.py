"""Tester för den egna pingen i minping.py.

Testerna byter ut sr1 mot en låtsasfunktion med pytests monkeypatch,
så inget paket skickas ut i nätet och ingen root behövs.
"""

import pytest
from scapy.layers.inet import ICMP, IP

import minping


class TestSkickaPing:
    """Tester för skicka_ping med sr1 utbytt mot en låtsasfunktion."""

    def test_inget_svar_ger_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att skicka_ping returnerar None när inget svar kommer."""
        monkeypatch.setattr(minping, "sr1", lambda *args, **kwargs: None)
        tid = minping.skicka_ping("10.0.2.10", id_=1, seq=0, storlek=56, timeout=1)

        assert tid is None

    def test_echo_reply_ger_en_tid(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att skicka_ping returnerar en tid vid ett giltigt echo-reply."""
        svar = IP(src="10.0.2.10") / ICMP(type=0)
        monkeypatch.setattr(minping, "sr1", lambda *args, **kwargs: svar)
        tid = minping.skicka_ping("10.0.2.10", id_=1, seq=0, storlek=56, timeout=1)

        assert tid is not None
        assert tid >= 0

    def test_destination_unreachable_ger_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Kontrollera att Destination unreachable returnerar None."""
        svar = IP(src="10.0.2.10") / ICMP(type=3)
        monkeypatch.setattr(minping, "sr1", lambda *args, **kwargs: svar)
        tid = minping.skicka_ping("10.0.2.10", id_=1, seq=0, storlek=56, timeout=1)

        assert tid is None


class TestSkrivStatistik:
    """Tester för statistiken som skrivs ut efter alla pingar."""

    def test_alla_svar(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera förlust och tider när alla pingar fick svar."""
        tider = [10.0, 20.0, 30.0]
        minping.skriv_statistik("10.0.2.10", tider)
        utskrift = capsys.readouterr().out

        assert "(0% förlust)" in utskrift
        assert "Min = 10.00ms" in utskrift
        assert "Max = 30.00ms" in utskrift
        assert "Medel = 20.00ms" in utskrift

    def test_nagra_svar(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att pingar utan svar räknas som förlust men inte i medelvärdet."""
        tider = [10.0, None, 20.0, None]
        minping.skriv_statistik("10.0.2.10", tider)
        utskrift = capsys.readouterr().out

        assert "(50% förlust)" in utskrift
        assert "Medel = 15.00ms" in utskrift

    def test_inga_svar(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Kontrollera att tiderna inte skrivs ut när ingen ping fick svar."""
        tider = [None, None]
        minping.skriv_statistik("10.0.2.99", tider)
        utskrift = capsys.readouterr().out

        assert "(100% förlust)" in utskrift
        assert "Min" not in utskrift
