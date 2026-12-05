"""Tester för den egna traceroute i mintraceroute.py.

Testerna byter ut sr1 mot en låtsasfunktion med pytests monkeypatch,
så inget paket skickas ut i nätet och ingen root behövs.
"""

import pytest
from scapy.layers.inet import ICMP, IP

import mintraceroute


class TestSkickaMedTtl:
    """Tester för skicka_med_ttl med sr1 utbytt mot en låtsasfunktion."""

    def test_inget_svar_ger_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att inget svar returnerar None."""
        monkeypatch.setattr(mintraceroute, "sr1", lambda *args, **kwargs: None)

        resultat = mintraceroute.skicka_med_ttl("10.0.2.10", ttl=1, timeout=1)

        assert resultat is None

    def test_time_exceeded_fran_router(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att en router som svarar med time exceeded
        ger dess adress och typ 11.
        """
        svar = IP(src="10.0.1.1") / ICMP(type=11)
        monkeypatch.setattr(mintraceroute, "sr1", lambda *args, **kwargs: svar)

        resultat = mintraceroute.skicka_med_ttl("10.0.2.10", ttl=1, timeout=1)
        assert resultat is not None
        adress, typ, tid = resultat

        assert adress == "10.0.1.1"
        assert typ == 11
        assert tid >= 0

    def test_echo_reply_fran_malet(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att målet som svarar med echo-reply ger målets adress och typ 0."""
        svar = IP(src="10.0.2.10") / ICMP(type=0)
        monkeypatch.setattr(mintraceroute, "sr1", lambda *args, **kwargs: svar)

        resultat = mintraceroute.skicka_med_ttl("10.0.2.10", ttl=2, timeout=1)
        assert resultat is not None
        adress, typ, tid = resultat

        assert adress == "10.0.2.10"
        assert typ == 0
        assert tid >= 0

    def test_destination_unreachable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att destination unreachable ger typ 3."""
        svar = IP(src="10.0.1.1") / ICMP(type=3)
        monkeypatch.setattr(mintraceroute, "sr1", lambda *args, **kwargs: svar)

        resultat = mintraceroute.skicka_med_ttl("10.0.2.99", ttl=2, timeout=1)
        assert resultat is not None
        adress, typ, _tid = resultat

        assert adress == "10.0.1.1"
        assert typ == 3

    def test_ttl_satts_pa_paketet(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att paketet skickas med den TTL som anges."""
        skickade = []

        def falsk_sr1(paket, **kwargs):
            skickade.append(paket)

        monkeypatch.setattr(mintraceroute, "sr1", falsk_sr1)

        mintraceroute.skicka_med_ttl("10.0.2.10", ttl=3, timeout=1)

        assert skickade[0][IP].ttl == 3
