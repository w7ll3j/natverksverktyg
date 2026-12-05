"""Tester för ARP-skannern i arpskanner.py.

vardadresser testas direkt, eftersom den bara räknar. I testerna för
skanna byts srp ut mot en låtsasfunktion med pytests monkeypatch, så
inget paket skickas ut i nätet och ingen root behövs.
"""

import pytest
from scapy.layers.l2 import ARP, Ether

import arpskanner

SVAR_FRAN_ROUTER = Ether() / ARP(op=2, psrc="10.0.1.1", hwsrc="02:00:00:00:01:01")
SVAR_FRAN_ANGRIPARE = Ether() / ARP(op=2, psrc="10.0.1.66", hwsrc="02:00:00:00:01:66")


class TestVardadresser:
    """Tester för vardadresser med olika prefix."""

    def test_24_ger_254_adresser(self) -> None:
        """Kontrollera att ett /24 ger 254 adresser från .1 till .254."""
        adresser = arpskanner.vardadresser("10.0.1.0/24")
        assert len(adresser) == 254
        assert adresser[0] == "10.0.1.1"
        assert adresser[-1] == "10.0.1.254"

    def test_30_ger_tva_adresser(self) -> None:
        """Kontrollera att ett /30 bara ger de två värdadresserna."""
        assert arpskanner.vardadresser("10.0.1.0/30") == ["10.0.1.1", "10.0.1.2"]

    @pytest.mark.parametrize("prefix", [31, 32])
    def test_31_och_32_ger_tom_lista(self, prefix: int) -> None:
        """Kontrollera att /31 och /32 ger en tom lista.

        prefix: prefixet som testas.
        """
        assert arpskanner.vardadresser(f"10.0.1.0/{prefix}") == []

    def test_adress_mitt_i_natet_ger_samma_lista(self) -> None:
        """Kontrollera att en adress mitt i nätet ger samma lista som nätadressen."""
        assert arpskanner.vardadresser("10.0.1.55/24") == arpskanner.vardadresser(
            "10.0.1.0/24"
        )


class TestSkanna:
    """Tester för skanna med srp utbytt mot en låtsasfunktion."""

    def test_hittar_ip_och_mac(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att IP- och MAC-adress plockas ut ur varje svar."""
        besvarade = [(None, SVAR_FRAN_ROUTER), (None, SVAR_FRAN_ANGRIPARE)]
        monkeypatch.setattr(arpskanner, "srp", lambda *args, **kwargs: (besvarade, []))

        hittade = arpskanner.skanna("10.0.1.0/24", "k1-eth0")

        assert ("10.0.1.1", "02:00:00:00:01:01") in hittade
        assert ("10.0.1.66", "02:00:00:00:01:66") in hittade

    def test_sorteras_efter_ip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att svaren sorteras efter IP-adress, oavsett ordning in."""
        besvarade = [(None, SVAR_FRAN_ANGRIPARE), (None, SVAR_FRAN_ROUTER)]
        monkeypatch.setattr(arpskanner, "srp", lambda *args, **kwargs: (besvarade, []))

        hittade = arpskanner.skanna("10.0.1.0/24", "k1-eth0")

        assert [ip for ip, _mac in hittade] == ["10.0.1.1", "10.0.1.66"]

    def test_inga_svar_ger_tom_lista(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Kontrollera att en skanning utan svar ger en tom lista."""
        monkeypatch.setattr(arpskanner, "srp", lambda *args, **kwargs: ([], []))

        assert arpskanner.skanna("10.0.1.0/24", "k1-eth0") == []
