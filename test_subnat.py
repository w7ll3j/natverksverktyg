"""Tester för subnätkalkylatorn i subnat.py.

Testerna jämför kalkylatorns resultat med Pythons modul ipaddress,
som används som facit. Tusen slumpade nät testas med ett fast frö,
så att samma fall körs varje gång, och kantfallen /0, /31 och /32
testas alltid. Ingen av testerna kräver root eller nätverk.
"""

import ipaddress
import random
from collections.abc import Iterator

import pytest

from subnat import (
    broadcast,
    ip_till_tal,
    natadress,
    natverk_som_text,
    prefix_till_mask,
    tal_till_ip,
)

ANTAL_TESTER = 1000


def slumpade_fall(antal: int = ANTAL_TESTER) -> Iterator[tuple[str, int]]:
    """Ge slumpade nät att testa, ett i taget.

    Slumpgeneratorn har ett fast seed (42), så samma nät kommer i samma
    ordning varje gång testerna körs.

    antal: hur många nät som ska ges.

    Ger en IP-adress i punktform och ett prefix för varje nät.
    """
    slump = random.Random(42)
    for _ in range(antal):
        ip_tal = slump.randint(0, 0xFFFFFFFF)
        prefix = slump.randint(0, 32)
        yield tal_till_ip(ip_tal), prefix


class TestOmvandling:
    """Tester för omvandling mellan IP-adress och tal."""

    def test_tal_till_ip_stammer_med_ipaddress(self) -> None:
        """Kontrollera att tal_till_ip ger samma adress som ipaddress för slumpade tal."""
        slump = random.Random(1)
        for _ in range(ANTAL_TESTER):
            ip_tal = slump.randint(0, 0xFFFFFFFF)
            assert tal_till_ip(ip_tal) == str(ipaddress.ip_address(ip_tal))

    def test_ip_till_tal_och_tillbaka_ger_samma_adress(self) -> None:
        """Kontrollera att en omvandling fram och tillbaka ger samma tal."""
        slump = random.Random(2)
        for _ in range(ANTAL_TESTER):
            ip_tal = slump.randint(0, 0xFFFFFFFF)
            assert ip_till_tal(tal_till_ip(ip_tal)) == ip_tal


class TestMotIpaddress:
    """Tester som jämför mask, nätadress och broadcast med ipadress för slumpade nät."""

    def test_mask(self) -> None:
        """Kontrollera att nästmasken stämmer med ipaddress."""
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            assert tal_till_ip(prefix_till_mask(prefix)) == str(natet.netmask), (
                f"{ip}/{prefix}"
            )

    def test_natadress(self) -> None:
        """Kontrollera att nätadressen stämmer med ipaddress."""
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            nat = natadress(ip_till_tal(ip), prefix_till_mask(prefix))
            assert tal_till_ip(nat) == str(natet.network_address), f"{ip}/{prefix}"

    def test_broadcast(self) -> None:
        """Kontrollera att broadcastadressen stämmer med ipaddress."""
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            mask = prefix_till_mask(prefix)
            bc = broadcast(natadress(ip_till_tal(ip), mask), mask)
            assert tal_till_ip(bc) == str(natet.broadcast_address), f"{ip}/{prefix}"

    def test_natverk_som_text(self) -> None:
        """Kontrollera att nätet med prefix stämmer med ipaddress."""
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            assert natverk_som_text(f"{ip}/{prefix}") == str(natet), f"{ip}/{prefix}"


class TestKantfall:
    """Tester för valda prefix, med kantfallen /0, /31 och /32."""

    @pytest.mark.parametrize("prefix", [0, 1, 8, 24, 30, 31, 32])
    def test_kantprefix(self, prefix) -> None:
        """Kontrollera mask, nätadress och broadcast för ett visst prefix.

        parametrize kör testet en gång per prefix i listan.

        prefix: prefixet som testas.
        """
        natet = ipaddress.ip_network(f"192.168.19.133/{prefix}", strict=False)
        mask = prefix_till_mask(prefix)
        nat = natadress(ip_till_tal("192.168.19.133"), mask)
        assert tal_till_ip(mask) == str(natet.netmask)
        assert tal_till_ip(nat) == str(natet.network_address)
        assert tal_till_ip(broadcast(nat, mask)) == str(natet.broadcast_address)
