"""Tester för subnätkalkylatorn i subnat.py.

Testerna jämför kalkylatorns resultat med Pythons modul ipaddress,
som används som facit. Tusen slumpade nät testas med ett fast frö,
så att samma fall körs varje gång, och kantfallen /0, /31 och /32
testas alltid. Testerna körs med pytest och kräver ingen root.
"""

import ipaddress
import random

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


def slumpade_fall(antal: int = ANTAL_TESTER):
    """Ge (ip, prefix) för 'antal' slumpade nät. Samma fall varje körning (seed)."""
    slump = random.Random(42)
    for _ in range(antal):
        ip_tal = slump.randint(0, 0xFFFFFFFF)
        prefix = slump.randint(0, 32)
        yield tal_till_ip(ip_tal), prefix


class TestOmvandling:
    def test_tal_till_ip_stammer_med_ipaddress(self):
        slump = random.Random(1)
        for _ in range(ANTAL_TESTER):
            ip_tal = slump.randint(0, 0xFFFFFFFF)
            assert tal_till_ip(ip_tal) == str(ipaddress.ip_address(ip_tal))

    def test_ip_till_tal_och_tillbaka_ger_samma_adress(self):
        slump = random.Random(2)
        for _ in range(ANTAL_TESTER):
            ip_tal = slump.randint(0, 0xFFFFFFFF)
            assert ip_till_tal(tal_till_ip(ip_tal)) == ip_tal


class TestMotIpaddress:
    def test_mask(self):
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            assert tal_till_ip(prefix_till_mask(prefix)) == str(natet.netmask), (
                f"{ip}/{prefix}"
            )

    def test_natadress(self):
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            nat = natadress(ip_till_tal(ip), prefix_till_mask(prefix))
            assert tal_till_ip(nat) == str(natet.network_address), f"{ip}/{prefix}"

    def test_broadcast(self):
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            mask = prefix_till_mask(prefix)
            bc = broadcast(natadress(ip_till_tal(ip), mask), mask)
            assert tal_till_ip(bc) == str(natet.broadcast_address), f"{ip}/{prefix}"

    def test_natverk_som_text(self):
        for ip, prefix in slumpade_fall():
            natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            assert natverk_som_text(f"{ip}/{prefix}") == str(natet), f"{ip}/{prefix}"


class TestKantfall:
    @pytest.mark.parametrize("prefix", [0, 1, 8, 24, 30, 31, 32])
    def test_kantprefix(self, prefix):
        natet = ipaddress.ip_network(f"192.168.19.133/{prefix}", strict=False)
        mask = prefix_till_mask(prefix)
        nat = natadress(ip_till_tal("192.168.19.133"), mask)
        assert tal_till_ip(mask) == str(natet.netmask)
        assert tal_till_ip(nat) == str(natet.network_address)
        assert tal_till_ip(broadcast(nat, mask)) == str(natet.broadcast_address)
