"""ARP-skanner som hittar alla enheter i ett lokalt nät.

Modulen skickar en ARP-förfrågan till varje värdadress i nätet och
listar IP- och MAC-adress för dem som svarar. Värdadresserna räknas
fram med funktionerna i subnat.py, och paketen byggs och skickas med
Scapy på Layer 2.

Skannern kräver root och körs i ett namespace i labbnätet. Den får
bara användas i egna nät.
"""

import argparse

from scapy.all import ARP, Ether, get_if_addr, get_if_hwaddr, srp

from subnat import (
    broadcast,
    ip_till_tal,
    natadress,
    natverk_som_text,
    prefix_till_mask,
    tal_till_ip,
    tolka_indata,
)


def vardadresser(cidr: str) -> list[str]:
    """Alla användbara värdadresser i ett nät, som text."""
    ip, prefix = tolka_indata(cidr)
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_till_tal(ip), mask)
    bc = broadcast(nat, mask)

    adresser = []
    for tal in range(nat + 1, bc):
        adresser.append(tal_till_ip(tal))
    return adresser


def skanna(cidr: str, granssnitt: str) -> list[tuple[str, str]]:
    """Skicka ARP-förfrågningar och returnera (IP, MAC) för alla som svarar."""
    paket = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=vardadresser(cidr))
    svar, _obesvarade = srp(paket, iface=granssnitt, timeout=2, verbose=False)

    hittade = []
    for _skickat, mottaget in svar:
        hittade.append((mottaget[ARP].psrc, mottaget[ARP].hwsrc))
    hittade.sort(key=lambda rad: ip_till_tal(rad[0]))
    return hittade


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nat", help="nät att skanna, t.ex. 10.0.1.0/24")
    parser.add_argument(
        "--iface", default="k1-eth0", help="nätverkskort (standard: k1-eth0)"
    )
    args = parser.parse_args()

    src_ip = get_if_addr(args.iface)
    src_mac = get_if_hwaddr(args.iface)
    nat_som_skannas = natverk_som_text(args.nat)

    print(f"\nSkannar {nat_som_skannas} från {args.iface}\n({src_ip}, {src_mac})")
    print(34 * "-")
    print(f"{'IP-adress':<16}MAC-adress")
    for ip, mac in skanna(args.nat, args.iface):
        print(f"{ip:<16}{mac}")
