"""ARP-skanner som hittar alla enheter i ett lokalt nät.

Modulen skickar en ARP-förfrågan till varje värdadress i nätet och
listar IP- och MAC-adress för dem som svarar. Paketen byggs och skickas
med Scapy på Layer 2, eftersom ARP ligger direkt i en Ethernet-ram.

Värdadresserna räknas fram med funktionerna i subnat.py.

Del 2A i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet. Får bara användas i nät som du äger eller har tillstånd att testa.
"""

import argparse

from scapy.all import get_if_addr, get_if_hwaddr, get_if_list, srp
from scapy.layers.l2 import ARP, Ether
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
    """Räkna fram alla användbara värdadresser i ett nät.

    Nätadressen och broadcastadressen räknas inte med. För /31 och /32
    blir listan därför tom.

    cidr: nätet med prefix, t.ex. "10.0.1.0/24".

    Returnerar värdadresserna i punktform, från lägsta till högsta.
    """
    ip, prefix = tolka_indata(cidr)
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_till_tal(ip), mask)
    bc = broadcast(nat, mask)

    adresser = []
    for tal in range(nat + 1, bc):
        adresser.append(tal_till_ip(tal))
    return adresser


def skanna(cidr: str, granssnitt: str, timeout: float = 2.0) -> list[tuple[str, str]]:
    """Skicka en ARP-förfrågan till varje värdadress och samla in svaren.

    Förfrågningarna skickas som broadcast (ff:ff:ff:ff:ff:ff) med srp.

    cidr: nätet som ska skannas, t.ex. "10.0.1.0/24".
    granssnitt: nätverkskortet som förfrågningarna skickas från.
    timeout: hur många sekunder som väntas på svar.

    Returnerar IP- och MAC-adress för varje enhet som svarade, sorterade
    efter IP-adress.
    """
    paket = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=vardadresser(cidr))
    svar, _obesvarade = srp(paket, iface=granssnitt, timeout=timeout, verbose=False)

    hittade = []
    for _skickat, mottaget in svar:
        hittade.append((mottaget[ARP].psrc, mottaget[ARP].hwsrc))
    hittade.sort(key=lambda rad: ip_till_tal(rad[0]))
    return hittade


def main() -> None:
    """Läser argumenten och startar skanningen."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nat", help="nät att skanna, t.ex. 10.0.1.0/24")
    parser.add_argument(
        "--iface", default="k1-eth0", help="nätverkskort (standard: k1-eth0)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="sekunder att vänta på svar (standard: 2)",
    )

    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout måste vara större än 0")

    try:
        nat_som_skannas = natverk_som_text(args.nat)
    except ValueError as fel:
        parser.error(str(fel))

    if not vardadresser(args.nat):
        parser.error(f"{nat_som_skannas} har inga värdadresser att skanna")

    tillgangliga = get_if_list()
    if args.iface not in tillgangliga:
        parser.error(
            f"nätverkskortet '{args.iface}' finns inte "
            f"(tillgängliga: {', '.join(tillgangliga)})"
        )

    src_ip = get_if_addr(args.iface)
    src_mac = get_if_hwaddr(args.iface)

    print(f"\nSkannar {nat_som_skannas} från {args.iface}\n({src_ip}, {src_mac})")
    print(34 * "-")
    print(f"{'IP-adress':<16}MAC-adress")

    hittade = skanna(args.nat, args.iface, args.timeout)
    for ip, mac in hittade:
        print(f"{ip:<16}{mac}")
    if not hittade:
        print("Inga enheter svarade.")


if __name__ == "__main__":
    main()
