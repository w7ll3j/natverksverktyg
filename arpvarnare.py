"""ARP-varnare som upptäcker tecken på ARP-förfalskning.

Modulen lyssnar på ARP-trafik och har två lägen. I det vanliga läget
lär den sig vilken MAC-adress varje IP-adress har, och varnar när en
IP-adress byter MAC eller när en MAC-adress påstår sig ha flera
IP-adresser. I DAI-läget (--kanda) jämförs varje paket i stället mot
en godkänd lista över IP-MAC-par, på samma sätt som Dynamic ARP
Inspection i en switch.

Varnaren upptäcker förfalskning men stoppar den inte. Den kräver root,
körs i ett namespace i labbnätet och får bara användas i egna nät.
"""

import argparse

from scapy.all import ARP, sniff

# Vad varnaren hitils har sett.
ip_till_mac = {}
mac_till_ip = {}
finns = set()


def hantera_paket(paket) -> None:
    """Anropas av sniff för varje ARP-paket."""
    ip = paket[ARP].psrc
    mac = paket[ARP].hwsrc

    if ip in ip_till_mac and ip_till_mac[ip] != mac:
        print(f"VARNING: {ip} bytte MAC: {ip_till_mac[ip]} > {mac}")

    ip_till_mac[ip] = mac

    tidigare = mac_till_ip.get(mac, set())
    if tidigare and ip not in tidigare:
        print(f"VARNING: {mac} påstår sig även vara {ip}, hade tidigare {tidigare}")

    if mac not in mac_till_ip:
        mac_till_ip[mac] = set()
    mac_till_ip[mac].add(ip)


def las_kanda(filnamn: str) -> dict[str, str]:
    """Läs en fil med 'IP MAC' per rad och returnera {IP: MAC}."""
    kanda = {}
    with open(filnamn) as fil:
        for rad in fil:
            if not rad.strip():
                continue
            ip, mac = rad.split()
            kanda[ip] = mac
    return kanda


def kontrollera_mot_lista(paket, kanda: dict[str, str]) -> None:
    """DAI-läget: jämför ARP-paketets IP och MAC mot listan över tillåtna par."""
    ip = paket[ARP].psrc
    mac = paket[ARP].hwsrc

    nyckel = (ip, mac)
    if nyckel in finns:
        return

    if ip in kanda and kanda[ip] != mac:
        print(f"VARNING: {ip} har fel MAC: {kanda[ip]} >  {mac}")
        finns.add(nyckel)
    elif ip not in kanda:
        print(f"VARNING: {ip} finns inte i listan (MAC {mac})")
        finns.add(nyckel)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iface", default="k1-eth0", help="nätverkskort (standard: k1-eth0)"
    )
    parser.add_argument("--kanda", help="fil med tillåtna 'IP MAC'-par (DAI-läge)")
    args = parser.parse_args()

    if args.kanda:
        kanda = las_kanda(args.kanda)
        print(
            f"\nDAI-läge: jämför mot {args.kanda} på {args.iface} . . . (Ctrl+C för att avsluta)"
        )
        sniff(
            prn=lambda paket: kontrollera_mot_lista(paket, kanda),
            filter="arp",
            iface=args.iface,
            store=False,
        )
    else:
        print(f"\nLyssnar efter ARP på {args.iface} . . . (Ctrl+C för att avsluta)")
        sniff(prn=hantera_paket, filter="arp", iface=args.iface, store=False)
