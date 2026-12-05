"""ARP-varnare som upptäcker tecken på ARP-förfalskning.

Modulen lyssnar på ARP-trafik och har två lägen. I det vanliga läget
lär den sig vilken MAC-adress varje IP-adress har, och varnar när en
IP-adress byter MAC eller när en MAC-adress påstår sig ha flera
IP-adresser. I DAI-läget (--kanda) jämförs varje paket i stället mot
en godkänd lista över IP-MAC-par, på samma sätt som Dynamic ARP
Inspection i en switch. Varnaren upptäcker förfalskning men stoppar den
inte.

Del 2B i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet. Får bara användas i nät som du äger eller har tillstånd att testa.
"""

import argparse

from scapy.all import Packet, get_if_list, sniff
from scapy.layers.l2 import ARP

# Vad varnaren hittills har sett.
ip_till_mac: dict[str, str] = {}
mac_till_ip: dict[str, set[str]] = {}
finns: set[tuple[str, str]] = set()


def hantera_paket(paket: Packet) -> None:
    """Uppdatera vad varnaren vet om ett ARP-paket och varna vid förändringar.

    Anropas av sniff för varje ARP-paket i det vanliga läget. Varnar när en
    IP-adress byter MAC, eller när en MAC-adress påstår sig ha en IP-adress
    utöver de den redan har haft. Det inlärda sparas i ip_till_mac och
    mac_till_ip.

    paket: ARP-paketet som sniff har fångat.

    Returnerar inget.
    """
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
    """Läs in listan över godkända IP-MAC-par.

    Filen ska ha en IP-adress och en MAC-adress per rad, åtskilda av
    mellanslag eller tab. Tomma rader hoppas över. En rad med fler eller
    färre än två delar ger ValueError.

    filnamn: sökväg till filen, t.ex. "kanda-nat1.txt".

    Returnerar paren med IP-adressen som nyckel och MAC-adressen som värde.
    """
    kanda = {}
    with open(filnamn) as fil:
        for nummer, rad in enumerate(fil, start=1):
            if not rad.strip():
                continue
            delar = rad.split()
            if len(delar) != 2:
                raise ValueError(
                    f"rad {nummer} ska ha en IP- och MAC-adress, inte {len(delar)} delar"
                )
            ip, mac = delar
            kanda[ip] = mac
    return kanda


def kontrollera_mot_lista(paket: Packet, kanda: dict[str, str]) -> None:
    """Jämför ett ARP-paket mot listan över godkända IP-MAC-par.

    Används i DAI-läget. Varnar om IP-adressen har en annan MAC än i listan,
    eller om IP-adressen inte finns i listan alls. Varje IP-MAC-par varnas
    bara för en gång, med hjälp av mängden finns.

    paket: ARP-paketet som sniff har fångat.
    kanda: de godkända paren från las_kanda.

    Returnerar inget.
    """
    ip = paket[ARP].psrc
    mac = paket[ARP].hwsrc

    nyckel = (ip, mac)
    if nyckel in finns:
        return

    if ip in kanda and kanda[ip] != mac:
        print(f"VARNING: {ip} har fel MAC: {kanda[ip]} > {mac}")
        finns.add(nyckel)
    elif ip not in kanda:
        print(f"VARNING: {ip} finns inte i listan (MAC {mac})")
        finns.add(nyckel)


def main() -> None:
    """Läser argumenten från terminalen och bevakar ARP-trafiken."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iface", default="k1-eth0", help="nätverkskort (standard: k1-eth0)"
    )
    parser.add_argument("--kanda", help="fil med tillåtna 'IP MAC'-par (DAI-läge)")

    args = parser.parse_args()

    tillgangliga = get_if_list()
    if args.iface not in tillgangliga:
        parser.error(
            f"nätverkskortet '{args.iface}' finns inte "
            f"(tillgängliga: {', '.join(tillgangliga)})"
        )

    if args.kanda:
        try:
            kanda = las_kanda(args.kanda)
        except FileNotFoundError:
            parser.error(f"filen '{args.kanda}' finns inte")
        except PermissionError:
            parser.error(f"filen '{args.kanda}' går inte att läsa")
        except ValueError as fel:
            parser.error(f"fel format i '{args.kanda}': {fel}")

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


if __name__ == "__main__":
    main()
