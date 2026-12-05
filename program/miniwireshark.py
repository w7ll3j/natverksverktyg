"""Fånga nätverkspaket och avkoda dem byte för byte, som en enkel Wireshark.

Programmet lyssnar på ett nätverkskort med Scapys sniff, gör om varje
paket till råa bytes och avkodar sedan Ethernet, IPv4, ICMP, TCP och UDP
med egna funktioner och modulen struct. För DNS-frågor på port 53
avkodas även namnet som slås upp. Varje paket skrivs ut på en rad,
ungefär som Wiresharks paketlista. Okända protokoll skrivs ut som
"okänt protokoll" utan att programmet avbryts.

Använder tal_till_ip från subnat.py för att visa IP-adresserna.

Del 5 i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet. Får bara användas i nät som du äger eller har tillstånd att testa.
"""

import argparse
import struct
from contextlib import redirect_stdout

from scapy.all import Packet, get_if_list, raw, sniff
from subnat import tal_till_ip

ICMP_TYPER = {
    0: "Echo reply",
    3: "Destination unreachable",
    8: "Echo request",
    11: "Time exceeded",
}

FLAGGOR = {1: "F", 2: "S", 4: "R", 8: "P", 16: "A", 32: "U", 64: "E", 128: "C"}

ETHER_TYPER = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}

PROTOKOLL = {1: "ICMP", 6: "TCP", 17: "UDP"}


def avkoda_ethernet(data: bytes) -> tuple[str, str, int, bytes]:
    """Avkoda Ethernet-rubriken i en ram.

    De första 14 byten är mottagarens MAC, avsändarens MAC och typfältet.

    data: hela ramen.

    Returnerar mottagarens MAC och avsändarens MAC (t.ex.
    "02:00:00:00:02:10"), typen (0x0800 för IPv4) och resten av ramen.
    """
    mottagare = data[0:6]
    avsandare = data[6:12]
    resten = data[14:]

    (typ,) = struct.unpack("!H", data[12:14])

    return mottagare.hex(":"), avsandare.hex(":"), typ, resten


def avkoda_ipv4(data: bytes) -> tuple[int, int, int, int, str, str, bytes]:
    """Avkoda IPv4-rubriken i ett paket.

    Rubrikens längd läses från byte 0 och räknas om från block om 4 byte
    till byte, så att resten blir rätt även när rubriken har alternativ.

    data: IP-paketet, alltså resten från avkoda_ethernet.

    Returnerar version, rubrikens längd i byte, TTL, protokollnummer
    (1 = ICMP, 6 = TCP, 17 = UDP), källadress, måladress och resten
    av paketet.
    """
    forsta = data[0]

    version = forsta >> 4
    rubrik_langd = (forsta & 0x0F) * 4

    ttl = data[8]

    protokollnummer = data[9]

    (kalla_tal,) = struct.unpack("!I", data[12:16])
    kalla = tal_till_ip(kalla_tal)

    (mal_tal,) = struct.unpack("!I", data[16:20])
    mal = tal_till_ip(mal_tal)

    resten = data[rubrik_langd:]

    return version, rubrik_langd, ttl, protokollnummer, kalla, mal, resten


def avkoda_icmp(data: bytes) -> tuple[int, int]:
    """Avkoda typ och kod i ett ICMP-meddelande.

    data: ICMP-meddelandet, alltså resten från avkoda_ipv4.

    Returnerar typ och kod, t.ex. 8 och 0 för en ping-förfrågan.
    """
    typ, kod = struct.unpack("!BB", data[0:2])

    return typ, kod


def avkoda_udp(data: bytes) -> tuple[int, int, int, int, bytes]:
    """Avkoda UDP-rubriken i ett datagram.

    UDP-rubriken är alltid 8 byte: fyra fält på 2 byte vardera.

    data: UDP-datagrammet, alltså resten från avkoda_ipv4.

    Returnerar källport, målport, längd (rubrik + data i byte),
    kontrollsumma och datan efter rubriken.
    """
    kallport, malport, langd, kontrollsumma = struct.unpack("!HHHH", data[0:8])
    resten = data[8:]

    return kallport, malport, langd, kontrollsumma, resten


def avkoda_tcp(data: bytes) -> tuple[int, int, int, int, str, bytes]:
    """Avkoda TCP-rubriken i ett segment.

    Flaggorna i byte 13 kontrolleras en bit i taget med & och sätts ihop
    i samma stil som Scapy, t.ex. "SA" för SYN-ACK.

    data: TCP-segmentet, alltså resten från avkoda_ipv4.

    Returnerar källport, målport, seq, ack, flaggorna och datan efter
    rubriken.
    """
    kallport, malport, seq, ack = struct.unpack("!HHII", data[0:12])

    langd = (data[12] >> 4) * 4

    flaggbyte = data[13]
    flaggor = ""
    for varde, bokstav in FLAGGOR.items():
        if flaggbyte & varde:
            flaggor += bokstav

    resten = data[langd:]

    return kallport, malport, seq, ack, flaggor, resten


def avkoda_dns_namn(data: bytes) -> str:
    """Avkoda namnet i en DNS-fråga.

    Namnet börjar direkt efter DNS-huvudet, som alltid är 12 byte. Det
    lagras inte med punkter, utan som etiketter: först en byte med
    etikettens längd, sedan så många tecken. Namnet slutar med en byte
    med längden 0. Till exempel lagras "iths.se" som 04 i t h s 02 s e 00.

    data: DNS-meddelandet, alltså resten från avkoda_udp.

    Returnerar namnet med punkter mellan etiketterna, t.ex. "iths.se".
    """
    etiketter = []
    # namnet börjar efter DNS-huvudet
    position = 12

    while True:
        langd = data[position]
        if langd == 0:
            break
        position += 1
        etikett = data[position : position + langd]
        etiketter.append(etikett.decode(errors="replace"))
        position += langd

    return ".".join(etiketter)


def visa_ethernet(mottagare: str, avsandare: str, typ: int) -> None:
    """Skriv ut Ethernet-rubrikens fält, ett per rad.

    mottagare: mottagarens MAC-adress.
    avsandare: avsändarens MAC-adress.
    typ: typfältet, t.ex. 0x0800 för IPv4.

    Returnerar inget.
    """
    print("Ethernet")
    print(f"    {'Mottagare:':<15}{mottagare}")
    print(f"    {'Avsändare:':<15}{avsandare}")
    print(f"    {'Typ:':<15}{ETHER_TYPER.get(typ, 'okänd')} (0x{typ:04x})")


def visa_ipv4(
    version: int,
    rubrik_langd: int,
    ttl: int,
    protokollnummer: int,
    kalla: str,
    mal: str,
) -> None:
    """Skriv ut IPv4-rubrikens fält, ett per rad.

    version: IP-versionen, alltid 4 här.
    rubrik_langd: rubrikens längd i byte.
    ttl: hur många hopp paketet har kvar.
    protokollnummer: protokollet i datadelen, t.ex. 6 för TCP.
    kalla: källadressen.
    mal: måladressen.

    Returnerar inget.
    """
    print("IPv4")
    print(f"    {'Version:':<15}{version}")
    print(f"    {'Rubriklängd:':<15}{rubrik_langd} bytes")
    print(f"    {'TTL:':<15}{ttl}")
    print(
        f"    {'Protokoll:':<15}{PROTOKOLL.get(protokollnummer, 'okänt')} ({protokollnummer})"
    )
    print(f"    {'Källa:':<15}{kalla}")
    print(f"    {'Mål:':<15}{mal}")


def visa_icmp(typ: int, kod: int) -> None:
    """Skriv ut ICMP-meddelandets typ och kod, med typens namn.

    typ: ICMP-typen, t.ex. 8 för Echo request.
    kod: undertypen, t.ex. 3 för Port unreachable när typen är 3.

    Returnerar inget.
    """
    print("ICMP")
    print(f"    {'Typ:':<15}{ICMP_TYPER.get(typ, 'okänd')} ({typ})")
    print(f"    {'Kod:':<15}{kod}")


def visa_tcp(kallport: int, malport: int, seq: int, ack: int, flaggor: str) -> None:
    """Skriv ut TCP-rubrikens fält, ett per rad.

    Rubriken för flaggorna skrivs i singular när bara en flagga är satt.

    kallport: avsändarens port.
    malport: mottagarens port.
    seq: numret på första byten i segmentet.
    ack: nästa byte som avsändaren väntar på från mottagaren.
    flaggor: de satta flaggorna, t.ex. "SA" för SYN-ACK.

    Returnerar inget.
    """
    print("TCP")
    print(f"    {'Källport:':<15}{kallport}")
    print(f"    {'Målport:':<15}{malport}")
    print(f"    {'Seq:':<15}{seq}")
    print(f"    {'Ack:':<15}{ack}")
    if len(flaggor) == 1:
        print(f"    {'Flagga:':<15}{flaggor}")
    else:
        print(f"    {'Flaggor:':<15}{flaggor}")


def visa_udp(kallport: int, malport: int, langd: int, kontrollsumma: int) -> None:
    """Skriv ut UDP-rubrikens fält, ett per rad.

    kallport: avsändarens port.
    malport: mottagarens port.
    langd: hela datagrammets längd i byte, rubrik och data.
    kontrollsumma: kontrollsumman, 0 betyder att den inte används.

    Returnerar inget.
    """
    print("UDP")
    print(f"    {'Källport:':<15}{kallport}")
    print(f"    {'Målport:':<15}{malport}")
    print(f"    {'Längd:':<15}{langd}")
    print(f"    {'Kontrollsumma:':<15}{kontrollsumma}")


def visa_dns(namn: str) -> None:
    """Skriv ut namnet i en DNS-fråga.

    namn: namnet som slås upp, t.ex. "iths.se".

    Returnerar inget.
    """
    print("DNS")
    print(f"    {'Namn:':<15}{namn}")


def hantera(paket: Packet, detalj: bool = False) -> None:
    """Avkoda ett fångat paket och skriv ut det.

    Anropas av sniff för varje paket. Paketet görs om till råa bytes och
    avkodas lager för lager. Utan detaljläge skrivs en rad per paket, och
    paket som inte är IPv4, eller som har ett annat protokoll än ICMP,
    TCP eller UDP, skrivs ut som okänt protokoll. I detaljläget skrivs
    varje känt lager ut med alla fält, och okända lager hoppas över.
    För UDP-paket till eller från port 53 skrivs även namnet i
    DNS-frågan ut. Paket som är för korta för sina rubriker skrivs ut som trasiga, utan att
    programmet avbryts.

    paket: paketet som sniff har fångat.
    detalj: om alla fält ska skrivas ut per lager i stället för en rad.

    Returnerar inget.
    """
    data = raw(paket)

    try:
        mottagare, avsandare, typ, resten = avkoda_ethernet(data)

        if detalj:
            print("-" * 32)
            visa_ethernet(mottagare, avsandare, typ)

        if typ != 0x0800:
            if not detalj:
                print(f"{ETHER_TYPER.get(typ, 'okänt protokoll')} (0x{typ:04x})")
            return

        version, rubrik_langd, ttl, protokollnummer, kalla, mal, resten = avkoda_ipv4(
            resten
        )

        if detalj:
            visa_ipv4(version, rubrik_langd, ttl, protokollnummer, kalla, mal)

        if protokollnummer == 1:
            icmp_typ, icmp_kod = avkoda_icmp(resten)
            if detalj:
                visa_icmp(icmp_typ, icmp_kod)
            else:
                namn = ICMP_TYPER.get(icmp_typ, "okänd typ")
                print(
                    f"{kalla} > {mal}   ICMP   {namn} (typ {icmp_typ}, kod {icmp_kod})"
                )
        elif protokollnummer == 6:
            kallport, malport, seq, ack, flaggor, resten = avkoda_tcp(resten)
            if detalj:
                visa_tcp(kallport, malport, seq, ack, flaggor)
            else:
                print(
                    f"{kalla}:{kallport:<5} > {mal}:{malport:<5}   TCP   flags={flaggor:<2}   seq={seq}"
                )
        elif protokollnummer == 17:
            kallport, malport, langd, kontrollsumma, resten = avkoda_udp(resten)
            dns_namn = None
            if 53 in (kallport, malport):
                dns_namn = avkoda_dns_namn(resten)
            if detalj:
                visa_udp(kallport, malport, langd, kontrollsumma)
                if dns_namn is not None:
                    visa_dns(dns_namn)
            else:
                dns_text = f"   DNS: {dns_namn}" if dns_namn is not None else ""
                print(
                    f"{kalla}:{kallport:<5} > {mal}:{malport:<5}   UDP   längd={langd}{dns_text}"
                )
        elif not detalj:
            print(f"okänt protokoll ({protokollnummer})")

    except struct.error, IndexError:
        print(f"trasigt paket ({len(data)} byte)")


def main() -> None:
    """Läser argumenten från terminalen och fångar paketen."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--iface", required=True, help="nätverkskort att lyssna på, t.ex. k1-eth0"
    )
    parser.add_argument(
        "--antal",
        type=int,
        default=0,
        help="antal paket att fånga (standard: 0 = tills Ctrl+C)",
    )
    parser.add_argument(
        "--detalj", action="store_true", help="visa alla fält per lager"
    )
    parser.add_argument("--fil", help="sparar utskrifter i en fil")

    args = parser.parse_args()

    tillgangliga = get_if_list()
    if args.iface not in tillgangliga:
        parser.error(
            f"nätverkskortet '{args.iface}' finns inte "
            f"(tillgängliga: {', '.join(tillgangliga)})"
        )

    if args.antal < 0:
        parser.error("--antal kan inte vara negativt")

    print(f"Lyssnar på {args.iface}. Avbryt med Ctrl+C.\n")

    if args.fil:
        print(f"Sparar till {args.fil}...")

        # buffering=1 kan göra trafik långsamare, men i detta labb märks det inte.
        try:
            fil = open(args.fil, "w", buffering=1)  # noqa: SIM115
        except OSError as fel:
            parser.error(f"kan inte skriva till '{args.fil}': {fel.strerror}")
        with fil, redirect_stdout(fil):
            sniff(
                iface=args.iface,
                prn=lambda paket: hantera(paket, args.detalj),
                store=False,
                count=args.antal,
            )
        print(f"Klart. Utskriften finns i {args.fil}.")
    else:
        print()
        sniff(
            iface=args.iface,
            prn=lambda paket: hantera(paket, args.detalj),
            store=False,
            count=args.antal,
        )


if __name__ == "__main__":
    main()
