"""Genomför en TCP-handskakning för hand, paket för paket, med Scapy.

Programmet skickar SYN till en port och klassificerar den som öppen,
stängd eller filtrerad utifrån svaret. Om porten är öppen slutförs
handskakningen, och anslutningen kan antingen användas för en HTTP
GET-förfrågan eller stängas med FIN eller RST.

Del 4 i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet, med en nft-regel i klient1 som kastar kärnans RST, eftersom
kärnan annars avbryter anslutningar som Scapy har öppnat. Får bara
användas i nät som du äger eller har tillstånd att testa.
"""

import argparse
import random
import time

from scapy.all import AsyncSniffer, Packet, Raw, send, sr1
from scapy.layers.inet import IP, TCP


def visa(paket: Packet) -> None:
    """Skriv ut ett TCP-pakets avsändare, mottagare, flaggor, seq och ack på en rad.

    paket: ett paket med IP- och TCP-lager.

    Returnerar inget.
    """
    fran = f"{paket[IP].src}:{paket[TCP].sport}"
    till = f"{paket[IP].dst}:{paket[TCP].dport}"
    print(
        f"{fran:<21} » {till:<21} "
        f"flags={paket[TCP].flags!s:<6}"
        f"seq={paket[TCP].seq:<14}"
        f"ack={paket[TCP].ack}"
    )


def handskaka(
    mal: str, sport: int, port: int, timeout: float
) -> tuple[str, int | None, int | None]:
    """Skicka SYN, ta emot SYN-ACK och svara med ACK.

    Porten räknas som filtrerad om inget svar kommer, eller om svaret
    saknar TCP-lager eller har oväntade flaggor. Ett RST betyder stängd.

    mal: serverns IP-adress, t.ex. "10.0.2.10".
    sport: klientens källport.
    port: serverns port.
    timeout: sekunder att vänta på SYN-ACK.

    Returnerar status ("öppen", "stängd" eller "filtrerad"), nästa seq
    och nästa ack. Talen är None om porten inte är öppen.
    """
    seq_tal = random.randint(0, 2**32 - 1)
    syn = IP(dst=mal) / TCP(sport=sport, dport=port, flags="S", seq=seq_tal)
    visa(syn)
    syn_ack = sr1(syn, timeout=timeout, verbose=False)

    if syn_ack is None or not syn_ack.haslayer(TCP):
        return "filtrerad", None, None

    visa(syn_ack)

    if syn_ack[TCP].flags.R:
        return "stängd", None, None

    if syn_ack[TCP].flags != "SA":
        return "filtrerad", None, None

    nasta_seq = syn_ack[TCP].ack
    nasta_ack = syn_ack[TCP].seq + 1
    ack = IP(dst=mal) / TCP(
        sport=sport, dport=port, flags="A", seq=nasta_seq, ack=nasta_ack
    )
    visa(ack)
    send(ack, verbose=False)

    return "öppen", nasta_seq, nasta_ack


def stang_med_rst(mal: str, sport: int, port: int, nasta_seq: int) -> None:
    """Avbryt anslutningen direkt med ett RST-paket.

    Stoppas av nft-regeln i klient1 om den är aktiv.

    mal: serverns IP-adress.
    sport: klientens källport.
    port: serverns port.
    nasta_seq: klientens nästa sekvensnummer.

    Returnerar inget.
    """
    rst = IP(dst=mal) / TCP(sport=sport, dport=port, flags="R", seq=nasta_seq)
    visa(rst)
    send(rst, verbose=False)


def stang_med_fin(
    mal: str, sport: int, port: int, nasta_seq: int, nasta_ack: int, timeout: float
) -> None:
    """Avsluta anslutningen snyggt med FIN och kvittera serverns FIN.

    En AsyncSniffer startas innan FIN skickas, så att serverns FIN inte
    missas. Kommer inget FIN inom tidsgränsen skrivs ett meddelande ut.

    mal: serverns IP-adress.
    sport: klientens källport.
    port: serverns port.
    nasta_seq: klientens nästa sekvensnummer.
    nasta_ack: nästa sekvensnummer som väntas från servern.
    timeout: sekunder att vänta på serverns FIN.

    Returnerar inget.
    """
    lyssnare = AsyncSniffer(
        filter=f"tcp and src host {mal} and src port {port} and dst port {sport}",
        lfilter=lambda p: p[TCP].flags.F,
        count=1,
    )
    lyssnare.start()
    time.sleep(0.2)

    fin = IP(dst=mal) / TCP(
        sport=sport, dport=port, flags="FA", seq=nasta_seq, ack=nasta_ack
    )
    visa(fin)
    send(fin, verbose=False)

    lyssnare.join(timeout=timeout)
    if lyssnare.running:
        lyssnare.stop()
    if not lyssnare.results:
        print("Servern skickade inget FIN.")
        return
    server_fin = lyssnare.results[0]
    visa(server_fin)

    sista = IP(dst=mal) / TCP(
        sport=sport,
        dport=port,
        flags="A",
        seq=nasta_seq + 1,
        ack=server_fin[TCP].seq + 1,
    )
    visa(sista)
    send(sista, verbose=False)


def skicka_get(mal: str, sport: int, port: int, nasta_seq: int, nasta_ack: int) -> int:
    """Skicka en HTTP GET-förfrågan över en redan öppnad TCP-anslutning.

    Förfrågan använder HTTP/1.0, så att servern stänger anslutningen
    själv när svaret är skickat.

    mal: serverns IP-adress, används även i Host-huvudet.
    sport: klientens källport.
    port: serverns port.
    nasta_seq: klientens nästa sekvensnummer.
    nasta_ack: nästa sekvensnummer som väntas från servern.

    Returnerar klientens nästa sekvensnummer efter förfrågan, alltså
    nasta_seq plus antalet byte i förfrågan.
    """
    forfragan = f"GET / HTTP/1.0\r\nHost: {mal}\r\n\r\n".encode()
    paket = (
        IP(dst=mal)
        / TCP(sport=sport, dport=port, flags="PA", seq=nasta_seq, ack=nasta_ack)
        / forfragan
    )

    visa(paket)
    send(paket, verbose=False)
    return nasta_seq + len(forfragan)


def hamta_sida(
    mal: str, sport: int, port: int, nasta_seq: int, nasta_ack: int, timeout: float
) -> bytes:
    """Skicka HTTP GET och ta emot serverns svar.

    Varje paket med data kvitteras med ACK. När servern skickar FIN svarar
    funktionen med FIN-ACK, så att anslutningen stängs från båda håll.

    mal: serverns IP-adress.
    sport: klientens källport.
    port: serverns port.
    nasta_seq: klientens nästa sekvensnummer.
    nasta_ack: nästa sekvensnummer som väntas från servern.
    timeout: sekunder att vänta på hela svaret.

    Returnerar serverns svar, med HTTP-huvuden och innehåll.
    """
    svar = b""

    def hantera(paket: Packet) -> None:
        nonlocal svar
        visa(paket)
        server_seq = paket[TCP].seq
        langd = 0

        if Raw in paket:
            text = bytes(paket[Raw].load)
            svar += text
            langd = len(text)

        if paket[TCP].flags.F:
            flaggor = "FA"
            langd += 1
        elif langd > 0:
            flaggor = "A"
        else:
            return

        kvitto = IP(dst=mal) / TCP(
            sport=sport,
            dport=port,
            flags=flaggor,
            seq=nasta_seq,
            ack=server_seq + langd,
        )
        visa(kvitto)
        send(kvitto, verbose=False)

    sniffer = AsyncSniffer(
        filter=f"tcp and src host {mal} and src port {port} and dst port {sport}",
        prn=hantera,
        stop_filter=lambda p: p[TCP].flags.F,
    )

    sniffer.start()
    time.sleep(0.2)

    nasta_seq = skicka_get(mal, sport, port, nasta_seq, nasta_ack)

    sniffer.join(timeout=timeout)
    if sniffer.running:
        sniffer.stop()
    return svar


def main() -> None:
    """Läser argumenten från terminalen och gör TCP-handskakningen."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mal", help="IP-adress att ansluta till, t.ex. 10.0.2.10")
    parser.add_argument("port", type=int, help="TCP-port att ansluta till, t.ex. 8080")
    parser.add_argument(
        "--avslut",
        choices=["fin", "rst"],
        default="fin",
        help="hur anslutningen stängs (standard: fin)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2,
        help="sekunder att vänta på svar (standard: 2)",
    )
    parser.add_argument(
        "--get", action="store_true", help="skicka HTTP GET och visa svaret"
    )

    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("port måste vara mellan 1 och 65535")

    if args.timeout <= 0:
        parser.error("--timeout måste vara större än 0")

    sport = random.randint(40000, 60000)
    print(f"\nAnsluter till {args.mal}:{args.port} från port {sport}:")

    status, nasta_seq, nasta_ack = handskaka(
        mal=args.mal, sport=sport, port=args.port, timeout=args.timeout
    )

    print(f"\nPort {args.port} på {args.mal} är {status}.")

    if status == "öppen":
        assert nasta_seq is not None and nasta_ack is not None
        if args.get:
            svar = hamta_sida(
                mal=args.mal,
                sport=sport,
                port=args.port,
                nasta_seq=nasta_seq,
                nasta_ack=nasta_ack,
                timeout=args.timeout,
            )
            print("\n--- Svar från servern ---")
            print(svar.decode(errors="replace"))
        else:
            print(f"Stänger med {args.avslut.upper()}:")
            if args.avslut == "fin":
                stang_med_fin(
                    mal=args.mal,
                    sport=sport,
                    port=args.port,
                    nasta_seq=nasta_seq,
                    nasta_ack=nasta_ack,
                    timeout=args.timeout,
                )
            else:
                stang_med_rst(
                    mal=args.mal, sport=sport, port=args.port, nasta_seq=nasta_seq
                )


if __name__ == "__main__":
    main()
