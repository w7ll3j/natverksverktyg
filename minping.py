"""Egen ping som mäter svarstid och förlust med ICMP.

Modulen skickar ICMP echo-request till ett mål, med ett eget ID och ett
sekvensnummer som ökar för varje ping, och mäter tiden till svaret i
millisekunder. Pingar som inte får svar inom tidsgränsen räknas som
förlorade. Till sist skrivs statistik ut: skickade, mottagna, förlust
i procent samt lägsta, genomsnittlig och högsta svarstid.

Del 3A i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet. Det får bara användas i nät som du äger eller har skriftligt
tillstånd att testa.
"""

import argparse
import os
import time
from collections.abc import Sequence

from scapy.all import Raw, sr1
from scapy.layers.inet import ICMP, IP


def skicka_ping(
    mal: str, id_: int, seq: int, storlek: int, timeout: float
) -> float | None:
    """Skicka en ICMP echo-request och mät tiden till svaret.

    Tiden mäts med time.perf_counter runt sr1. Ett svar som inte är ett
    echo-reply (typ 0), till exempel Destination unreachable, räknas som
    inget svar.

    mal: IP-adressen som ska pingas.
    id_: ICMP-ID som skiljer den här pingen från andra program.
    seq: sekvensnumret för den här pingen.
    storlek: antal byte i datadelen.
    timeout: sekunder att vänta på svar.

    Returnerar svarstiden i millisekunder, eller None om inget svar kom.
    """
    paket = IP(dst=mal) / ICMP(id=id_, seq=seq) / Raw(b"x" * storlek)

    start = time.perf_counter()
    svar = sr1(paket, timeout=timeout, verbose=False)
    slut = time.perf_counter()

    if svar is None or svar[ICMP].type != 0:
        return None

    return (slut - start) * 1000


def skriv_statistik(mal: str, tider: Sequence[float | None]) -> None:
    """Skriv ut en sammanfattning av alla pingar.

    Visar skickade, mottagna och förlorade pingar med förlust i procent.
    Lägsta, högsta och genomsnittlig tid visas bara om minst ett svar kom.

    mal: IP-adressen som pingades.
    tider: svarstiden i millisekunder för varje ping, None för de som
        inte fick svar.

    Returnerar inget.
    """
    svarstider = [tid for tid in tider if tid is not None]

    skickade = len(tider)
    mottagna = len(svarstider)
    forlorade = skickade - mottagna

    print(f"\nPing-statistik för {mal}:")
    print(
        f"\tPaket: Skickade = {skickade}, Mottagna = {mottagna}, Förlorade = {forlorade} ({(forlorade) / skickade * 100:.0f}% förlust)"
    )

    if mottagna >= 1:
        print("Ungefärliga RTTs i millisekunder:")
        print(
            f"\tMin = {min(svarstider):.2f}ms, Max = {max(svarstider):.2f}ms, Medel = {sum(svarstider) / mottagna:.2f}ms"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mal", help="IP-adress att pinga, t.ex. 10.0.2.10")
    parser.add_argument(
        "-c", type=int, default=4, help="antal pingar att skicka (standard: 4)"
    )
    parser.add_argument(
        "-s", type=int, default=56, help="storlek på datadelen i bytes (standard: 56)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2,
        help="sekunder att vänta på varje svar (standard: 2)",
    )

    args = parser.parse_args()

    if not 0 <= args.s <= 65507:
        parser.error("-s måste vara mellan 0 och 65507 byte.")
    if args.timeout <= 0:
        parser.error("--timeout måste vara större än 0.")

    if args.c < 1:
        parser.error("Antalet pingar (-c) måste vara minst 1")

    id_ = os.getpid() & 0xFFFF

    tider = []
    print(f"\nPingar {args.mal} med {args.s} bytes data:")

    for seq in range(args.c):
        tid = skicka_ping(
            mal=args.mal, id_=id_, seq=seq, storlek=args.s, timeout=args.timeout
        )

        if tid is None:
            print(f"Inget svar från {args.mal}: seq={seq}")
        else:
            print(f"Svar från {args.mal}: seq={seq} tid={tid:.2f} ms")
        tider.append(tid)

        if seq < args.c - 1:
            time.sleep(1)

    skriv_statistik(mal=args.mal, tider=tider)
