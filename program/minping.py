"""Egen ping som mäter svarstid och förlust med ICMP.

Modulen skickar ICMP echo-request till ett mål, med ett eget ID och ett
sekvensnummer som ökar för varje ping, och mäter tiden till svaret i
millisekunder. Pingar som inte får svar inom tidsgränsen räknas som
förlorade. Till sist skrivs statistik ut: skickade, mottagna, förlust
i procent samt lägsta, genomsnittlig och högsta svarstid.

Med --df sätts flaggan Don't Fragment. Då får routrar inte dela upp
paketet, och genom att öka storleken steg för steg går det att hitta
största paketstorleken på vägen.

Del 3A i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet. Får bara användas i nät som du äger eller har
tillstånd att testa.
"""

import argparse
import os
import time
from collections.abc import Sequence

from scapy.all import Raw, conf, sr1
from scapy.layers.inet import ICMP, IP

# IPv4-huvud (20 byte) + ICMP-huvud (8 byte)
RUBRIKER = 28


def skicka_ping(
    mal: str, id_: int, seq: int, storlek: int, timeout: float, df: bool = False
) -> float | None:
    """Skicka en ICMP echo-request och mät tiden till svaret.

    Tiden mäts med time.perf_counter runt sr1. Kommer inget echo-reply
    (typ 0) skrivs orsaken ut: inget svar alls, att paketet behöver
    fragmenteras men DF är satt, en annan ICMP-typ, eller att paketet
    inte gick att skicka, till exempel utan root.

    mal: IP-adressen som ska pingas.
    id_: ICMP-ID som skiljer den här pingen från andra program.
    seq: sekvensnumret för den här pingen.
    storlek: antal byte i datadelen.
    timeout: sekunder att vänta på svar.
    df: om DF-flaggan ska sättas, så att routrar inte får dela upp paketet.

    Returnerar svarstiden i millisekunder, eller None om inget svar kom.
    """
    paket = (
        IP(dst=mal, flags="DF" if df else 0)
        / ICMP(id=id_, seq=seq)
        / Raw(b"x" * storlek)
    )

    start = time.perf_counter()

    try:
        svar = sr1(paket, timeout=timeout, verbose=False)
    except OSError as fel:
        print(f"Paketet skickades inte: {fel.strerror} seq={seq}")
        return None

    slut = time.perf_counter()

    if svar is None:
        print(f"Inget svar från {mal}: seq={seq}")
        return None

    if svar[ICMP].type == 3 and svar[ICMP].code == 4:
        print(f"Fragmentering behövs men DF är satt (mtu = {svar[ICMP].nexthopmtu})")
        return None

    if svar[ICMP].type != 0:
        print(f"Inget svar från {mal}: seq={seq} (ICMP typ {svar[ICMP].type})")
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
        f"\tPaket: Skickade = {skickade}, Mottagna = {mottagna}, Förlorade = {forlorade} ({forlorade / skickade * 100:.0f}% förlust)"
    )

    if mottagna >= 1:
        print("Ungefärliga RTTs i millisekunder:")
        print(
            f"\tMin = {min(svarstider):.2f}ms, Max = {max(svarstider):.2f}ms, Medel = {sum(svarstider) / mottagna:.2f}ms"
        )


def main() -> None:
    """Läser argumenten från terminalen och skickar pingarna."""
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
    parser.add_argument(
        "--df", action="store_true", help="sätt Don't Fragment-flaggan (som ping -M do"
    )

    args = parser.parse_args()

    if not 0 <= args.s <= 65507:
        parser.error("-s måste vara mellan 0 och 65507 byte")

    if args.timeout <= 0:
        parser.error("--timeout måste vara större än 0")

    if args.c < 1:
        parser.error("-c måste vara minst 1")

    # Annars delar Scapy själv upp för stora paket, trots DF.
    if args.df:
        conf.auto_fragment = False

    id_ = os.getpid() & 0xFFFF

    tider = []
    print(f"\nPingar {args.mal} med {args.s}({args.s + RUBRIKER}) bytes data:")

    try:
        for seq in range(args.c):
            tid = skicka_ping(
                mal=args.mal,
                id_=id_,
                seq=seq,
                storlek=args.s,
                timeout=args.timeout,
                df=args.df,
            )

            if tid is not None:
                print(f"Svar från {args.mal}: seq={seq} tid={tid:.2f} ms")
            tider.append(tid)

            if seq < args.c - 1:
                time.sleep(1)

    except KeyboardInterrupt:
        print("\nAvbruten med Ctrl+C")

    skriv_statistik(mal=args.mal, tider=tider)


if __name__ == "__main__":
    main()
