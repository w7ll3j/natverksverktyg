"""Egen traceroute som visar varje router på vägen till ett mål.

Modulen skickar ICMP echo-request med TTL 1, 2, 3 och så vidare. Varje
router där TTL tar slut svarar med time-exceeded och avslöjar på så sätt
sin adress, och när målet självt svarar med echo-reply är vägen klar.
Hopp som inte svarar inom tidsgränsen visas med en stjärna. Spårningen
avbryts om målet inte kan nås (destination unreachable), eller efter ett
valbart antal hopp i rad utan svar.

Del 3B i projektet natverksverktyg. Kräver root och körs i ett namespace
i labbnätet. Får bara användas i nät som du äger eller har
tillstånd att testa.
"""

import argparse
import logging
import time

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import sr1
from scapy.layers.inet import ICMP, IP


def skicka_med_ttl(mal: str, ttl: int, timeout: float) -> tuple[str, int, float] | None:
    """Skicka en ping med en viss TTL och mät tiden till svaret.

    Svaret kommer antingen från en router på vägen (time-exceeded, typ 11),
    från målet (echo-reply, typ 0) eller som ett felmeddelande, till
    exempel destination unreachable (typ 3).

    mal: IP-adressen som vägen ska spåras till.
    ttl: hur många hopp paketet får passera innan det kastas.
    timeout: sekunder att vänta på svar.

    Returnerar adressen som svarade, ICMP-typen och svarstiden i
    millisekunder, eller None om inget svar kom.
    """
    paket = IP(dst=mal, ttl=ttl) / ICMP()

    start = time.perf_counter()
    svar = sr1(paket, timeout=timeout, verbose=False)
    slut = time.perf_counter()

    if svar is None:
        return None

    return svar[IP].src, svar[ICMP].type, (slut - start) * 1000


def main() -> None:
    """Läser argumenten från terminalen och spårar vägen till målet."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mal", help="IP-adress att spåra vägen till, t.ex. 10.0.2.10")
    parser.add_argument(
        "--max-hopp", type=int, default=30, help="högsta antal hopp (standard: 30)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2,
        help="sekunder att vänta på svar per hopp (standard: 2)",
    )
    parser.add_argument(
        "--max-stjarnor",
        type=int,
        default=3,
        help="sluta efter så många hopp i rad utan svar (standard: 3)",
    )

    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout måste vara större än 0")

    if args.max_stjarnor < 1:
        parser.error("--max-stjarnor måste vara minst 1")

    if not 1 <= args.max_hopp <= 255:
        parser.error("--max-hopp måste vara mellan 1 och 255")

    print(f"\nTraceroute till {args.mal}, högst {args.max_hopp} hopp:")

    stjarnor_i_rad = 0

    for ttl in range(1, args.max_hopp + 1):
        resultat = skicka_med_ttl(mal=args.mal, ttl=ttl, timeout=args.timeout)

        if resultat is None:
            print(f"{ttl:<5}*")
            stjarnor_i_rad += 1
            if stjarnor_i_rad >= args.max_stjarnor:
                print(f"Inget svar på {args.max_stjarnor} hopp i rad, avbryter.")
                break

        else:
            stjarnor_i_rad = 0
            adress, typ, tid = resultat
            print(f"{ttl:<5}{adress:<17}{tid:.2f} ms")
            if typ == 0:
                break
            elif typ == 3:
                print(f"{args.mal} kan inte nås.")
                break

    print()


if __name__ == "__main__":
    main()
