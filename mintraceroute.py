"""Egen traceroute som visar varje router på vägen till ett mål.

Modulen skickar ICMP echo-request med TTL 1, 2, 3 och så vidare. Varje
router där TTL tar slut svarar med time-exceeded och avslöjar på så sätt
sin adress, och när målet självt svarar med echo-reply är vägen klar.
Hopp som inte svarar inom tidsgränsen visas med en stjärna.

Verktyget kräver root och körs i ett namespace i labbnätet. Det får bara
användas i egna nät.
"""

import argparse
import logging
import time

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import ICMP, IP, sr1


def skicka_med_ttl(mal: str, ttl: int, timeout: float) -> tuple[str, int, float] | None:
    """Skicka en ping med given TTL. Returnera (vem som svarade, ICMP-typ, tid i ms), eller None."""

    paket = IP(dst=mal, ttl=ttl) / ICMP()

    start = time.perf_counter()
    svar = sr1(paket, timeout=timeout, verbose=False)
    slut = time.perf_counter()

    if svar is None:
        return None

    return svar[IP].src, svar[ICMP].type, (slut - start) * 1000


if __name__ == "__main__":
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
