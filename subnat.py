"""Subnätkalkylator för IPv4, byggd utan modulen ipaddress.

Modulen räknar ut nätmask, nätadress, broadcast, första och sista
värd samt antal värdar för en adress med prefix, till exempel
192.168.19.133/24. Adresserna hanteras som 32-bitars heltal och
räknas fram med bitoperationer. Med --dela delas ett nät upp i
lika stora delnät.

Funktionerna används också av arpskanner.py och arpvarnare.py för
att räkna fram vilka adresser som finns i ett nät.
"""

import argparse


def ip_till_tal(ip: str) -> int:
    """Gör om en IP-adress till ett heltal."""
    delar = ip.split(".")
    tal = 0
    for del_ in delar:
        tal = (tal << 8) | int(del_)
    return tal


def tal_till_ip(tal: int) -> str:
    """Gör om ett heltal till "a.b.c.d"."""
    oktetter = []
    for _ in range(4):
        oktetter.append(tal & 255)
        tal = tal >> 8
    return ".".join(str(o) for o in oktetter[::-1])


def prefix_till_mask(prefix: int) -> int:
    """Gör om ett prefix (t.ex. 24) till en nätmask som heltal."""
    vardbitar = 32 - prefix
    return (0xFFFFFFFF << vardbitar) & 0xFFFFFFFF


def natadress(ip_tal: int, mask: int) -> int:
    return ip_tal & mask


def broadcast(nat: int, mask: int) -> int:
    wildcard = mask ^ 0xFFFFFFFF
    return nat | wildcard


def visa(tal: int | None) -> str:
    """Visa en adress, eller '-' om den är None."""
    if tal is None:
        return "-"
    return tal_till_ip(tal)


def kontrollera_ip(ip: str) -> None:
    """Kasta ValueError om ip inte är en giltig IPv4-adress."""
    delar = ip.split(".")
    if len(delar) != 4:
        raise ValueError(f"'{ip}' ska ha 4 delar med punkt emellan, inte {len(delar)}")
    for del_ in delar:
        if not del_.isdigit():
            raise ValueError(f"'{del_}' i '{ip}' är inte ett tal")
        if int(del_) > 255:
            raise ValueError(f"'{del_}' i '{ip}' är för stort (max 255)")


def tolka_indata(text: str) -> tuple[str, int]:
    """Dela upp 'a.b.c.d/nn' och kontrollera båda delarna."""
    if text.count("/") != 1:
        raise ValueError(f"'{text}' ska ha formen IP/prefix, t.ex. 192.168.19.133/24")
    ip, prefix_text = text.split("/")
    kontrollera_ip(ip)
    if not prefix_text.isdigit():
        raise ValueError(f"prefixet '{prefix_text}' är inte ett tal")
    prefix = int(prefix_text)
    if prefix > 32:
        raise ValueError(f"prefixet {prefix} är för stort (max 32)")
    return ip, prefix


def dela_upp(nat: int, prefix: int, antal: int) -> tuple[int, list[int]]:
    """Dela ett nät i 'antal' lika stora delnät. Returnerar ett nytt prefix och nätadresserna."""
    extra_bitar = 0
    while 2**extra_bitar < antal:
        extra_bitar += 1
    if antal < 2 or 2**extra_bitar != antal:
        raise ValueError(f"{antal} går inte: antalet delar måste vara 2, 4, 8, 16 ...")

    nytt_prefix = prefix + extra_bitar
    if nytt_prefix > 32:
        raise ValueError(
            f"/{prefix} går inte att dela i {antal} delar (blir /{nytt_prefix})"
        )

    storlek = 2 ** (32 - nytt_prefix)
    delnat = []
    for i in range(antal):
        delnat.append(nat + i * storlek)
    return nytt_prefix, delnat


def natverk_som_text(cidr: str) -> str:
    """Returnera nätet,  t.ex. '10.0.1.55/24' -> '10.0.1.0/24'"""
    ip, prefix = tolka_indata(cidr)
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_till_tal(ip), mask)
    return f"{tal_till_ip(nat)}/{prefix}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", help="IP med prefix, t.ex. 192.168.19.133/24")
    parser.add_argument(
        "--dela", type=int, help="dela nätet i N lika stora delar (2, 4, 8 ...)"
    )
    args = parser.parse_args()
    try:
        ip, prefix = tolka_indata(args.ip)
    except ValueError as fel:
        parser.error(str(fel))

    ip_tal = ip_till_tal(ip)
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_tal, mask)

    bc = broadcast(nat, mask)
    nat_visa, bc_visa = nat, bc

    if prefix == 32:
        forsta, sista = nat, nat
        nat_visa, bc_visa = None, None
    elif prefix == 31:
        forsta, sista = nat, bc
        nat_visa, bc_visa = None, None
    else:
        forsta, sista = nat + 1, bc - 1

    antal = sista - forsta + 1

    print(f"{'Mask:':<14}{tal_till_ip(mask)}")
    print(f"{'Nätadress:':<14}{visa(nat_visa)}")
    print(f"{'Broadcast:':<14}{visa(bc_visa)}")
    print(f"{'Första värd:':<14}{tal_till_ip(forsta)}")
    print(f"{'Sista värd:':<14}{tal_till_ip(sista)}")
    print(f"{'Antal värdar:':<14}{antal}")

    if args.dela:
        try:
            nytt_prefix, delnat = dela_upp(nat, prefix, args.dela)
        except ValueError as fel:
            parser.error(str(fel))
        print(f"\nDelat i {args.dela} delar (/{nytt_prefix}):")
        for start in delnat:
            print(f"{tal_till_ip(start)}/{nytt_prefix}")
