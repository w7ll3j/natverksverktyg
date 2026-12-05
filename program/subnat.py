"""Subnätkalkylator för IPv4, byggd utan modulen ipaddress.

Modulen räknar ut nätmask, nätadress, broadcast, första och sista
värd samt antal värdar för en adress med prefix, till exempel
192.168.19.133/24. Adresserna hanteras som 32-bitars heltal och
räknas fram med bitoperationer. Med --dela delas ett nät upp i
lika stora delnät.

Funktionerna används också av arpskanner.py, arpvarnare.py och miniwireshark.py
för att räkna med och visa IP-adresser.

Del 1 i projektet natverksverktyg.
"""

import argparse


def ip_till_tal(ip: str) -> int:
    """Gör om en IP-adress till ett tal på 32 bitar.

    Varje del skiftas in 8 bitar i taget, så att 192.168.1.1 blir
    3232235777.

    ip: adressen i punktform, t.ex. "192.168.1.1".

    Returnerar adressen som ett enda tal.
    """
    delar = ip.split(".")
    tal = 0
    for del_ in delar:
        tal = (tal << 8) | int(del_)
    return tal


def tal_till_ip(tal: int) -> str:
    """Gör om ett tal på 32 bitar till en IP-adress i punktform.

    tal: adressen som ett enda tal, t.ex. 3232235777.

    Returnerar adressen i punktform, t.ex. "192.168.1.1".
    """
    oktetter = []
    for _ in range(4):
        oktetter.append(tal & 255)
        tal = tal >> 8
    return ".".join(str(o) for o in oktetter[::-1])


def prefix_till_mask(prefix: int) -> int:
    """Gör om ett prefix till en nätmask.

    prefix: antalet nätbitar, 0–32, t.ex. 24.

    Returnerar nätmasken, t.ex. motsvarande 255.255.255.0 för 24.
    """
    vardbitar = 32 - prefix
    return (0xFFFFFFFF << vardbitar) & 0xFFFFFFFF


def natadress(ip_tal: int, mask: int) -> int:
    """Räkna ut nätadressen genom att nolla värdbitarna med &.

    ip_tal: en adress i nätet.
    mask: nätmasken.

    Returnerar nätadressen.
    """
    return ip_tal & mask


def broadcast(nat: int, mask: int) -> int:
    """Räkna ut broadcastadressen genom att sätta alla värdbitar till 1.

    Wildcard-masken (masken inverterad) läggs på nätadressen med |.

    nat: nätadressen.
    mask: nätmasken.

    Returnerar broadcastadressen.
    """
    wildcard = mask ^ 0xFFFFFFFF
    return nat | wildcard


def visa(tal: int | None) -> str:
    """Gör om en adress till punktform, eller till "-" om den saknas.

    Används för /31 och /32, som saknar nätadress och broadcast.

    tal: adressen, eller None om den inte finns.

    Returnerar adressen i punktform, eller "-".
    """
    if tal is None:
        return "-"
    return tal_till_ip(tal)


def kontrollera_ip(ip: str) -> None:
    """Kontrollera att en text är en giltig IPv4-adress.

    Kastar ValueError om adressen inte har fyra delar, om en del inte
    är ett tal, eller om en del är större än 255.

    ip: adressen som ska kontrolleras, t.ex. "192.168.1.1".

    Returnerar inget.
    """
    delar = ip.split(".")
    if len(delar) != 4:
        raise ValueError(f"'{ip}' ska ha 4 delar med punkt emellan, inte {len(delar)}")
    for del_ in delar:
        if not del_.isdigit():
            raise ValueError(f"'{del_}' i '{ip}' är inte ett tal")
        if int(del_) > 255:
            raise ValueError(f"'{del_}' i '{ip}' är för stort (max 255)")


def tolka_indata(text: str) -> tuple[str, int]:
    """Dela upp en adress med prefix och kontrollera båda delarna.

    Kastar ValueError om texten inte har exakt ett snedstreck, om
    adressen är ogiltig eller om prefixet inte är ett tal mellan 0 och 32.

    text: adress och prefix, t.ex. "192.168.19.133/24".

    Returnerar adressen och prefixet.
    """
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
    """Dela ett nät i lika stora delnät.

    Antalet måste vara en tvåpotens (2, 4, 8 ...), eftersom varje extra
    nätbit fördubblar antalet delnät. Kastar ValueError om antalet inte
    är en tvåpotens, eller om det nya prefixet skulle bli större än 32.

    nat: nätadressen för nätet som ska delas.
    prefix: nätets prefix.
    antal: hur många delnät nätet ska delas i.

    Returnerar det nya prefixet och delnätens nätadresser.
    """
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
    """Räkna ut vilket nät en adress tillhör.

    cidr: adress med prefix, t.ex. "10.0.1.55/24".

    Returnerar nätet med prefix, t.ex. "10.0.1.0/24".
    """
    ip, prefix = tolka_indata(cidr)
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_till_tal(ip), mask)
    return f"{tal_till_ip(nat)}/{prefix}"


def main() -> None:
    """Läser argumenten från terminalen och räknar ut subnätet."""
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

    nat_visa: int | None = nat
    bc_visa: int | None = bc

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

    if args.dela is not None:
        try:
            nytt_prefix, delnat = dela_upp(nat, prefix, args.dela)
        except ValueError as fel:
            parser.error(str(fel))
        print(f"\nDelat i {args.dela} delar (/{nytt_prefix}):")
        for start in delnat:
            print(f"{tal_till_ip(start)}/{nytt_prefix}")


if __name__ == "__main__":
    main()
