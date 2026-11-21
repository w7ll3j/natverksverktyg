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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Subnätskalkylator")
    parser.add_argument("ip", help="IP med prefix, t.ex. 192.168.19.133/24")
    args = parser.parse_args()

    ip, prefix = args.ip.split("/")
    prefix = int(prefix)

    ip_tal = ip_till_tal(ip)
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_tal, mask)

    print(f"{'Mask:':<12}{tal_till_ip(mask)}")
    print(f"{'Nätadress:':<12}{tal_till_ip(nat)}")
    print(f"{'Broadcast:':<12}{tal_till_ip(broadcast(nat, mask))}")
