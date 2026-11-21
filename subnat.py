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
    oktetter.reverse()
    return ".".join(str(o) for o in oktetter)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Subnätskalkylator")
    parser.add_argument("ip", help="IP-adress, t.ex. 192.168.19.133")
    args = parser.parse_args()

    tal = ip_till_tal(args.ip)
    print(tal)
    print(tal_till_ip(tal))

