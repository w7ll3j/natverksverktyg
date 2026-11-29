"""e
"""

import argparse
from scapy.all import raw
import struct
from subnat import tal_till_ip

ICMP_TYPER = {0: "Echo reply", 3: "Destination unreachable", 8: "Echo request", 11: "Time exceeded",}

# Plockar ut korrekta bytes
#data = raw(paket)
#mottagare = data[0:6]
#avsandare = data[6:12]
#typ = data[12:14]

# gör om typdelen från bytes till tal
#(typ,) = struct.unpack("!H", data[12:14])


def avkoda_ethernet(data: bytes) -> tuple[str, str, int, bytes]:
    """..."""
    mottagare = data[0:6]
    avsandare = data[6:12]
    resten = data[14:]

    (typ,) = struct.unpack("!H", data[12:14])

    return mottagare.hex(":"), avsandare.hex(":"), typ, resten


def avkoda_ipv4(data: bytes) -> tuple[int, int, int, int, str, str, bytes]:
    """..."""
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


def avkoda_icmp(data):
    """..."""
    typ, kod = struct.unpack("!BB", data[0:2])

    return typ, kod


def avkoda_udp(data):
    """..."""
    kalla, mal, langd, kontrollsumma = struct.unpack("!HHHH", data[0:8])
    resten = data[8:]

    return kalla, mal, langd, kontrollsumma, resten






if __name__ == "__main__":
    ...
