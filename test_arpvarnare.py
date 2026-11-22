from scapy.all import ARP, Ether

from arpvarnare import hantera_paket


def paket(ip: str, mac: str):
    """Bygg ett ARP-svar som påstår att ip finns hos mac (skickas aldrig ut)."""
    return Ether() / ARP(op="is-at", psrc=ip, hwsrc=mac)


print("\nTest 1: samma IP byter MAC. Ska ge en varning.")
hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01"))
hantera_paket(paket("10.0.1.200", "02:00:00:00:00:02"))

print("\nTest 2: samma MAC påstår sig även vara IP. Ska ge en varning om flera IP.")
hantera_paket(paket("10.0.1.201", "02:00:00:00:00:03"))
hantera_paket(paket("10.0.1.202", "02:00:00:00:00:03"))

print("\nTest 3: samma påstående två gånger. Ska inte ge en varning)")
hantera_paket(paket("10.0.1.203", "02:00:00:00:00:04"))
hantera_paket(paket("10.0.1.203", "02:00:00:00:00:04"))

print("\nTest 4: IP från Test 1 byter tillbaka till första MAC. Ska ge en varning.")
hantera_paket(paket("10.0.1.200", "02:00:00:00:00:01\n"))
