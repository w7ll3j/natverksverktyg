import ipaddress
import random

from subnat import broadcast, ip_till_tal, natadress, prefix_till_mask, tal_till_ip

ANTAL_TESTER = 1000

for i in range(ANTAL_TESTER):
    # slumpa en adress och ett prefix
    ip_tal = random.randint(0, 0xFFFFFFFF)
    prefix = random.randint(0, 32)
    ip = tal_till_ip(ip_tal)

    # facit från ipaddress
    natet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)

    # min kalkylator
    mask = prefix_till_mask(prefix)
    nat = natadress(ip_till_tal(ip), mask)
    bc = broadcast(nat, mask)

    # jämför
    assert ip == str(ipaddress.ip_address(ip_tal)), f"tal_till_ip fel: {ip}"
    assert ip_till_tal(ip) == ip_tal, f"ip_till_tal fel: {ip}"
    assert tal_till_ip(mask) == str(natet.netmask), f"Mask fel: {ip}/{prefix})"
    assert tal_till_ip(nat) == str(natet.network_address), (
        f"Broadcast fel: {ip}/{prefix}"
    )
    assert tal_till_ip(bc) == str(natet.broadcast_address), (
        f"Broadcast fel: {ip}/{prefix}"
    )

print(f"Alla {ANTAL_TESTER} tester gick igenom!")
