import argparse

from scapy.all import ARP, sniff

# Vad varnaren hittils har sett. {IP: MAC}
ip_till_mac = {}
mac_till_ip = {}


def hantera_paket(paket) -> None:
    """Anropas av sniff för varje ARP-paket."""
    ip = paket[ARP].psrc
    mac = paket[ARP].hwsrc

    #    print(f"{ip} påstår sig ha {mac}")

    if ip in ip_till_mac and ip_till_mac[ip] != mac:
        print(f"VARNING:\t{ip} bytte MAC: {ip_till_mac[ip]} > {mac}")

    ip_till_mac[ip] = mac

    tidigare = mac_till_ip.get(mac, set())
    if tidigare and ip not in tidigare:
        print(f"VARNING:\t{mac} påstår sig även vara {ip}, hade tidigare {tidigare}")

    if mac not in mac_till_ip:
        mac_till_ip[mac] = set()
    mac_till_ip[mac].add(ip)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ARP-varnare")
    parser.add_argument(
        "--iface", default="k1-eth0", help="nätverkskort (standard: k1-eth0)"
    )
    args = parser.parse_args()

    print(f"Lyssnar efter ARP på {args.iface} . . . (Ctrl+C för att avsluta)")
    sniff(prn=hantera_paket, filter="arp", iface=args.iface, store=False)
