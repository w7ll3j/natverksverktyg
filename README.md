# natverksverktyg

Egna nätverksverktyg i Python, byggda och testade i ett simulerat nät
med Linux network namespaces. Projektet är till för att förstå
nätverksprotokoll på riktigt, genom att bygga paketen själv i stället
för att bara använda färdiga kommandon.

> **Används ansvarsfullt:**

> verktygen är byggda för lärande och får

> bara användas i nät som du äger eller har skriftligt tillstånd att testa.

## Installation

```bash
uv sync
```

Kräver Linux (testat i Ubuntu 26.04 i VirtualBox). Verktygen som skickar
eller lyssnar på paket behöver root och körs i labbnätets namespaces.

## Användning

### Labbnätet

```bash
./bygg-labbnat.sh
./riv-labbnat.sh
```

Bygger fyra namespaces (klient1, angripare, server, router) och två
bryggor. Alla nätverkskort får fasta MAC-adresser (`02:00:00:00:NN:HH`).

### Subnätkalkylator

```bash
uv run subnat.py 192.168.19.133/24
uv run subnat.py 192.168.19.0/24 --dela 8
```

*programmet räknar endast, rör aldrig nätverket. Därför körs "uv run subnat.py ..."*

### ARP-skanner

```bash
sudo ip netns exec klient1 .venv/bin/python arpskanner.py 10.0.1.0/24
sudo ip netns exec router .venv/bin/python arpskanner.py 10.0.1.0/24 --iface r-eth1
```

### ARP-varnare

```bash
sudo ip netns exec klient1 .venv/bin/python arpvarnare.py
sudo ip netns exec klient1 .venv/bin/python arpvarnare.py --kanda kanda-nat1.txt
```

*Utan `--kanda` lär sig varnaren vilka adresser som hör ihop. Med*
*`--kanda` jämförs trafiken mot en godkänd lista (DAI-läge).*

### Tester

```bash
uv run pytest -v
```

### Utdata

Alla verktyg visar sin hjälp med `--help`.


Varningar och resultat skrivs ut i terminalen.

## Antaganden

- Labbnätet är byggt med `bygg-labbnat.sh` innan verktygen körs.
- `kanda-nat1.txt` och `kanda-nat2.txt` matchar de fasta MAC-adresserna i byggskriptet.
- Varnaren upptäcker ARP-förfalskning men stoppar den inte.
