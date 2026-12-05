# natverksverktyg

Egna nätverksverktyg i Python, byggda och testade i ett simulerat nät
med Linux network namespaces. Projektet är till för att förstå
nätverksprotokoll på riktigt, genom att bygga och avkoda paketen själv
i stället för att bara använda färdiga kommandon.

> **Använd ansvarsfullt:** verktygen är byggda för lärande och får bara
> användas i nät som du äger eller har tillstånd att testa.

## Installation

```bash
uv sync
```

`uv sync` installerar även verktygen som kommandon (`subnat`, `minping` med flera) i
`.venv/bin/`, så att de kan köras utan sökväg till Python-filen.

Kräver Linux (testat i Ubuntu 26.04 i VirtualBox). Verktygen som skickar
eller lyssnar på paket behöver root och körs i labbnätets namespaces.

## Användning

### Labbnätet

```bash
./skript/bygg-labbnat.sh
./skript/riv-labbnat.sh
```

Bygger fyra namespaces (klient1, angripare, server, router) och två
bryggor. Alla nätverkskort får fasta MAC-adresser (`02:00:00:00:NN:HH`).

| Namespace | Adress | Nät |
|---|---|---|
| klient1 | 10.0.1.10 | nät 1 (10.0.1.0/24) |
| angripare | 10.0.1.66 | nät 1 (10.0.1.0/24) |
| router | 10.0.1.1 och 10.0.2.1 | båda näten |
| server | 10.0.2.10 | nät 2 (10.0.2.0/24) |

### Subnätkalkylator (Del 1)

```bash
uv run subnat 192.168.19.133/24
uv run subnat 192.168.19.0/24 --dela 8
```

*Programmet räknar bara och rör aldrig nätverket, så det behöver varken
sudo eller ett namespace.*

### ARP-skanner (Del 2)

```bash
sudo ip netns exec klient1 .venv/bin/arpskanner 10.0.1.0/24
sudo ip netns exec router .venv/bin/arpskanner 10.0.1.0/24 --iface r-eth1
sudo ip netns exec klient1 .venv/bin/arpskanner 10.0.1.0/24 --timeout 1
```

*Skickar en ARP-förfrågan till varje värdadress i nätet och listar IP- och
MAC-adress för dem som svarar.*

### ARP-varnare (Del 2)

```bash
sudo ip netns exec klient1 .venv/bin/arpvarnare
sudo ip netns exec klient1 .venv/bin/arpvarnare --kanda data/kanda-nat1.txt
```

*Utan `--kanda` lär sig varnaren vilka adresser som hör ihop. Med
`--kanda` jämförs trafiken mot en godkänd lista (DAI-läge).*

### Ping (Del 3)

```bash
sudo ip netns exec klient1 .venv/bin/minping 10.0.2.10
sudo ip netns exec klient1 .venv/bin/minping 10.0.2.10 -c 10 -s 1000 --timeout 1
sudo ip netns exec klient1 .venv/bin/minping 10.0.2.10 -c 2 -s 1472 --df
```

*`-c` är antal pingar, `-s` storleken på datadelen, `--timeout` hur
länge varje ping väntar på svar och `--df` sätter flaggan Don't Fragment.
Med `--df` och ökande `-s` går det att hitta största paketstorleken på
vägen. Säger en router att paketet är för stort skrivs MTU:n för nästa
länk ut.*

### Traceroute (Del 3)

```bash
sudo ip netns exec klient1 .venv/bin/mintraceroute 10.0.2.10
sudo ip netns exec klient1 .venv/bin/mintraceroute 10.0.2.99 --timeout 5
```

*Avbryter när målet svarar, när en router meddelar att målet inte kan
nås, eller efter `--max-stjarnor` hopp i rad utan svar (standard 3).*

### TCP-handskakning (Del 4)

Förbered en gång efter varje bygge av labbnätet:

```bash
./skript/forbered-del4.sh
```

Skriptet lägger in en nft-regel i klient1 med de här raderna:

```bash
sudo ip netns exec klient1 nft add table inet labb
sudo ip netns exec klient1 nft add chain inet labb ut '{ type filter hook output priority 0; }'
sudo ip netns exec klient1 nft add rule inet labb ut tcp flags \& rst == rst drop
```

*nft-regeln behövs eftersom Scapy skickar paket förbi kärnan. Utan den
svarar kärnan på SYN-ACK med RST och förstör handskakningen.*

Starta sedan en webbserver i server-namespacet på port 8080:

```bash
sudo ip netns exec server python3 -m http.server 8080
```

Kör handskakningen:

```bash
sudo ip netns exec klient1 .venv/bin/handskakning 10.0.2.10 8080
sudo ip netns exec klient1 .venv/bin/handskakning 10.0.2.10 8080 --get
sudo ip netns exec klient1 .venv/bin/handskakning 10.0.2.10 8080 --avslut rst
```

*Klassificerar porten som öppen, stängd eller filtrerad. `--get` hämtar
en webbsida över den egna anslutningen, och `--avslut` väljer om
anslutningen stängs med FIN eller RST.*

### Mini-Wireshark (Del 5)

```bash
sudo ip netns exec klient1 .venv/bin/miniwireshark --iface k1-eth0
sudo ip netns exec klient1 .venv/bin/miniwireshark --iface k1-eth0 --detalj
sudo ip netns exec klient1 .venv/bin/miniwireshark --iface k1-eth0 --fil ping.txt
```

*Avkodar Ethernet, IPv4, ICMP, TCP och UDP byte för byte, och visar
namnet i DNS-frågor på port 53. `--detalj` visar alla fält per lager,
`--fil` sparar utskriften till en fil och `--antal` stannar efter ett
visst antal paket.*

### Tester

```bash
uv run pytest -v
```

*Varje verktyg har en egen testfil. Testerna använder byggda paket och
påhittade bytes, och byter ut funktionerna som skickar paket mot
låtsasfunktioner med pytests monkeypatch. Därför kräver de varken root
eller nätverk.*

### Utdata

Alla verktyg visar sin hjälp med `--help`. Resultat och varningar skrivs
ut i terminalen. Felaktig indata, som en port utanför 1–65535 eller ett
nätverkskort som inte finns, ger ett kort felmeddelande i stället för en
krasch. Mini-Wireshark kan även spara sin utskrift till en fil
med `--fil`.

Förutsägelser, resultat och skärmbilder från Wireshark för varje del finns
i `anteckningar.md`, med bilderna i mappen `bilder/`.

## Antaganden

- Labbnätet är byggt med `skript/bygg-labbnat.sh` innan verktygen körs.
- `data/kanda-nat1.txt` och `data/kanda-nat2.txt` matchar de fasta MAC-adresserna i byggskriptet.
- Varnaren upptäcker ARP-förfalskning men stoppar den inte.
- Handskakningen kräver nft-regeln i klient1. Regeln stoppar även
  `--avslut rst`, eftersom den kastar alla utgående RST.
- En brandvägg som svarar med `reject with tcp reset` får en filtrerad
  port att se stängd ut. Handskakningen kan inte skilja dem åt.
- Svarstiderna från minping.py och mintraceroute.py är högre än med Linux
  egna verktyg, eftersom Scapy lägger till tid runt varje paket.
- Mini-Wireshark avkodar bara IPv4. Andra Ethernet-typer, som ARP och
  IPv6, visas med sin typ men avkodas inte.
- Mini-Wireshark avkodar bara namnet i DNS-frågan, inte resten av
  DNS-meddelandet.
- Med `--df` och en storlek som inte ryms i det egna nätverkskortets MTU
  skickas paketet inte. Scapy skriver då ut ett eget felmeddelande med en
  traceback, och pingen räknas som förlorad.
