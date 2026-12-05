# Anteckningar: natverksverktyg

## Del 0: Labbnätet

### Förutsägelse

- klient1 ska kunna pinga servern via routern, men bara om routern skickar vidare paket mellan näten
- Ping till 8.8.8.8 ska inte fungera, eftersom labbnätet är isolerat från internet

### Resultat

- Första pingen klient1 > server misslyckades. `ip_forward` var inte påslaget i routern.
  Det gäller per namespace och måste sättas på varje gång, så det ligger nu i `bygg-labbnat.sh`
- Efter det fungerade klient1 > server och angripare > klient1
- 8.8.8.8 svarade inte, som förutsagt
- I Wireshark (på `k1-kabel`) syntes klient1 ARP:a efter routerns MAC (10.0.1.1),
  inte serverns, eftersom servern ligger i ett annat nät

![ARP efter routern och ping till servern](bilder/del0-arp-och-ping.png)

### Lärdomar

- veth-par = kabel, brygga = switch, namespace = egen dator
- En routingtabell innehåller nät, next hop och nätverkskort, inga MAC-adresser

---

## Del 1: Subnätkalkylator

### IP-adresser är tal

- En IPv4-adress är ett helt 32-bitars tal.
  Punkterna finns bara för att dela upp det tydligt, så att vi kan läsa det.
- 192.168.19.133 = 3232240517.
- `<< 8` flyttar bitarna 8 steg åt vänster, och ger plats för nästa oktett.

### Nätmask

- /24 betyder 24 ettor följt av 8 nollor. Ettorna är nätdelen, nollorna är värddelen.
- Masken säger vilka bitar som är nät.

### Nätadress = IP & mask

- `&` ger 1 endast där båda bitarna är 1, annars 0.
- Masken har ettor i nätdelen och nollor i värddelen. `IP & mask` behåller därför
  IP-adressens bitar i nätdelen och nollar alla värdbitar. Det ger nätadressen.
- `&` fungerar som ett filter som släpper bara igenom vissa bitar.

### Broadcast = nätadress | wildcard

- Wildcard är masken omvänd (`mask ^ 0xFFFFFFFF`): nollor i nätdelen och ettor i värddelen.
- `|` ger 1 där minst en av bitarna är 1. Så alla värdbitar blir 1 i stället för 0, eftersom wildcard har ettor där.

### Antal värdar

- Sista - första + 1. "+ 1" behövs för att räkna med båda ändarna och undvika off-by-one.

### /31 och /32

- /32 = en enda adress. Ingen nätadress eller broadcast, adressen tillhör värden.
- /31 = två adresser. Används oftast för point-to-point, där det endast finns två enheter som
  behöver IP-adresser.
- 0.0.0.0/0 = alla adresser som finns.

### Resultat

![Subnätkalkylatorn i båda lägena](bilder/del1-subnat.png)

![Testerna mot ipaddress](bilder/del1-tester.png)

### Reflektion

Prefix /31 är det minst slösaktiga prefixet, då det endast ger exakt 2 adresser. De båda kan
användas som värdadresser i punkt-till-punkt-kommunikation mellan router A och router B.

/30 ger 4 adresser, varav 2 reserveras till broadcast- och nätadress. Om nätet endast
ska gälla punkt-till-punkt behövs inte dessa två och blir därför onödiga.
/32 ger endast en adress och kan ej adressera två ändar av en länk. Används för loopback bl.a.

200 länkar med /30 ger 800 adresser, men bara 400 används för kommunikation, resten
försvinner till broadcast- och nätadresserna.
200 länkar med /31 ger 400 adresser, vilket är exakta antalet IP-adresser som behövs.
Företagets tillgängliga IPv4-adressutrymme kan därför användas betydligt sparsammare,
vilket spelar roll eftersom det finns ett begränsat antal IPv4-adresser, så det måste räcka 
dagens behov och framtida expansion.

Att använda olika stora subnät i samma adressblock efter behov, t.ex. /31 för routerlänkar 
och /24 för en stor avdelning, kallas VLSM (Variable Length Subnet Masking).

---

## Del 2: ARP-skanner och ARP-varnare

### Förutsägelse

- Skannern i klient1 ska hitta routern (10.0.1.1) och angripare (10.0.1.66)
- klient1 själv syns inte, eftersom det är den som frågar
- Servern (10.0.2.10) syns inte, eftersom ARP-broadcast stannar på lokala nätet.

### Resultat

Skanning från klient1:

```
IP-adress       MAC-adress
10.0.1.1        02:00:00:00:01:01
10.0.1.66       02:00:00:00:01:66
```

Skanning från routern (`--iface r-eth1`) hittade i stället klient1 och angripare.
Från routern på `r-eth2` hittades servern.

I Wireshark (filter `arp`): 254 förfrågningar till `ff:ff:ff:ff:ff:ff` och två svar.

![ARP-skanningen i Wireshark](bilder/del2-arp-skanning.png)

Första försöket fick inget svar: jag hade skrivit broadcast-adressen med bindestreck
(`ff-ff-ff-ff-ff-ff`, Windows). Scapy vill ha kolon.

### Varnaren

- **Vanligt läge:** lär sig IP > MAC från trafiken och varnar när en IP byter MAC,
  eller när en MAC påstår sig ha flera IP-adresser
- **DAI-läge (`--kanda`):** jämför mot en godkänd lista per nät (`kanda-nat1.txt`, `kanda-nat2.txt`)
  och varnar för fel MAC eller okänd IP. Samma fel varnas bara en gång.

![Varnaren upptäcker MAC-bytet](bilder/del2-varnare.png)

### Varför går ARP att lura?

En dator tror på ett ARP-svar utan att kolla vem som skickade det,
och uppdaterar sin ARP-tabell även om den aldrig frågade. Därför är DAI (Dynamic ARP Inspection)
viktigt, som kontrollerar ARP-paket mot en betrodd databas. Min varnare härmar det med
två filer, men kan bara upptäcka, inte stoppa.

### Reflektion: upptäcka eller stoppa?

Varnaren sitter i klient1 och ser paketen först när de redan har kommit fram, så den kan bara
upptäcka (som ett IDS). För att stoppa måste skyddet sitta i vägen för trafiken: på **switchen**.
Där gör **Dynamic ARP Inspection** jobbet: switchen jämför ARP-paket mot en tabell över
giltiga IP-MAC-par (oftast från **DHCP snooping**) och kastar de som inte stämmer.
Switchen har ingen ARP-tabell, den har en MAC-adresstabell (MAC > port).

### Lärdomar

- `srp` för Layer 2 (Ethernet + ARP), `sr1` för Layer 3
- `psrc`/`hwsrc` = avsändaren, `pdst`/`hwdst` = mottagaren.
- `sniff(prn=funktion)` anropar funktionen för varje paket. `lambda` behövs när funktionen
  vill ha fler argument än paketet
- Minne som ska finnas kvar mellan anrop måste ligga utanför funktionen
- För många varningar gör att man missar de viktiga

---

## Del 3: Egen ping och traceroute

### Förutsägelse: TTL-experimentet

- Ping från klient1 till servern med **TTL 1**: routern svarar med typ 11 (time-exceeded),
  eftersom TTL blir 0 i routern. Rätt.
- Med **TTL 2**: jag trodde att routern svarar med typ 0. Fel: det är **servern** som svarar
  med echo-reply, eftersom TTL räcker till routern och ett hopp till.

### Resultat: TTL-experimentet

- TTL 1: svar från 10.0.1.1, `time-exceeded`, kod `ttl-zero-during-transit`
- Svaret innehöll en **kopia av mitt eget paket** (IP in ICMP), så att avsändaren
  vet vilket paket felet gäller
- Det yttre IP-lagret hade TTL 64, eftersom routern skapade ett nytt paket med sitt eget standardvärde
- TTL 2: svar från 10.0.2.10, echo-reply

![Time-exceeded med kopian av mitt paket](bilder/del3-ttl1.png)

### Steg A: minping.py

- Egen ping med ID, sekvensnummer, svarstid och statistik
- Första pingen tog ca 200 ms, de följande 30-70 ms. Variationen kallas **jitter**
- Scapy lägger till tiotals millisekunder runt varje paket. Linux egen `ping` visar
  under 0,1 ms i labbnätet. Mätverktyget påverkar det man mäter.

![minping.py med statistik](bilder/del3-minping.png)

![Mitt ID och sekvensnummer i Wireshark](bilder/del3-id-och-seq.png)

### Förutsägelse: traceroute

- Först trodde jag tre hopp: 10.0.1.0 > 10.0.2.0 > 10.0.2.10. Fel: nätadresser kan inte svara.
- Rättat: två rader, 10.0.1.1 och sedan 10.0.2.10
- ICMP-typ på rad 1: jag gissade 8. Fel: 8 är det klient1 skickar. Routern svarar med **11**.

### Resultat: traceroute

Mot servern:

```
1    10.0.1.1         17.32 ms
2    10.0.2.10        16.19 ms
```

Mot en adress i nät 2 som inte finns (10.0.2.99, `--timeout 5`):

```
1    10.0.1.1         21.05 ms
2    10.0.1.1         3091.23 ms
10.0.2.99 kan inte nås.
```

- Rad 2 är **typ 3** (destination unreachable). Routern väntade ca 3 sekunder på ARP-svar
  innan den gav upp. Med tidsgränsen 2 sekunder blev det en stjärna i stället.
- Routern svarar från 10.0.1.1 även på rad 2, eftersom den använder adressen på det kort
  som svaret går ut genom, mot klient1.

Mot en adress i mitt eget nät som inte finns (10.0.1.99):

- Bara stjärnor, och varningen *MAC address to reach destination not found. Using broadcast*.
  Ingen svarar på ARP, så Scapy skickar till broadcast-MAC, men ingen har adressen.
- Lösning: `--max-stjarnor` (standard 3) avbryter efter så många hopp i rad utan svar

![Min traceroute jämförd med Linux traceroute](bilder/del3-traceroute.png)

#### Skillnader mot Linux traceroute

- **Protokoll:** min traceroute skickar ICMP (ping). Linux traceroute skickar UDP som standard.
- **Antal paket:** min traceroute skickar 1 paket per hopp och visar 1 tid per rad.
  Linux traceroute skickar 3 paket per hopp och visar 3 tider per rad.
- **Hur den vet att den är framme:** routrarna på vägen svarar med Time exceeded (typ 11).
  Målet svarar med något annat. Min traceroute får Echo reply (typ 0). Linux traceroute
  skickar till medvetet ovanliga portar, 33434 och uppåt, där inget program lyssnar,
  så målet svarar Port unreachable (typ 3, kod 3).
- **Väntar eller inte:** Linux traceroute skickar alla paket med olika TTL på en gång,
  och svaren kommer i blandad ordning. Varje paket har en egen målport, och ICMP-svaret
  innehåller en kopia av paketet, så traceroute kan para ihop svaren. Min traceroute
  skickar TTL 1, väntar, TTL 2, väntar, och så vidare. Linux traceroute skickar alltså
  onödiga paket men blir klar fortare, medan min aldrig skickar onödiga paket men blir
  långsammare.
- **Tider:** Linux traceroute visar under 0,1 ms, min 9–60 ms, eftersom Scapy lägger
  till tid runt varje paket.
- **Root:** min traceroute kräver root, eftersom Scapy bygger egna paket. Linux
  traceroute gör det inte, eftersom vanliga program får skicka UDP.

### Utmaning: Don't Fragment och MTU

Mål: sätta DF-flaggan och öka storleken steg för steg, tills paketet inte längre går fram.
Då vet jag största paketstorleken på vägen, ungefär som `ping -f -l` i Windows.

#### Förutsägelse

**MTU på r-eth2 sänks till 1400.**
1. Jag tror största datastorleken som går fram från klient1 till servern är
   1372, eftersom IPv4-huvudet har 20 bytes, plus ICMP-huvudets 8 bytes. Datadelen
   får vara MTU - 28 som störst.
2. När paketet är för stort tror jag att mottagaren, servern, svarar med
   ICMP-typ 3 och kod 4 (fragmentation needed).

#### Förberedelse

```bash
sudo ip netns exec router ip link set r-eth2 mtu 1400
sudo ip netns exec router ip link show r-eth2
```

- `ip link show` visade mtu 1400 på r-eth2. Alla andra kort hade kvar 1500.
- Återställs med `mtu 1500`, eller genom att bygga om labbnätet.
- Wireshark körs i värdens namespace, så jag spelar in kabeländen k1-kabel
  i stället för k1-eth0. Veth-paret är en kabel, så trafiken är densamma.

#### Resultat: Linux egen ping

```bash
sudo ip netns exec klient1 ping -M do -s 1372 -c 1 10.0.2.10
sudo ip netns exec klient1 ping -M do -s 1373 -c 1 10.0.2.10
```

- -M do sätter DF. -s är datadelens storlek.
- 1372 byte gick fram.
- 1373 byte svarade med Frag needed and DF set. Routern svarade med ICMP-typ 3 och kod 4.
- Detta bekräftar min teori om att 28 bytes upptas av ICMP- samt IPv4-huvudet.

![ICMP Fragmentation needed i Wireshark](bilder/del3-frag-needed.png)

#### Resultat: minping.py med --df

- 1372 byte: svar
- 1373 byte svarade enligt programmet med `Fragmentering behövs men DF är satt (mtu = 1400)`

![minping.py med --df](bilder/del3-minping-df.png)

#### Problem och lärdomar

- Första gången svarade routern med ICMP typ 3, kod 4 (Fragmentation needed), eftersom
  vägen hade en lägre MTU än paketets storlek och DF var satt. Linux sparar då MTU:n i
  sin PMTU-cache. Kör man samma kommando igen känner Linux redan till att vägen har
  en lägre MTU, och stoppar paketet lokalt med "Message too long". Paketet skickas inte, 
  och därför syns inget i Wireshark. Minnet går ut efter cirka 10 minuter, och
  kan rensas med ip route flush cache.
- minping.py fick routerns svar "Fragmentering behövs men DF är satt" varje gång, eftersom
  Scapy bygger ICMP-paketen själv och skickar dem direkt ut på nätverkskortet, förbi kärnans
  vanliga IP-mekanism. Därför använder minping inte kärnans PMTU-cache, och paketen stoppas
  aldrig lokalt.
- -s 1800 --df gick fram trots att flaggan --df var satt. Paketen var 1828 byte och
  rymdes inte i klient1:s eget kort (MTU 1500). I Wireshark såg jag att paketen delades
  upp i fragment och att servern satte ihop dem. Det var Scapy som fragmenterade paketen
  automatiskt, så jag stängde av det med `conf.auto_fragment = False` när
  --df används.
- -s 1473 --df når aldrig routern, eftersom paketet först måste passera klient1:s eget
  nätverkskort. MTU är 1500, och paketet är sammanlagt 1473 + 28 = 1501 byte, så klient1
  säger själv ifrån med ett lokalt fel (Message too long). Routern ser aldrig paketet
  och kan inte svara.
- Verktyget man använder för att undersöka något kan påverka resultatet.
  Jag ville mäta största paketstorleken som går fram med DF, men Scapy delade själv upp
  paketen. Utan att titta i Wireshark hade jag dragit fel slutsats.
- Scapys felmeddelande vid för stora paket: jag har valt att låta det vara så utan en
  "finare" utskrift.

#### Vad stämde med förutsägelsen?

- Förutsägelse 1 stämde: 1372 byte gick fram och 1373 byte inte. De 28 byten för
  IPv4- och ICMP-huvudet måste rymmas inom MTU:n, så datadelen får vara högst MTU - 28.
- Förutsägelse 2 stämde delvis. ICMP typ 3, kod 4 var rätt, men det var routern som
  svarade, inte servern. Paketet kom aldrig fram till servern, eftersom det stoppades 
  vid routerns kort.

#### Koppling till VPN och tunnlar

En VPN-tunnel lägger till egna huvuden runt varje paket. Det inre paketet får då mindre
plats, precis som när jag sänkte MTU:n på r-eth2: tunneln blir en trång passage mitt
på vägen. Därför har ett VPN-kort en lägre MTU, så att paketen skapas tillräckligt små
från början för att rymmas inom 1500 byte även efter att tunnelns huvuden har lagts på.

### Lärdomar

- **TTL** räknar hopp, inte tid. Varje router drar av 1, och vid 0 kastas paketet.
- ICMP-typer: **0** echo-reply, **3** destination unreachable, **8** echo-request, **11** time-exceeded
- Traceroute fungerar genom att öka TTL ett steg i taget och se vem som svarar
- Traceroute avslutas av tre anledningar: målet svarar (typ 0), en router säger att målet
  inte går att nå (typ 3), eller för många hopp i rad utan svar
- argparse gör om bindestreck till understreck: `--max-hopp` blir `args.max_hopp`
- Uppdatera en räknare **innan** beslut fattas utifrån den, annars blir det off-by-one

### Reflektion

En traceroute fungerar bara för att routrar följer reglerna och skickar Time Exceeded.
Ett vanligt trick en administratör kan göra är att ställa in routern på att inte svara
på ICMP. Det innebär att routern inte syns i tracerouten, eftersom den inte ger något
svar tillbaka. Det betyder inte att traceroute stoppas, utan bara att routern inte ger
något svar. Det är bra om man vill förhindra kartläggning av nätverket, då routern inte
identifieras på vägen. Det blir svårare att se vilka vägar ett paket tar, eller hur
nätverket är uppbyggt.

Ett problem är att felsökning blir svårare. Det blir svårare att identifiera var
fördröjningar uppstår eller var paket försvinner.

Min traceroute beter sig lite annorlunda. Om hoppet inte svarar skrivs en stjärna ut,
och programmet går vidare till ett hopp längre bort. Efter tre stjärnor i rad ger den
upp. Skillnaden här är att programmet ger upp efter tre hopp i rad som standard, för att
inte vänta länge på hopp som aldrig svarar. Det är även en svaghet med --max-stjarnor,
då den kan ge upp fast målet finns längre bort.

---

## Del 4: TCP-handskakning för hand

### Mål

Bygga en TCP-anslutning paket för paket med Scapy: trevägshandskakning,
klassificera porten (öppen/stängd/filtrerad), skicka HTTP GET och stänga
med FIN eller RST.

### Varför nft-regeln?

Scapy skickar paket förbi kärnan. När SYN-ACK kommer
tillbaka känner kärnan inte till anslutningen och skickar RST, som förstör
handskakningen. Regeln kastar utgående RST från klient1.
Bieffekt: även `--avslut rst` stoppas av regeln.

![Kärnans RST förstör handskakningen](bilder/del4-karnans-rst.png)

### Handskakningen

1. SYN: klienten väljer ett slumpat seq-nummer (ISN).
2. SYN-ACK: servern svarar med eget seq och ack = klientens seq + 1.
3. ACK: klienten svarar med seq = serverns ack och ack = serverns seq + 1.

### Portens tre lägen

| Läge | Vad som händer | Vad programmet ser |
|---|---|---|
| Öppen | Ett program lyssnar | SYN-ACK |
| Stängd | Inget program lyssnar, kärnan svarar själv | RST-ACK (flags=RA) direkt |
| Filtrerad | En brandvägg stoppar paketet | Inget svar (timeout) eller ICMP |

### Test med brandvägg i server (port 9090)

Jag använde nft i server-namespacet.

```bash
sudo ip netns exec server nft add table inet labb
sudo ip netns exec server nft add chain inet labb in '{ type filter hook input priority 0; }'
sudo ip netns exec server nft add rule inet labb in tcp dport 9090 drop
```

| Regel | Svar | Programmet rapporterar |
|---|---|---|
| Ingen regel, inget program (7777) | RST-ACK från kärnan | stängd, direkt |
| `drop` | Inget | filtrerad, efter timeout |
| `reject with tcp reset` | RST från brandväggen | stängd, direkt |
| `reject` | ICMP typ 3, kod 3 (Port unreachable) | filtrerad, direkt |

![Öppen port](bilder/del4-oppen.png)

![Stängd port](bilder/del4-stangd.png)

![Filtrerad med drop](bilder/del4-drop.png)

![Reject med RST](bilder/del4-reject-rst.png)

![Reject med ICMP](bilder/del4-reject-icmp.png)

### Deny (drop) kontra reject

- drop/deny: paketet kastas tyst. Avsändaren väntar tills timeout.
  Gör skanning långsammare men visar att något filtrerar.
- reject: brandväggen svarar direkt (RST eller ICMP). Snabbare för
  legitima användare, och med RST ser porten ut att vara stängd.
- Slutsats: utifrån går det inte alltid att skilja stängd från filtrerad.

### HTTP GET över egen anslutning

- HTTP är text i ett fast format: förfrågningsrad, huvuden, tom rad.
  Varje rad slutar med `\r\n`, och den tomma raden markerar slutet.
  `GET / HTTP/1.0\r\nHost: 10.0.2.10\r\n\r\n`
- HTTP/1.0 i stället för 1.1: servern stänger själv med FIN efter svaret,
  så programmet vet när svaret är klart.
- Klientens seq ökar med antalet byte i förfrågan.
- Varje paket från servern med data bekräftas med ACK:
  seq = mitt nästa nummer
  ack = serverns seq + antal byte i paketet.
- Serverns FIN besvaras med FIN-ACK (ack + 1), så stängs anslutningen
- Svaret är en katalogvisning (directory listing) av mappen där webbservern startades.
  Allt i mappen kan läsas av alla som når servern.

![HTTP GET över min egen anslutning](bilder/del4-get-terminal.png)

![HTTP GET i Wireshark](bilder/del4-get-wireshark.png)

### Problem och lärdomar

- Kärnan skickade RST och förstörde handskakningen, löst med nft-regeln.
- AsyncSniffer i Scapy 2.8 tar ingen timeout i konstruktorn.
  `join(timeout=...)` behövs, samt att kontrollera `.running` före `stop()`.
- Utan den tomma raden i HTTP-förfrågan svarar servern aldrig.
- Fel flaggor (FA i stället för PA) på förfrågan stänger anslutningen
  och gör seq-numret fel med 1.
- seq räknar byte och inte paket. Då kan mottagaren sortera, se luckor och slänga
  dubbletter, även om paketen delas upp annorlunda när de skickas om.
- `nonlocal` behövs för att en inre funktion ska kunna ändra en variabel i funktionen utanför.

### Reflektion

Om en angripare skannar 1000 portar som har reject, ger varje port ett RST direkt.
Deny (drop) ger inget svar, och min handskakning.py, som testar en port i taget,
väntar som standard 2 sekunder innan den säger "filtrerad". Det tar cirka 33 minuter
för 1000 portar. Riktiga verktyg som nmap testar många portar samtidigt, men drop gör
ändå skanningen betydligt långsammare, vilket ger försvararen mer tid att upptäcka den.

Reject ger också angriparen kunskap om att datorn finns och att porten är stängd, så
att angriparen kan gå vidare till nästa port. Drop ger inget tydligt svar. Helt dold
blir dock porten inte. Tystnaden avslöjar att något filtrerar trafiken, och därför
blev resultatet "filtrerad" i mitt test.

Här tillkommer också ett problem med felsökningen, eftersom det blir svårare för en
vanlig användare som skriver fel port eller försöker nå en avstängd tjänst att förstå
vad som är fel om brandväggen är satt på drop. Med reject får man snabbt veta vad
felet är, i stället för att sitta och vänta.

---

## Del 5: Mini-Wireshark (miniwireshark.py)

### Mål

Fånga paket och avkoda dem själv, byte för byte, utan att låta Scapy tolka dem.
Scapy används bara för att fånga (`sniff`) och för att göra om paketet till råa bytes (`raw()`).

### Uppbyggnad

En funktion per lager. Varje funktion avkodar sitt lager och lämnar resten vidare
till nästa (avkapsling):

- `avkoda_ethernet`: mottagarens MAC, avsändarens MAC och typ (byte 0–13)
- `avkoda_ipv4`: version, rubrikens längd, TTL, protokoll, källa och mål
- `avkoda_icmp`, `avkoda_udp`, `avkoda_tcp`: väljs utifrån protokollnumret (1, 17, 6)
- `avkoda_dns_namn`: namnet i en DNS-fråga, när käll- eller målporten är 53
- `visa_*`: skriver ut ett lager med alla fält i detaljläget
- `hantera`: anropas av `sniff` för varje paket och kopplar ihop allt

### Fälten och var de ligger

| Lager | Fält | Byte | Hur |
|---|---|---|---|
| Ethernet | mottagare, avsändare, typ | 0–5, 6–11, 12–13 | slicing, `.hex(":")`, `"!H"` |
| IPv4 | version och rubrikens längd | 0 | `>> 4` och `& 0x0F`, längden × 4 |
| IPv4 | TTL, protokoll | 8, 9 | index |
| IPv4 | källa, mål | 12–15, 16–19 | `"!I"` och `tal_till_ip` från subnat.py |
| ICMP | typ, kod | 0, 1 | `"!BB"` |
| UDP | portar, längd, kontrollsumma | 0–7 | `"!HHHH"` |
| TCP | portar, seq, ack | 0–11 | `"!HHII"` |
| TCP | rubrikens längd | 12 | `>> 4`, × 4 |
| TCP | flaggor | 13 | en bit per flagga, `&` |
| DNS | namnet i frågan | från 12 | längdbyte + tecken, `00` sist (se nedan) |

### Resultat: ping

Med `ping -c 1` från klient1 till servern kom paketen i den här ordningen:

1. **ARP-förfrågan och ARP-svar**: klient1 frågar efter **routerns** MAC, eftersom servern
   ligger i ett annat nät (ARP efter next hop, som i Del 0).
   *Syns inte i bilden, eftersom klient1 redan hade routerns MAC sparad.*
2. **IPv4 med ICMP**: echo-request och echo-reply.
3. Fler **IPv6**-paket på slutet.
   *Syns inte i bilden, eftersom de bara dyker upp ibland.*

- TTL är 64 i förfrågan och 63 i svaret. Skillnaden beror på att svarspaketet
  passerar ett routerhopp på vägen tillbaka till klienten. Servern genererar
  ett nytt paket för svaret, och TTL minskas sedan med 1 när paketet passerar routern.
- Utskriften stämde fält för fält med samma paket i Wireshark

![Min utskrift jämförd med Wireshark](bilder/del5-jamforelse-ping.png)

### Resultat: TCP-handskakning med curl

Med webbservern på 8080 och `curl http://10.0.2.10:8080/` från klient1 syntes
**S**, **SA**, **A**, sedan **PA** med förfrågan, serverns svar och till sist **FA** åt båda håll.
Klientens seq ökade med 1 efter SYN och med antalet byte i förfrågan efter GET.

![Handskakningen avkodad av miniwireshark](bilder/del5-curl.png)

### Okända protokoll

- Paket som inte är IPv4 skrivs ut med sin Ethernet-typ, t.ex. `ARP (0x0806)` och `IPv6 (0x86dd)`,
  och okända typer som "okänt protokoll". Programmet kraschar inte på dem.
- Första gången jag körde detaljläget skrevs bara Ethernet-block ut i en evig ström.
  Orsak: jag lyssnade på VM:ens vanliga nätverkskort med mycket bakgrundstrafik (IPv6 m.m.),
  inte på labbnätet. I namespacet på `k1-eth0` är det tystare.

### Spara till fil

- `--fil` omdirigerar all utskrift till en fil med `contextlib.redirect_stdout`,
  utan att någon `print` behöver ändras
- `sniff` måste köras **inuti** `with`-blocket, annars hamnar inget i filen
- `buffering=1` (radbuffring) gör att varje rad skrivs direkt, så att filen
  kan följas live med `tail -f`. Utan det samlar Python ihop raderna och skriver i omgångar.
- `"w"` skriver över filen vid varje körning.

![Utskriften sparas till fil](bilder/del5-fil.png)

### Kantfall och trasiga paket

- Ett paket som är kortare än sina rubriker får struct.unpack att kasta struct.error och
  index som data[13] att kasta IndexError. Utan skydd kraschar hela programmet. Därför
  fångar hantera båda felen med try/except, och paketet skrivs ut som trasigt i stället.
- Om ett analysverktyg kraschar av konstiga paket så kan angripare utnyttja det, genom att avsiktligt
  skicka trasiga paket. Då slutar verktyget lyssna och angriparen kan fortsätta utan att det syns.
- try/except ska endast omfatta den kod som kan orsaka just det fel man vill fånga.
  Om filen för --fil öppnas inuti samma try som with så fångas både fel från with open() och från sniff().
  Om jag kör programmet utan sudo så hade sniff() kastat PermissionError, som är en sorts OSError,
  och "kan inte skriva till "abc.txt' hade printats. Meddelandet säger att filet är problemet, fast 
  det egentligen var avlyssningen som saknade behörighet.

### Utmaning: avkoda namnet i en DNS-fråga

Mål: skriva ut namnet i DNS-frågor på UDP port 53, och själv lista ut hur namnet är
kodat genom att jämföra bytepanelen i Wireshark med namnet.

```bash
sudo ip netns exec klient1 dig @10.0.2.10 iths.se +tries=1 +timeout=1
```

Labbnätet har ingen DNS-server, men det gör inget. Uppgiften gäller namnet i frågan,
och frågan skickas iväg från klient1 oavsett om någon kan svara, så miniwireshark
fångar den ändå. Servern har inget program som lyssnar på port 53, så den svarar
med ICMP Port unreachable (typ 3, kod 3).

#### Hur namnet är kodat

```
hex:     04  69 74 68 73  02  73 65  00
tecken:   ·   i  t  h  s   ·   s  e   ·
```

DNS skickar namnet utan punkter. Varje del (etikett) har i stället en byte framför sig
som anger hur många tecken som kommer: 04 före iths och 02 före se. Med www.iths.se blev
det tre längdbyte: 03, 04 och 02. Namnet slutar med 00, en etikett med längden 0, som är
roten. Längdbyten är inga giltiga bokstäver, så Wireshark visar dem som en mittenpunkt  i bytepanelen.

![Namnet i Wiresharks bytepanel](bilder/del5-dns-namn.png)

#### Resultat

![miniwireshark visar DNS-namnet](bilder/del5-dns-miniwireshark.png)

#### Problem och lärdomar

- position anger vilken plats i paketet man står på, medan data[position] ger innehållet
  på den platsen. position var 20, alltså platsen, men byten på plats 20 var 00. Därför
  blev langd 0.
- while True med break passar bra när man inte vet hur många varv loopen ska gå, men vet
  vilket villkor man vill avsluta på. Man vet inte hur många etiketter ett DNS-namn har,
  men man vet att det slutar på 00.
- Variabeln för DNS-namnet skapades bara när porten var 53, så för vanlig UDP fanns ingen
  variabel. Koden försökte ändå använda den i print och i visa_dns, vilket gav
  UnboundLocalError. Jag gav därför variabeln startvärdet None före if-satsen, så att
  programmet inte kraschar.

### Lärdomar

- Binärt, hex och decimalt är bara olika sätt att **skriva** samma värde.
  Datorn räknar med värdet, inte med skrivsättet.
- Nätverksbyteordning (big-endian): den viktigaste byten skickas först. `!` i `struct` säger det.
- **Index** (`data[8]`) ger en byte som heltal. **Slice** (`data[12:16]`) ger bytes.
- `struct.unpack` behövs bara när **flera** bytes ska bli ett tal: `B` = 1 byte, `H` = 2, `I` = 4.
  Flera fält kan läsas på en gång, t.ex. `"!HHII"`.
- Två värden i samma byte: vänstra halvan med `>> 4`, högra med `& 0x0F`.
- Fältet för rubrikens längd är bara 4 bitar, så det kan innehålla högst 15. En rubrik
  är minst 20 byte, vilket inte får plats. Därför räknar fältet i grupper om 4 byte:
  20 byte skrivs som 5. Koden räknar tillbaka med `* 4`. Gäller både IHL i IPv4
  och Data Offset i TCP.
- Total längd i IPv4 = rubriken + allt i datadelen. Rubrikens längd = bara rubriken.
- TCP-flaggorna är bitar i byte 13. Byten är en summa (SYN-ACK = 2 + 16 = 18),
  så varje flagga måste kollas för sig med `&`.
- `bytes.fromhex("...")` gör om hex-text till riktiga bytes. Bra för tester utan riktiga paket.
- En funktions `return` måste **tas emot** i variabler, annars försvinner värdena.
- Variabler i en funktion är lokala. Samma namn i två funktioner krockar inte,
  men i samma funktion skriver det andra över det första.
- `_` framför ett variabelnamn betyder att värdet inte används.
- Konstanter skrivs med VERSALER (PEP 8).
- En vaktklausul (`if typ != 0x0800: return`) ger färre indrag än att lägga allt i ett `if`.

### Reflektion

**Varför kryptering är viktig**

Jag har byggt delar av ett verktyg som kan läsa all okrypterad trafik på nätet.
När jag hämtade webbsidan med `--get` över HTTP visades allt innehåll i paketen
i klartext i Wireshark. Om någon loggar in på en sida över HTTP, eller delar filer
med FTP, ser miniwireshark allt innehåll. Det kräver ingen expertkunskap, så vem
som helst som sitter på samma nät kan göra det. Därför är kryptering som HTTPS
och WPA2 extra viktig.

**Hur WPA2 och HTTPS skyddar**

WPA2 och HTTPS skyddar på olika plan:

- **WPA2** krypterar wifi. Du autentiserar dig, enheten och accesspunkten verifierar
  varandra och skapar krypteringsnycklar. All trafik mellan enheten och routern
  krypteras innan den skickas ut. Efter routern försvinner den krypteringen.
- **HTTPS** krypterar trafiken mellan webbläsaren och webbservern. Där WPA2-krypteringen
  tar slut krypterar HTTPS i stället datan, så att varken någon på samma nät, routern
  eller operatörer och leverantörer kan läsa innehållet.

**Vad miniwireshark fortfarande ser**

Med bara HTTPS blir själva innehållet krypterat, men miniwireshark kan fortfarande se
IP-adresserna, portarna, flaggorna och handskakningen. Man kan även se hur stora
paketen är och när de skickas. Man kan alltså fortfarande avslöja mycket.

---

## Avslutande reflektion

### Störst aha-upplevelse

**Subnätning och VLSM hjälpte mig mest**

Att förstå hur subnät delas upp, när de är nödvändiga och vilka tillgängliga adresser
man får är enligt mig grunden för nätverk. Det är inte krångligt när man väl har fått
grepp om det, och det är det som har hjälpt mig mest i projektet. Ännu en
aha-upplevelse var VLSM: att dela upp ett nät i olika stora subnät beroende på hur
många adresser varje subnät behöver. Förståelsen för hur man bygger en infrastruktur
i nätverk ser jag som till stor nytta för min framtid inom nätverkssäkerhet.

**Traceroute var inte alls som jag trodde**

Innan projektet hade jag ingen större teori om hur paketen hittar sina mål. Jag
tänkte mest att man skickade ett paket till målet en gång, och att vägen räknades
router för router i ett enda steg. Det stämde inte. Traceroute ökar TTL med 1 för
varje nytt paket och ser vem som svarar. TTL används för att få varje router på vägen
att svara, en i taget. En annan aha-upplevelse var hur Linux egen traceroute vet att
den har hittat målet: den skickar till en port där ingen lyssnar, och målet svarar
med Port unreachable.

**ARP-skannern och ARP-varnaren var roligast**

Jag har tidigare byggt något liknande, men det kontrollerade bara ARP-tabellen på min
dator. Det visade inte vilka enheter som faktiskt finns i nätet, bara de som min dator
redan hade kontaktat. Att ARP-skannern skickar en ARP-förfrågan till alla adresser i
nätet och samlar in svaren var en otroligt bra lösning, som jag kände mig stolt över.

**TCP-handskakningen var svårast**

handskakning.py var absolut svårast, men den har också gett mig en otroligt bra
inblick i hur TCP-handskakningen går till, och vad som händer bakom kulisserna när man
skickar och tar emot TCP-anslutningar. Den har gett mig en bättre förståelse för
säkerhet: hur man ska tänka när man konfigurerar brandväggar, och hur man felsöker och
administrerar ett nät.

**Scapy**

Scapy var ett otroligt verktyg för att lära sig grunderna i hur paket skickas, tas
emot och avlyssnas. Det känns väldigt nyttigt att kunna bygga egna paket med Scapy,
till exempel för att hitta sårbarheter och pentesta, i nät där man har tillstånd att
testa.

### Ett paket lager för lager

Ett paket blir logiskt när man känner till strukturen. Ett TCP-paket består av tre
lager som ligger inuti varandra: Ethernet ytterst, sedan IPv4 och innerst TCP. Jag körde:

    sudo ip netns exec klient1 .venv/bin/python handskakning.py 10.0.2.10 8080

och läste av paketen med miniwireshark i detaljläget.

**Paket 1: SYN från klient1**

Först skickas ett SYN-paket, den första förfrågan.

- **Ethernet:** mottagarens och avsändarens MAC-adress, och typen, IPv4 (0x0800).
  Avsändaren är klient1 (02:00:00:00:01:10). Mottagaren är **routern**
  (02:00:00:00:01:01), inte servern, eftersom servern ligger i ett annat nät.
  Routerns MAC-adress har klient1 tagit reda på med ARP.
- **IPv4:** typen i Ethernet-lagret var IPv4, så nästa lager är just det. Här står
  versionen (4), rubrikens längd (20 byte), TTL (64), vilket protokoll som ligger i
  nästa lager (TCP), källa (10.0.1.10) och mål (10.0.2.10). Måladressen är den jag
  angav när jag körde programmet.
- **TCP:** protokollet i IPv4-lagret var TCP, och här är paketets innersta del.
  - Källport 59544: slumpad av programmet, så att svaret hittar tillbaka till rätt
    anslutning hos klient1.
  - Målport 8080: valdes när jag körde programmet, och säger vilket program hos
    servern som ska ta emot paketet (webbservern).
  - Seq 639335522: ett slumpat startnummer. Det är slumpat för att det inte ska gå att
    gissa, vilket försvårar för en angripare att förfalska paket i anslutningen.
  - Ack: används inte än, eftersom klient1 inte har fått något från servern att bekräfta.
  - Flagga S: SYN, "jag vill starta en anslutning".

**Paket 2: SYN-ACK från servern**

Servern svarar med SYN-ACK. Det betyder två saker på en gång: "jag har tagit emot ditt
SYN" (ACK), och "här är mitt eget SYN, med mitt eget startnummer".

    Ethernet
        Mottagare:     02:00:00:00:01:10
        Avsändare:     02:00:00:00:01:01
        Typ:           IPv4 (0x0800)
    IPv4
        Version:       4
        Rubriklängd:   20 bytes
        TTL:           63
        Protokoll:     TCP (6)
        Källa:         10.0.2.10
        Mål:           10.0.1.10
    TCP
        Källport:      8080
        Målport:       59544
        Seq:           4955585
        Ack:           639335523
        Flaggor:       SA

- **Ethernet:** mottagaren är klient1. Avsändaren är **routern** (02:00:00:00:01:01),
  inte servern (som har 02:00:00:00:02:10). MAC-adresser gäller bara på en länk:
  routern tog emot paketet från servern i nät 2 och skickade det vidare i nät 1 med
  sin egen MAC-adress som avsändare.
- **IPv4:** IP-adresserna har bytt plats: källan är nu servern och målet klient1.
  De ändras inte på vägen, till skillnad från MAC-adresserna. TTL är 63: servern satte
  64, och routern drog av 1 när paketet passerade på vägen tillbaka.
- **TCP:** portarna har bytt plats på samma sätt som IP-adresserna.
  - Seq 4955585: serverns eget slumpade startnummer.
  - Ack 639335523: klient1:s seq + 1. Ack betyder "nästa byte jag väntar på från dig".
    Ett SYN räknas som en byte, så efter klient1:s SYN med seq 639335522 väntar servern
    på 639335523.
  - Flaggor SA: SYN-ACK.

**Paket 3: ACK från klient1**

Klient1 svarar med ett ACK: seq 639335523, ack 4955586 (serverns seq + 1) och flaggan A.
Det betyder "jag har tagit emot ditt SYN". Nu har båda sidor bekräftat varandras
startnummer, och anslutningen är öppen.

### ARP, DHCP och BGP litar på grannar

**ARP: ARP-förfalskning**

En dator tror på ett ARP-svar utan att kontrollera vem som skickade det, och uppdaterar
sin ARP-tabell även om den aldrig frågade. En angripare kan därför skicka falska svar
som säger att routerns IP-adress har angriparens MAC-adress. Då går klientens trafik
till angriparen i stället för till routern (man-in-the-middle). Min arpvarnare kan
upptäcka det, men inte stoppa det, eftersom den ser paketen först när de redan har
kommit fram. Skyddet är Dynamic ARP Inspection på switchen, som jämför ARP-paketen mot
en tabell över giltiga IP-MAC-par och kastar dem som inte stämmer.

**DHCP: falsk DHCP-server**

DHCP fungerar på samma sätt: klienten tar emot det första svaret den får. Om en
angripare startar en egen DHCP-server i nätet kan den dela ut fel inställningar,
till exempel sin egen adress som router eller DNS-server, och på så sätt leda om
trafiken. Det här har jag dock inte testat själv.
Skyddet är DHCP snooping på switchen: bara portar som är markerade som betrodda,
där den riktiga DHCP-servern sitter, får skicka DHCP-svar. DHCP snooping är också
det som bygger tabellen som Dynamic ARP Inspection använder.

**BGP: BGP-kapning**

BGP-routrar tror på de vägar som grannarna annonserar. Ett AS kan därför annonsera IP-
adresser som tillhör någon annan, och då skickas trafiken dit i stället (BGP hijack).
Annonserar angriparen ett mer specifikt prefix vinner det dessutom, eftersom routrar
väljer längsta matchande prefix. Skyddet är RPKI: en signerad lista över vilket AS som
får annonsera vilka adresser, så att routrar kan kasta annonser som inte stämmer.

**Den gemensamma tråden**

Alla tre protokollen byggdes när näten var små och alla litade på varandra. De
kontrollerar inte vem som svarar, utan tror på det första eller det senaste svaret.
Skydden har lagts till i efterhand, ofta i utrustningen runt protokollet, som switchen
för ARP och DHCP.

---

## Att göra

- miniwireshark.py: eventuellt `--filter` (BPF) för att slippa IPv6-trafiken
- Eventuellt: pcap-sparning i miniwireshark.py
- Publicera repot på GitHub, och lägg upp projektet i portfolion
- Bonus A (DHCP) och Bonus B (nätverksautomation)

