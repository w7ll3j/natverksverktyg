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

<!-- Svara med egna ord: länken mellan router A och router B behöver bara två adresser.
Vilket prefix är minst slösaktigt, och varför spelar det roll i ett stort företag? -->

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

<!-- Skriv ner skillnaderna mellan mintraceroute.py och Linux egen traceroute -->

### Lärdomar

- **TTL** räknar hopp, inte tid. Varje router drar av 1, och vid 0 kastas paketet.
- ICMP-typer: **0** echo-reply, **3** destination unreachable, **8** echo-request, **11** time-exceeded
- Traceroute fungerar genom att öka TTL ett steg i taget och se vem som svarar
- Traceroute avslutas av tre anledningar: målet svarar (typ 0), en router säger att målet
  inte går att nå (typ 3), eller för många hopp i rad utan svar
- argparse gör om bindestreck till understreck: `--max-hopp` blir `args.max_hopp`
- Uppdatera en räknare **innan** beslut fattas utifrån den, annars blir det off-by-one

### Reflektion

<!-- Svara med egna ord: traceroute fungerar bara för att routrar följer reglerna och skickar
Time Exceeded. Vad händer i din traceroute om en router är inställd på att inte svara på ICMP,
och varför skulle en administratör göra så? -->

---

## Del 4: TCP-handskakning för hand

### Mål

Bygga en TCP-anslutning paket för paket med Scapy: trevägshandskakning,
klassificera porten (öppen/stängd/filtrerad), skicka HTTP GET och stänga
med FIN eller RST.

### Förberedelse (efter varje omstart)

```bash
./bygg-labbnat.sh
./forberedelse-del4.sh # sätter på nft-regel
sudo ip netns exec server python3 -m http.server 8080
```

Varför nft-regeln? Scapy skickar paket förbi kärnan. När SYN-ACK kommer
tillbaka känner kärnan inte till anslutningen och skickar RST, som förstör
handskakningen. Regeln kastar utgående RST från klient1.
Bieffekt: även `--avslut rst` stoppas av regeln.

![Kärnans RST förstör handskakningen](bilder/del4-karnans-rst.png)

### Körning

```bash
sudo ip netns exec klient1 .venv/bin/python handskakning.py 10.0.2.10 8080
sudo ip netns exec klient1 .venv/bin/python handskakning.py 10.0.2.10 8080 --avslut rst
sudo ip netns exec klient1 .venv/bin/python handskakning.py 10.0.2.10 8080 --get
```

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

<!-- Svara med egna ord: vad vinner en försvarare på att slänga förbjudna paket utan att svara
(deny), jämfört med att svara med RST (reject), och vad förlorar en vanlig användare som försöker
ansluta? (Du har delar av svaret i avsnittet Deny kontra reject.) -->

---

## Del 5: Mini-Wireshark (miniwireshark.py)

### Mål

Fånga paket och avkoda dem själv, byte för byte, utan att låta Scapy tolka dem.
Scapy används bara för att fånga (`sniff`) och för att göra om paketet till råa bytes (`raw()`).

### Körning

```bash
sudo ip netns exec klient1 .venv/bin/python miniwireshark.py --iface k1-eth0
sudo ip netns exec klient1 .venv/bin/python miniwireshark.py --iface k1-eth0 --detalj
sudo ip netns exec klient1 .venv/bin/python miniwireshark.py --iface k1-eth0 --fil ping.txt
tail -f ping.txt
```

`--antal N` stannar efter N paket. Utan det fortsätter programmet tills Ctrl+C.

### Uppbyggnad

En funktion per lager. Varje funktion avkodar sitt lager och lämnar resten vidare
till nästa (avkapsling):

- `avkoda_ethernet`: mottagarens MAC, avsändarens MAC och typ (byte 0–13)
- `avkoda_ipv4`: version, rubrikens längd, TTL, protokoll, källa och mål
- `avkoda_icmp`, `avkoda_udp`, `avkoda_tcp`: väljs utifrån protokollnumret (1, 17, 6)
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

<!-- Svara med egna ord när allt är klart:
1. Vilken del gav dig störst "aha"-upplevelse, och vad förstod du som du inte förstod innan?
2. Ta ett paket från Del 4 och beskriv det lager för lager, från Ethernet till TCP,
   med de faktiska värdena du såg.
3. ARP, DHCP och BGP litar alla på svar från grannar. Vilka attacker har du stött på i
   projektet som bygger på det, och vilket skydd finns mot var och en? -->

---

## Att göra

- Reflektionsfrågorna i Del 1, 3 och 4, och den avslutande reflektionen
- Del 3: utmaningen med Don't Fragment och MTU (sänk MTU på `r-eth2`, sök största storlek)
- Del 3: jämför mintraceroute.py med Linux egen traceroute och skriv ner skillnaderna
- Del 5: utmaningen att avkoda namnet i en DNS-fråga (UDP port 53)
- miniwireshark.py: eventuellt `--filter` (BPF) för att slippa IPv6-trafiken
- Test för `hamta_sida` i handskakning.py
- Kontrollera kantfall i alla filer
- Publicera repot på GitHub, och lägg upp projektet i portfolion
- Bonus A (DHCP) och Bonus B (nätverksautomation)
- Efter projektet: routingprotokoll som BGP och OSPF, med Cisco Packet Tracer och FRRouting i labbnätet
