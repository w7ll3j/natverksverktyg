# Anteckningar

## Del 1: Subnätkalkylator

### IP-adresser är tal
- En IPv4-adress är ett helt 32-bitars tal. 
Punkterna finns bara för att dela upp dem tydlig och vi ska kunna läsa dem.
- 192.168.19.133 = 3232240517. 
Varje oktett är en "siffra" i ett talsystem som börjar på 256 och går nedåt.
- `<< 8` flyttar bitarna 8 steg åt vänster, och ger plats för nästa oktett.

### Nätmask
- /24 betyder 24 ettor följt av 8 nollor. Ettorna är nätdelen, nollorna är värddelen.
- Masken säger vilka bitar som är nät och är inte en adress själv.

### Nätadress = IP & mask
- `&` ger 1 endast där båda bitarna på varje sida är 1, annars 0.
- Masken har ettor på nätdelen och nollor på värddelen,
så `IP & mask` behåller 1 där IP också har 1, nollar resten och då även alla värdbitar, då nätdelen har nollor där. Detta ger nätadressen.
- `&` fungerar som ett filter: släpper bara igenom vissa bitar.

### Broadcast = nätadress | wildcard
- Wildcard är masken omvänd (`mask ^ 0xFFFFFFFF`): nollor i nätdelen och ettor i värddelen.
- `|` ger 1 där minist en bit är 1. Så alla värdbitar blir 1 istället för 0, eftersom wildcard har de ettorna.
- `|` fyller i bitar där det finns en på någon av sidorna.
- `&` tar bort bitar där de endast finns på en av sidorna.

### Antal värdar
- Sista − första + 1. "+ 1" behövs för att räkna med båda ändarna och undvika off-by-one.

### /31 och /32
- /32 = en enda adress. Ingen nätadress eller broadcast, adressen tillhör värden.
  Används t.ex. för värdroutes och loopback.
- /31 = två adresser. Tidigare vore det nätadress + broadcast och noll värdar.
  RFC 3021 säger numera att på en point-to-point link mellan två routrar behövs ingen broadcast,
  eftersom det bara finns en mottagare. Därför får båda adresserna användas.
- 0.0.0.0/0 = alla adresser som finns tillgängliga.

### Python jag lärde migg
- `argparse` för kommandoradsargument (lite förkunskaper)
