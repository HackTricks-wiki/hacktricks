# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Homografski/homoglifni napadi u fišingu

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Pregled

Napad homografom (poznat i kao homoglifni napad) zloupotrebljava činjenicu da su mnoge **Unicode kodne tačke iz nelatiničnih pisama vizuelno identične ili izuzetno slične ASCII znakovima**. Zamenom jednog ili više latiničnih znakova njihovim vizuelno sličnim pandanima, napadač može da napravi:

* Prikazna imena, naslove ili tela poruka koji ljudskom oku izgledaju legitimno, ali zaobilaze detekciju zasnovanu na ključnim rečima.
* Domene, poddomene ili putanje URL-ova koje navode žrtve da poveruju kako posećuju pouzdan sajt.<sup>[[1]](#references)</sup>

Pošto se svaki glif interno identifikuje svojom **Unicode kodnom tačkom**, dovoljan je jedan zamenjeni znak da osujeti naivno poređenje nizova (npr. `"Παypal.com"` naspram `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Uobičajeni tok fišing napada

1. **Kreiranje sadržaja poruke** – Zamena određenih latiničnih slova u lažnom predstavljanju brenda/ključne reči vizuelno nerazlučivim znakovima iz drugog pisma (grčkog, ćiriličnog, jermenskog, čirokijskog itd.).
2. **Registracija prateće infrastrukture** – Po želji, registracija homoglifnog domena i pribavljanje TLS sertifikata (većina sertifikacionih tela ne proverava vizuelnu sličnost).
3. **Slanje imejla/SMS poruke** – Poruka sadrži homoglifske znakove na jednom ili više sledećih mesta:
   * Prikazno ime pošiljaoca (npr. `Ηеlрdеѕk`)
   * Naslov poruke (`Urgеnt Аctіon Rеquіrеd`)
   * Tekst hiperveze ili potpuno kvalifikovani naziv domena
4. **Lanac preusmeravanja** – Žrtva se preusmerava preko naizgled bezazlenih sajtova ili servisa za skraćivanje URL-ova, pre nego što stigne do zlonamernog hosta koji prikuplja akreditive/prenosi zlonamerni softver.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Imena hostova nalik separatorima

Vizuelni separator može učiniti da **poddomen** u vlasništvu napadača izgleda kao pouzdan host iza kog sledi putanja. U nekim fontovima, hiragana znak `ん` (U+3093) podseća na `/n` ili `/~`. Za razliku od znaka `/`, on ostaje deo DNS oznake. Zbog toga leva strana imena hosta može izgledati kao putanja u okviru pouzdanog domena, dok se stvarni domen koji se može registrovati nalazi desno.<sup>[[7]](#references)</sup>

Za ovlašćeni test fišinga, navedite pouzdano ime hosta i prividnu putanju **pre** domena koji kontrolišete. Primer `https://login.example.comんverify.attacker.invalid/` može izgledati kao putanja u okviru `login.example.com`, ali `attacker.invalid` je zamenski tekst za domen koji se može registrovati. Konfigurišite DNS i TLS za celo ime hosta, a zatim testirajte vezu u predviđenom klijentu e-pošte i pregledaču: pravila za prikaz IDN-a mogu prikazati kodiranu oznaku `xn--` umesto Unicode znakova.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Prividni segment `verify` **nije** u `parts.path`; nalazi se unutar imena hosta. Za šire podešavanje kampanje pogledajte [Metodologija fišinga](./), a za praćenje domena sličnih legitimnim pogledajte [Otkrivanje fišinga](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Unicode opsezi koji se često zloupotrebljavaju

Sledeći primeri su Unicode blokovi koji sadrže znakove koji se često koriste za stvaranje vizuelno sličnih znakova iz različitih pisama.<sup>[[2]](#references)[[3]](#references)</sup>

| Skripta | Opseg | Primer glifa | Izgleda kao |
|--------|-------|---------------|------------|
| Grčko pismo  | U+0370-03FF | `Η` (U+0397) | Latinica `H` |
| Grčko pismo  | U+0370-03FF | `ρ` (U+03C1) | Latinično `p` |
| Ćirilično pismo | U+0400-04FF | `а` (U+0430) | Latinično `a` |
| Ćirilično pismo | U+0400-04FF | `е` (U+0435) | Latinično `e` |
| Jermensko pismo | U+0530-058F | `օ` (U+0585) | Latinično `o` |
| Čeroki | U+13A0-13FF | `Ꭲ` (U+13A2) | Latinično `T` |

> Savet: Koristite Unicode tabele znakova da biste pronašli blokove i kodne tačke.

## <span class="translation-source-anchor" id="detection-techniques"></span>Tehnike otkrivanja

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Provera mešanja pisama

Imejlovi za fišing usmereni na organizaciju koja govori engleski retko bi trebalo da mešaju znakove iz više pisama. Jednostavna, ali efikasna heuristika je da:

1. Iterirajte kroz svaki znak pregledanog niza.
2. Mapirajte kodnu tačku na naziv pisma ili Unicode bloka.
3. Podignite upozorenje ako je prisutno više pisama **ili** ako se nelatinična pisma pojavljuju tamo gde se ne očekuju (ime za prikaz, domen, predmet, URL itd.).<sup>[[3]](#references)</sup>

Python dokaz koncepta:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Normalizacija Punycode zapisa (domeni)

Međunarodna imena domena (IDN) imaju Unicode oblik i ASCII-kompatibilan oblik **Punycode** , sa prefiksom `xn--`. Pretvorite imena hostova u IDNA/Punycode oblik pre nego što ih dodate na listu dozvoljenih ili uporedite, a Unicode oblik zadržite za prikaz.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Rečnici homoglifâ / algoritmi

Alati kao što su **dnstwist** (`--fuzzers homoglyph`) ili **urlcrazy** mogu da nabroje vizuelno slične permutacije domena i korisni su za proaktivno uklanjanje i nadzor.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Prevencija i ublažavanje

* Primenite stroge DMARC/DKIM/SPF smernice – sprečite lažno predstavljanje sa neovlašćenih domena.
* Implementirajte gornju logiku za otkrivanje u **bezbednim imejl mrežnim prolazima** i **SIEM/XSOAR** priručnicima.
* Označite ili stavite u karantin poruke kod kojih se domen prikazanog imena razlikuje od domena pošiljaoca.
* Edukujte korisnike: kopirajte sumnjiv tekst u Unicode inspektor, pređite pokazivačem preko veza i nikada ne verujte skraćivačima URL-ova.

## <span class="translation-source-anchor" id="real-world-examples"></span>Primeri iz stvarnog sveta

* Ime za prikaz: `Сonfidеntiаl Ꭲiꮯkеt` (ćirilična slova `С`, `е`, `а`; čirokijsko `Ꭲ`; latinično malo kapitalno slovo `ꮯ`).
* Lanac domena: `bestseoservices.com` ➜ direktorijum `/templates` opštine ➜ `kig.skyvaulyt.ru` ➜ lažna Microsoft prijava na `mlcorsftpsswddprotcct.approaches.it.com`, zaštićena prilagođenim OTP CAPTCHA testom.
* Lažno predstavljanje Spotify-ja: pošiljalac `Sρօtifս` sa vezom skrivenom iza `redirects.ca`.

Ovi primeri potiču iz istraživanja Unit 42 (jul 2025) i pokazuju kako se zloupotreba homografa kombinuje sa preusmeravanjem URL-ova i zaobilaženjem CAPTCHA provere kako bi se izbegla automatizovana analiza.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Iluzija homografa: nije sve onako kako izgleda](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tabele kodova Unicode znakova](https://www.unicode.org/charts/)
- [3] [Unicode tehnički standard br. 39: bezbednosni mehanizmi za Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – alat za generisanje permutacija domena](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – generator grešaka u kucanju i varijacija domena](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Međunarodna imena domena za aplikacije (IDNA): definicije i okvir dokumenta](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Низ зечје рупе хирагане: откривање новог таласа домена сличног изгледа](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Интернационализована имена домена (IDN) у прегледачу Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
