# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blokčejn i kriptovalute

{{#include ../../banners/hacktricks-training.md}}

Ovo poglavlje obrađuje koncepte blokčejna i bezbednost na lancu. Za izloženi Bitcoin peer počnite od [enumeracije Bitcoin P2P servisa](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); za veb-interfejs, povezivanje novčanika ili backend van lanca, koristite [pentesting DApp-ova](../../pentesting-web/dapps-DecentralizedApplications.md). Za operacije privatnosti u vezi s kriptovalutama i njihova ograničenja pogledajte [poglavlje o privatnosti kriptovaluta](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Osnovni koncepti

- **Pametni ugovori** su programi koji se izvršavaju na blokčejnu kada se ispune određeni uslovi, automatizujući izvršavanje sporazuma bez posrednika.
- **Decentralizovane aplikacije (dApp-ovi)** nadograđuju se na pametne ugovore i imaju korisnički prilagođen front-end i transparentan backend koji se može revidirati.
- **Tokeni i kovanice** razlikuju se po tome što kovanice služe kao digitalni novac, dok tokeni predstavljaju vrednost ili vlasništvo u određenim kontekstima.
  - **Uslužni tokeni** omogućavaju pristup uslugama, a **tokeni hartija od vrednosti** označavaju vlasništvo nad imovinom.
- **DeFi** je skraćenica za decentralizovane finansije, koje pružaju finansijske usluge bez centralnih autoriteta.
- **DEX** i **DAO-ovi** označavaju platforme decentralizovanih berzi, odnosno decentralizovane autonomne organizacije.

Za terminologiju koja se koristi na kripto tržištima za spot naloge, fjučerse, leveridž i opcije, pogledajte [Investicione pojmove](investment-terms.md). Za zloupotrebu stope finansiranja u perpetual protokolima pogledajte [Iskorišćavanje stope finansiranja u perpetual protokolima](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Mehanizmi konsenzusa

Mehanizmi konsenzusa obezbeđuju bezbednu i usaglašenu validaciju transakcija na blokčejnu:

- **Dokaz o radu (PoW)** oslanja se na računarsku snagu za verifikaciju transakcija.
- **Dokaz o udelu (PoS)** zahteva od validatora da poseduju određenu količinu tokena, čime se smanjuje potrošnja energije u poređenju s PoW-om.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Osnove Bitcoina

### <span class="translation-source-anchor" id="transactions"></span>Transakcije

Bitcoin transakcije podrazumevaju prenos sredstava između adresa. Transakcije se validiraju digitalnim potpisima, čime se obezbeđuje da prenos može da pokrene samo vlasnik privatnog ključa.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Ključne komponente:

- **Transakcije s višestrukim potpisom** zahtevaju više potpisa za autorizaciju transakcije.<sup>[[3]](#references)</sup>
- Transakcije se sastoje od **ulaza** (izvor sredstava), **izlaza** (odredište), **naknada** (plaćenih rudarima) i **skripti** (pravila transakcije).

### Lightning Network

Циљ је да се унапреди скалабилност Биткоина омогућавањем више трансакција унутар канала, при чему се само коначно стање објављује на блокчејну.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Питања приватности Биткоина

Напади на приватност, као што су **претпоставка о заједничком власништву над улазима** и **откривање адресе за кусур UTXO-а**, користе обрасце трансакција. Стратегије као што су **миксери** и **CoinJoin** побољшавају анонимност прикривањем веза између трансакција корисника.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Анонимно прибављање биткоина

Методе обухватају размену за готовину, рударење и коришћење миксера. **CoinJoin** меша више трансакција да би отежао њихово праћење, док **PayJoin** прикрива CoinJoin трансакције као обичне трансакције ради веће приватности.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Преглед напада на приватност Биткоина

У свету Биткоина, приватност трансакција и анонимност корисника често изазивају забринутост. Ево поједностављеног прегледа неколико уобичајених метода помоћу којих нападачи могу да наруше приватност Биткоина.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Претпоставка о заједничком власништву над улазима**

Генерално, ретко се дешава да се улази различитих корисника обједине у једној трансакцији, због сложености таквог поступка. Стога се **често претпоставља да две улазне адресе у истој трансакцији припадају истом власнику**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Откривање адресе за кусур UTXO-а**

UTXO, односно **непотрошени излаз трансакције**, мора у целости да се потроши у трансакцији. Ако се само његов део пошаље на другу адресу, остатак се шаље на нову адресу за кусур. Посматрачи могу претпоставити да ова нова адреса припада пошиљаоцу, чиме се нарушава приватност.

### <span class="translation-source-anchor" id="example"></span>Primer

Да би се то ублажило, услуге мешања или коришћење више адреса могу помоћи у прикривању власништва.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Изложеност на друштвеним мрежама и форумима**

Корисници понекад деле своје Биткоин адресе на интернету, због чега је **лако повезати адресу са њеним власником**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Анализа графа трансакција**

Трансакције се могу приказати као графови, откривајући могуће везе између корисника на основу тока средстава.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Хеуристика непотребног улаза (хеуристика оптималног кусура)**

Ова хеуристика се заснива на анализи трансакција са више улаза и излаза како би се погодило који излаз представља кусур који се враћа пошиљаоцу.

### <span class="translation-source-anchor" id="example-1"></span>Primer

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Ако додавање више улаза учини да излаз кусура буде већи од било ког појединачног улаза, то може да збуни хеуристику.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Принудно поновно коришћење адресе**

Нападачи могу да шаљу мале износе на раније коришћене адресе, у нади да ће прималац у будућим трансакцијама објединити те износе са другим улазима и тако повезати адресе.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Исправно понашање новчаника

Novčanici bi trebalo da izbegavaju korišćenje novčića primljenih na već korišćenim, praznim adresama kako bi sprečili ovo narušavanje privatnosti.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Ostale tehnike analize blokčejna**

- **Tačni iznosi plaćanja:** Transakcije bez kusura verovatno se odvijaju između dve adrese u vlasništvu istog korisnika.
- **Zaokruženi iznosi:** Zaokružen iznos u transakciji ukazuje na to da je reč o plaćanju, dok je verovatno da je neokrugljeni iznos kusur.
- **Otisak novčanika:** Različiti novčanici imaju jedinstvene obrasce kreiranja transakcija, što analitičarima omogućava da prepoznaju korišćeni softver i potencijalno adresu za kusur.
- **Korelacije iznosa i vremena:** Otkrivanje vremena ili iznosa transakcija može omogućiti njihovo praćenje.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Analiza saobraćaja**

Praćenjem mrežnog saobraćaja, napadači potencijalno mogu da povežu transakcije ili blokove sa IP adresama, čime ugrožavaju privatnost korisnika. Ovo naročito važi ako neki entitet upravlja velikim brojem Bitcoin čvorova, što mu omogućava da efikasnije nadgleda transakcije.

## <span class="translation-source-anchor" id="more"></span>Još

Za sveobuhvatan spisak napada na privatnost i odbrana od njih, posetite [Bitcoin Privacy na Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Anonimne Bitcoin transakcije

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Načini za anonimno pribavljanje bitkoina

- **Plaćanje gotovinom**: Nabavka bitkoina gotovinom.
- **Alternative gotovini**: Kupovina poklon-kartica i njihova onlajn zamena za bitkoin.
- **Rudarenje**: Najprivatniji način da se zarade bitkoini jeste rudarenje, naročito kada se obavlja samostalno, jer rudarski pulovi mogu znati IP adresu rudara. [Informacije o rudarskim pulovima](https://en.bitcoin.it/wiki/Pooled_mining)
- **Krađa**: Teoretski, krađa bitkoina mogla bi biti još jedan način da se do njega dođe anonimno, mada je to nezakonito i ne preporučuje se.

## <span class="translation-source-anchor" id="mixing-services"></span>Usluge mešanja

Korišćenjem usluge mešanja korisnik može da **pošalje bitkoine** i zauzvrat dobije **druge bitkoine**, što otežava praćenje prvobitnog vlasnika. Ipak, to zahteva poverenje u uslugu da ne čuva evidenciju i da zaista vrati bitkoine. Alternativne mogućnosti mešanja uključuju Bitcoin kazina.

## CoinJoin

**CoinJoin** objedinjuje više transakcija različitih korisnika u jednu, što otežava svakome ko pokušava da poveže ulaze sa izlazима. Uprkos efikasnosti, transakcije sa jedinstvenim veličinama ulaza i izlaza i dalje se potencijalno mogu pratiti.

Primeri transakcija u kojima je možda korišćen CoinJoin uključuju `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` i `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Za više informacija posetite [CoinJoin](https://coinjoin.io/en). Informacije o mikseru za Ethereum pametne ugovore koji razdvaja uplate od kasnijih isplata potražite na stranici [Tornado Cash](https://tornado.cash).

## PayJoin

Varijanta CoinJoin-a, **PayJoin** (ili P2EP), prikriva transakciju između dve strane (npr. kupca i trgovca) tako da izgleda kao obična transakcija, bez karakterističnih jednakih izlaza kakvi se javljaju kod CoinJoin-a. Zbog toga je izuzetno teško otkriti ih, a to može da poništi heuristiku zajedničkog vlasništva nad ulazima koju koriste kompanije za nadzor transakcija.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Transakcije poput prethodno opisane mogle bi biti PayJoin, čime se poboljšava privatnost, a istovremeno ostaju nerazlučive od standardnih bitkoin transakcija.

**Korišćenje PayJoin-a moglo bi značajno da naruši tradicionalne metode nadzora**, što ga čini obećavajućim razvojem u nastojanju da se obezbedi privatnost transakcija.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Najbolje prakse za privatnost u kriptovalutama

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Tehnike sinhronizacije novčanika**

Radi očuvanja privatnosti i bezbednosti, ključno je sinhronizovati novčanike sa blokčejnom. Izdvajaju se dva metoda:

- **Puni čvor**: Preuzimanjem celog blokčejna, puni čvor obezbeđuje maksimalnu privatnost. Sve ikada obavljene transakcije čuvaju se lokalno, pa protivnici ne mogu da utvrde koje transakcije ili adrese zanimaju korisnika.
- **Filtriranje blokova na strani klijenta**: Ovaj metod podrazumeva pravljenje filtera za svaki blok u blokčejnu, što novčanicima omogućava da prepoznaju relevantne transakcije, a da posmatračima mreže ne otkriju šta korisnika konkretno zanima. Laki novčanici preuzimaju ove filtere i preuzimaju cele blokove samo kada pronađu podudaranje sa adresama korisnika.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Korišćenje Tora radi anonimnosti**

Pošto Bitkoin funkcioniše na ravnopravnoj mreži, preporučuje se korišćenje Tora za prikrivanje vaše IP adrese i poboljšanje privatnosti pri povezivanju sa mrežom.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Sprečavanje ponovne upotrebe adresa**

Radi zaštite privatnosti, važno je koristiti novu adresu za svaku transakciju. Ponovna upotreba adresa može da ugrozi privatnost povezivanjem transakcija sa istim entitetom. Savremeni novčanici svojim dizajnom obeshrabruju ponovnu upotrebu adresa.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Strategije za privatnost transakcija**

- **Više transakcija**: Podela uplate na nekoliko transakcija može da zamagli iznos transakcije i osujeti napade na privatnost.
- **Izbegavanje kusura**: Izbor transakcija koje ne zahtevaju izlaz za kusur poboljšava privatnost jer ometa metode za otkrivanje kusura.
- **Više izlaza za kusur**: Ako izbegavanje kusura nije izvodljivo, pravljenje više izlaza za kusur ipak može da poboljša privatnost.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: svetionik anonimnosti**

Monero je osmišljen tako da privatnost transakcija bude prioritet.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: gas i transakcije**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Razumevanje gasa**

Gas meri računarski rad potreban za izvršavanje operacija na Ethereumu, a cena mu se izražava u **gwei**. Na primer, transakcija koja košta 2.310.000 gwei (ili 0,00231 ETH) ima ograničenje gasa i osnovnu naknadu, uz prioritetnu naknadu koja podstiče validatore da je uključe. Korisnici mogu da postave maksimalnu naknadu kako bi izbegli preplaćivanje, a višak im se vraća.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Izvršavanje transakcija**

Transakcije na Ethereumu uključuju pošiljaoca i primaoca, koji mogu biti adrese korisnika ili pametnih ugovora. Za njih se plaća naknada i moraju biti uključene u blok. Ključni podaci u transakciji obuhvataju primaoca, potpis pošiljaoca, vrednost, opcione podatke, ograničenje gasa i naknade. Važno je napomenuti da se adresa pošiljaoca izvodi iz potpisa, pa nema potrebe da bude navedena u podacima transakcije.<sup>[[4]](#references)</sup>

Ove prakse i mehanizmi predstavljaju osnovu za svakoga ko želi da koristi kriptovalute, uz davanje prioriteta privatnosti i bezbednosti.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Red timing u Web3 usmeren na vrednost

- Popišite komponente koje nose vrednost (potpisnike, orakle, mostove, automatizaciju) da biste razumeli ko može da premešta sredstva i na koji način.
- Mapirajte svaku komponentu na relevantne MITRE AADAPT taktike kako biste otkrili puteve eskalacije privilegija.
- Uvežbavajte lance napada pomoću brzih pozajmica, orakla, akreditiva i napada između lanaca kako biste potvrdili uticaj i dokumentovali preduslove za eksploataciju.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Kompromitovanje toka potpisivanja u Web3

- Manipulacija lancem snabdevanja korisničkih interfejsa novčanika može da izmeni EIP-712 sadržaj neposredno pre potpisivanja i pribavi važeće potpise za preuzimanje kontrole nad proksijima zasnovano na delegatecall-u (npr. prepisivanjem slot-0 vrednosti Safe masterCopy).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Apstrakcija naloga (ERC-4337)

- Uobičajeni načini otkazivanja pametnih naloga uključuju zaobilaženje kontrole pristupa u `EntryPoint`, nepotpisana polja gasa, validaciju sa stanjem, ERC-1271 replay napade i iscrpljivanje sredstava naknadom putem vraćanja greške nakon validacije.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Bezbednost pametnih ugovora

- Testiranje mutacijama radi pronalaženja slepih tačaka u skupovima testova:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integritet ZK dokaza / zkVM gosta

Kada dokazivač koristi **zkVM** ili dokazno kolo specifično za aplikaciju da bi potvrdio tvrdnju, verifikator saznaje samo da je **program gosta izvršen onako kako je napisan**. Ako gost sadrži **nebezbednu deserijalizaciju**, **nedefinisano ponašanje** ili **nedostajuća semantička ograničenja**, zlonamerni dokazivač može da generiše dokaz koji prolazi verifikaciju, iako su **javni pokazatelji ili navedena invarijanta netačni**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Nebezbedna deserijalizacija unutar dokaznih gostiju

- Tretirajte bajtove privatnog svedoka/kola kao **nepoverljiv ulaz napadača** , čak i kada su skriveni dokazom.
- Izbegavajte njihovu deserijalizaciju pomoću neproverenih pomoćnih funkcija kao što je `rkyv::access_unchecked`, osim ako su bajtovi već validirani na drugi način.
- Diskriminante enum-a, relativni pokazivači, dužine i indeksi učitani iz nepoverljivih serijalizovanih podataka moraju biti validirani pre nego što utiču na tok kontrole ili pristup memoriji.

Praktičan obrazac za reviziju:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Ako je polje kao što je `op.kind` enum i napadač može da ubaci **diskriminantu van opsega**, svaki nizvodni `match` nad tom vrednošću postaje sumnjiv.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Zaobilaženje brojača za jump table / UB

Ako Rust prevede veliki `match` u **jump table**, nevažeća diskriminanta enuma može da izazove **nedefinisani tok kontrole**. Opasan obrazac je:<sup>[[7]](#references)[[9]](#references)</sup>

1. Jedan `match` ažurira **bezbednosno kritične brojače/ograničenja**.
2. Drugi `match` obavlja **stvarnu semantiku instrukcije**.
3. Diskriminanta van dozvoljenog opsega indeksira izvan prve jump table i prelazi na kod povezan sa drugom.

Rezultat: operacija se i dalje izvršava, ali se putanja obračuna preskače. U zkVM-u to može da omogući falsifikovanje dokaza koji prijavljuju nemoguće metrike, kao što su manji broj gejtova, manje skupih operacija ili drugi falsifikovani ograničeni resursi.

Kontrolna lista za pregled:

- Potražite enum-e pod kontrolom napadača koji su deserijalizovani iz ulaza witness/private.
- Proverite ponovljene naredbe `match` nad istim poljem opcode/kind.
- Kombinaciju `unsafe` + neproverena deserijalizacija + velika dispečerska logika opcode-a smatrajte visokorizičnom.
- Po potrebi izvršite reverzni inženjering emitovanog binarnog fajla; raspored jump table može biti važniji od izvornog koda.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Nedostajuća semantička ograničenja u reverzibilnim/specijalizovanim interpreterima

Nemojte proveravati samo bezbednost memorije; proverite i **semantička pravila** koja dokaz treba da sprovodi.

Kod reverzibilnih instrukcijskih skupova nalik kvantnim, uverite se da su operandi koji moraju biti različiti zaista ograničeni tako da budu različiti. Operacija nalik Toffoli/CCX, implementirana ovako:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

postaje nebezbedna ako gostujući program ne odbije:

```text
op.q_control1 == op.q_control2 == op.q_target
```

U tom slučaju se tranzicija svodi na:

```text
q = q ^ (q & q) = 0
```

Time se stvara **primitiva za determinističko resetovanje**, čime se narušavaju pretpostavke o reverzibilnosti i omogućavaju jeftinija izračunavanja koja nisu predviđena. U sistemima dokazivanja koji potvrđuju upotrebu resursa, napadači tako mogu da zadovolje funkcionalne provere, a da zaobiđu model troškova za koji verifikator veruje da se sprovodi.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Nedovoljno ograničeni saveti proverača i modularna aritmetika

Vrednosti učitane sa steka **saveta/witness-a pod kontrolom su proverača**, čak i kada su opisane kao unapred izračunati količnici, ostaci, inverzi ili nagoveštaji. Dokaz samo potvrđuje da witness zadovoljava implementirana ograničenja; ne potvrđuje da je obavljeno predviđeno izračunavanje ako ta ograničenja izostavljaju proveru tipa, opsega ili kanonskog oblika.<sup>[[13]](#references)</sup>

Kod pomoćne funkcije za redukciju ili Euklidovo deljenje, proverite celokupnu celobrojnu relaciju, a ne samo konačno oduzimanje ili množenje. Svaka cifra brojeva `q` i `r` mora biti ograničena na deklarisanu širinu, rekonstrukcija `x = q * m + r` mora važiti u predviđenom celobrojnom prikazu, a kanonska granica `0 <= r < m` mora biti sprovedena. Proverite vrednost **pre** nego što je prosledite užoj instrukciji `u32`/`u64`; uska operacija ne dokazuje retroaktivno da je originalni element polja ili vrednost sa više cifara imao očekivani tip.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Greška `mod_12289` u Miden-u ilustruje obrazac eksploatacije: količnik je proveren kao 64-bitna vrednost sa dve cifre, ali je ostatak dostavljen preko advice-a stigao do `u32overflowing_sub` bez ekvivalentne provere. Злонамерени доказивач могао би да усклади неважеће вредности количника и остатка тако да имплементирана ограничења одузимања и даље важе, док поступак враћа математички неисправан остатак. Пошто је овај резултат коришћен у Falcon верификацији, нарушавање звучности могло је да се злоупотреби за фалсификовање потписа за ауторизацију, уместо да само произведе погрешан аритметички резултат.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Ревизија криптографских виртуелних машина са имплицитним стеком

Језици засновани на стеку скривају операнде, па зато најпре треба подићи инструкције у IR у ком је свака вредност са стека која се троши или производи израз са пореклом. Конзервативни аналитички процес може затим да:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Изгради граф позива и закључи о улазним и излазним ефектима процедура на стек.
2. Симболички извршава подржане инструкције и подиже ток управљања у SSA/структуриране изразе.
3. Пропагира апстрактне чињенице као што су `Unknown`, `ProvenU32`, `Bool`, порекло вредности и иницијализација локалних променљивих до достизања фиксне тачке.
4. Означи вредности изведене из савета које стижу до типизоване аритметике или одредишта која захтевају ненулту вредност, а да на **свакој** улазној путањи нису прошле кроз санитизатор.
5. Упореди декларисане и изведене потписе и провери да ли сваки излаз чува вредности на стеку које припадају позиваоцу.

Непознат потпис или неподржану конструкцију третирај као **празнину у анализи**, а не као чист резултат. Динамички позиви, петље које не чувају стање стека и гране са различитим ефектима на стек могу онемогућити поуздано праћење места на стеку; безбеднији декомпајлер одбацује или означава такве случајеве уместо да генерише уверљив, али нетачан псеудокод.<sup>[[10]](#references)[[13]](#references)</sup>

На спојевима тока управљања задржи својство само ако важи за сваког претходника (на пример, `ProvenU32 join Unknown = Unknown`). Такође разликуј конвергенцију до фиксне тачке од достизања ограничења броја итерација: само конвергирана, звучна над-апроксимација може да оправда третирање одсуства дијагностике као доказа да сва представљена извршавања задовољавају својство.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Користи обавезе доказивања да би открио скривене предуслове

За мале скупове инструкција преведи процедуре у извршиви формални модел виртуелне машине и докажи и резултат и потпуну трансформацију стека. Теорема треба да обухвати завршетак, типизоване улазе, очекивани префикс излаза и очување неизмењеног стека позиваоца. Исказ теореме проверавај подједнако пажљиво као и доказ: језгро може да валидира доказ случајно ослабљене тврдње.<sup>[[12]](#references)[[13]](#references)</sup>

Неочекиване хипотезе су корисни налази. У ревизији Miden-а, доказ за ротацију удесно од 64 бита захтевао је `shift mod 32 != 0`, чиме је откривен неуспешан гранични случај за велике улазе када је померај био вишекратник броја 32; други доказ је открио да је 256-битни `wrapping_mul` одбацивао вредности стека које припадају позиваоцу. Додај откривени гранични случај у тестове, а затим исправи имплементацију или намерно пооштри јавни предуслов, уместо да прећутно прихватиш додатну претпоставку.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Шта тестирати у ZK системима

- Фазирај све парсере клијентског дела помоћу неисправно кодираних сведочанстава/приватних улаза.
- Провери валидацију опсега набрајања пре диспечирања опкода.
- Dodajte semantičke provere aliasinga operanada i drugih nevažećih oblika instrukcija.
- Pratite svaki izvor saveta/svedoka do svakog tipiziranog aritmetičkog odredišta i zahtevajte validaciju na svakoj putanji.<sup>[[11]](#references)[[13]](#references)</sup>
- Testirajte aritmetičke pomoćne funkcije pomoću nek anonskih limbova, ostataka van opsega i graničnih vrednosti broja pomeraja.<sup>[[12]](#references)[[13]](#references)</sup>
- Pri svakom povratku proverite visinu steka i očuvanje vrednosti ispod deklarisanih argumenata procedure.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Uporedite prijavljene/javne brojače sa nezavisnom referentnom implementacijom.
- Imajte na umu da valjan dokaz i dalje može dokazivati **pogrešnu tvrdnju** ako je gostujući program neispravan.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Autorizacija zavisna od stanja

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Eksploatacija DeFi/AMM sistema

Ako istražujete praktičnu eksploataciju DEX-ova i AMM-ova (Uniswap v4 kuke, zloupotrebu zaokruživanja/preciznosti, svopove sa prelaskom praga pojačane fleš pozajmicama), pogledajte:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Za fondove sa ponderisanim višestrukim sredstvima koji keširaju virtuelna stanja i mogu biti zatrovani kada je `supply == 0`, proučite:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Dokaz o udelu - Vikipedija](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Objašnjenje javnog i privatnog ključa - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Šta su transakcije sa više potpisa? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transakcije | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas i naknade | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Privatnost - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Srušili smo Googleov dokaz kvantne kriptoanalize sa nultim znanjem](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Zaštita kriptovaluta zasnovanih na eliptičnim krivama od kvantnih ranjivosti: procene resursa i mere ublažavanja (zakrpljena verzija)](https://arxiv.org/abs/2603.28846v2)
- [9] [Trail of Bits repozitorijum dokaza koncepta](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Arhitektura MASM dekompilatora](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM mehanizam za statičku analizu](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASM model za Lean i dokazi ispravnosti](https://github.com/trailofbits/masm-lean)
- [13] [Revizija u doba (dovoljno dobre) veštačke inteligencije](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
