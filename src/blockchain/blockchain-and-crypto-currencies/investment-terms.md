# <span class="translation-source-anchor" id="investment-terms"></span>Masharti ya Uwekezaji

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>Doa

Biashara ya spot hubadilisha mali kwa ajili ya kukabidhiwa mara moja. Agizo la kikomo hubainisha kiasi na bei ya kikomo; hutekelezwa tu wakati soko linaweza kutimiza bei hiyo au bei iliyo bora zaidi. Badala yake, agizo la soko hulenga kutekelezwa haraka kwa bei bora zaidi zinazopatikana wakati huo, na linaweza kukumbwa na mtelezo wa bei.<sup>[[4]](#references)</sup>

Agizo la stop-limit lina bei ya kusimama ambayo huwasha agizo la kikomo. Linaweza kudhibiti bei ya utekelezaji, lakini halihakikishi utekelezaji ikiwa soko litavuka kiwango cha kikomo.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Hatima

Mkataba wa hatima ni makubaliano sanifu ya kununua au kuuza bidhaa au chombo maalum cha kifedha katika tarehe ya baadaye. Kwa mfano, pande mbili zinaweza kukubaliana kuhusu bei ya $70,000 kwa bitcoin moja, itakayolipwa baada ya miezi sita.<sup>[[1]](#references)</sup>

Ikiwa bei ya malipo ya mwisho ni $80,000, upande wa kununua hupata faida na upande wa kuuza hupata hasara ikilinganishwa na bei ya mkataba ya $70,000. Ikiwa ni $60,000, mwelekeo hubadilika. Hatima halisi zinazouzwa kwenye masoko ya kubadilishana hupimwa kulingana na bei ya soko na kwa kawaida hufungwa au kuhamishiwa kwenye mkataba mwingine kabla ya kuisha, kwa hivyo huu ni mfano uliorahisishwa.<sup>[[2]](#references)</sup>

Wazalishaji na watumiaji hutumia hatima kujikinga dhidi ya hatari ya mabadiliko ya bei; washiriki wengine huzitumia kutafuta faida au kutoa ukwasi.<sup>[[1]](#references)</sup>

- **Nafasi ya kununua** kwa kawaida hupata faida bei ya mkataba inapopanda.
- **Nafasi ya kuuza** kwa kawaida hupata faida bei ya mkataba inaposhuka.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Kujikinga kwa Kutumia Hatima

Ikiwa msimamizi wa mfuko anatarajia thamani ya jalada kushuka, anaweza kuuza kwa mkato mkataba wa hatima wa faharasa ya hisa unaohusiana vya kutosha na jalada hilo. Faida kutokana na nafasi hii ya kujikinga inaweza kufidia baadhi ya hasara ya jalada; hatari ya tofauti kati ya bei za soko na bei ya hatima humaanisha kuwa fidia hiyo haipatani kikamilifu mara chache. Hatima ya bitcoin ingejikinga dhidi ya mfichuo wa bitcoin, si moja kwa moja dhidi ya jalada la hisa.

Ikiwa soko linalokingwa litashuka, nafasi ya kuuza hatima inaweza kupata faida huku hisa zilizoshikiliwa zikipoteza thamani. Likikua, hisa hizo zinaweza kupata thamani huku nafasi ya kujikinga ikipata hasara. Kujikinga hupunguza hatari mahususi badala ya kuhakikisha faida.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Hatima za Kudumu

Mikataba ya kudumu ni bidhaa za kifedha zinazotokana na mali nyingine zisizo na tarehe maalumu ya kuisha. Majukwaa ya sarafu za kidijitali kwa kawaida hutumia malipo ya ufadhili ya mara kwa mara kusaidia kuweka bei yake karibu na bei ya spot ya mali ya msingi; masharti hutofautiana kulingana na jukwaa.<sup>[[3]](#references)</sup>

Kwa majaribio ya matumizi mabaya ya viwango vya ufadhili kwenye itifaki za hatima za kudumu za kwenye mnyororo wa bloku, tazama [Unyonyaji wa Kiwango cha Ufadhili wa Hatima za Kudumu](perpetual-funding-rate-exploitation.md).

Faida na hasara hubadilika bei ya alama inaposogea. Mabadiliko ya bei ya 1% husababisha takriban mabadiliko ya 1% katika thamani ya jumla ya nafasi kabla ya ada na malipo ya ufadhili, lakini ukopeshaji unaweza kufanya hilo liwe asilimia kubwa zaidi ya dhamana iliyowekwa.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Hatima zenye Ukopeshaji

**Ukopeshaji** humwezesha mfanyabiashara kudhibiti nafasi yenye thamani kubwa zaidi kwa kuweka kiasi kidogo cha dhamana ya ukingo. Hasara hazizuiliwi kila wakati na dhamana ya awali ya ukingo: kufutwa kwa nafasi, mabadiliko makubwa ya ghafla ya bei, ada na kanuni za jukwaa vinaweza kusababisha hasara zaidi.<sup>[[3]](#references)</sup>

Kwa mfano, dhamana ya ukingo ya $100 yenye ukopeshaji wa mara 50 hudhibiti nafasi ya $5,000. Tukipuuza ada, malipo ya ufadhili na taratibu za kufuta nafasi, mabadiliko yanayofaa ya 1% huleta faida ya $50 (50% ya dhamana ya awali ya ukingo), huku mabadiliko yasiyofaa ya 1% yakisababisha hasara ya $50. Mabadiliko yasiyofaa ya 2% yanalingana na $100, ingawa kwa kawaida jukwaa litafuta nafasi kabla dhamana yote ya ukingo haijaisha.

Ukopeshaji hukuza faida na hasara na hufanya kufutwa kwa nafasi kuwezekane baada ya mabadiliko yasiyofaa ya bei yaliyo madogo kiasi.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Tofauti kati ya mikataba ya hatima na chaguo

Mnunuzi wa chaguo hupata haki, si wajibu, ya kutekeleza mkataba kwa mujibu wa masharti yake. Mwandishi wa chaguo ana wajibu unaolingana iwapo mnunuzi atalitekela. Mnunuzi humlipa mwandishi ada ya juu kwa haki hiyo.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Wajibu dhidi ya Haki:**

* **Mikataba ya hatima:** Unaponunua au kuuza mkataba wa hatima, unaingia katika **makubaliano ya kisheria** ya kununua au kuuza mali kwa bei maalum katika tarehe ya baadaye. Mnunuzi na muuzaji wote **wana wajibu** wa kutekeleza mkataba unapokwisha muda wake (isipokuwa mkataba ufungwe kabla ya hapo).
* **Chaguo:** Kwa chaguo, una **haki, lakini si wajibu**, ya kununua (kwa **chaguo la kununua**) au kuuza (kwa **chaguo la kuuza**) mali kwa bei maalum kabla ya tarehe fulani ya mwisho wa muda au siku hiyo. **Mnunuzi** ana chaguo la kutekeleza, huku **muuzaji** akiwa na wajibu wa kukamilisha biashara ikiwa mnunuzi ataamua kutumia chaguo hilo.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Hatari:**

* **Mikataba ya hatima:** Pande zote mbili zinaweza kupata hasara kubwa. Ikiwa hasara haina kikomo kwa nadharia ya hisabati hutegemea nafasi na mali ya msingi: nafasi ya kuuza inaweza kuwa na hasara ya kinadharia isiyo na kikomo, ilhali nafasi ya kununua haiwezi kupoteza zaidi ya thamani ya mkataba ikiwa mali ya msingi haiwezi kushuka chini ya sifuri.
* **Chaguo:** Mnunuzi ambaye hajaandika chaguo jingine kwa kawaida huhatarisha tu ada ya juu aliyolipa. Mwandishi wa chaguo la kununua lisilolindwa anaweza kukabiliwa na hasara ya kinadharia isiyo na kikomo; mikakati mingine ya kuandika chaguo ina viwango tofauti vya hatari, vyenye au visivyo na kikomo.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Gharama:**

* **Mikataba ya hatima:** Hakuna gharama ya awali zaidi ya amana ya dhamana inayohitajika ili kushikilia nafasi hiyo, kwa kuwa mnunuzi na muuzaji wote wana wajibu wa kukamilisha biashara.
* **Chaguo:** Mnunuzi lazima alipe **ada ya juu ya chaguo** mapema ili kupata haki ya kutekeleza chaguo hilo. Ada hii ya juu ndiyo gharama ya chaguo.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Uwezekano wa Faida:**

* **Mikataba ya hatima:** Faida au hasara hutegemea tofauti kati ya bei ya soko wakati mkataba unapokwisha muda wake na bei iliyokubaliwa kwenye mkataba.
* **Chaguo:** Mnunuzi hupata faida soko linaposonga kwa manufaa yake na kuvuka bei ya utekelezaji kwa kiasi kinachozidi ada ya juu aliyolipa. Muuzaji hupata faida kwa kubakiza ada ya juu ikiwa chaguo halitatekelezwa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [CFTC - Madhumuni ya kiuchumi ya masoko ya mikataba ya hatima](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC - Misingi ya Soko la Mikataba ya Hatima](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC - Fahamu hatari za biashara ya sarafu pepe](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [Kamusi ya CFTC - Chaguo, ada ya juu na utekelezaji](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
