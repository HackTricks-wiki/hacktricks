# <span class="translation-source-anchor" id="ai-risks"></span>Hatari za AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>OWASP: Athari 10 Kuu za Kujifunza kwa Mashine

OWASP imetambua athari 10 kuu za kujifunza kwa mashine zinazoweza kuathiri mifumo ya AI. Athari hizi zinaweza kusababisha masuala mbalimbali ya usalama, yakiwemo uwekeaji wa data yenye sumu, ubadilishaji wa modeli kinyume, na mashambulizi ya kutumia mifano pinzani. Kuzielewa athari hizi ni muhimu kwa ajili ya kujenga mifumo salama ya AI.

Kwa orodha iliyosasishwa na yenye maelezo ya kina ya athari 10 kuu za kujifunza kwa mashine, rejelea mradi wa [OWASP: Athari 10 Kuu za Kujifunza kwa Mashine](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Shambulio la Udanganyifu wa Ingizo**: Mshambulizi huongeza mabadiliko madogo, ambayo mara nyingi hayaonekani, kwenye **data inayoingia** ili modeli ifanye uamuzi usio sahihi.\
    *Mfano*: Madoa machache ya rangi kwenye alama ya kusimama hudanganya gari linalojiendesha na kulifanya "lionane" kama alama ya kikomo cha kasi.

- **Shambulio la Kuweka Data Sumu**: **Seti ya mafunzo** huchafuliwa kimakusudi kwa sampuli zisizofaa, na hivyo kuifundisha modeli kanuni zenye madhara.\
*Mfano*: Faili za programu hasidi huwekewa lebo isiyo sahihi ya "salama" katika mkusanyiko wa data wa mafunzo ya kingavirusi, na hivyo kuruhusu programu hasidi zinazofanana kupita baadaye.

- **Shambulio la Ugeuzaji wa Modeli**: Kwa kuchunguza matokeo, mshambuliaji huunda **modeli ya kinyume** inayorejesha vipengele nyeti vya ingizo asilia.\
*Mfano*: Kuunda upya picha ya MRI ya mgonjwa kutoka kwa utabiri wa modeli ya kugundua saratani.

- **Shambulio la Kubaini Uanachama**: Mshambuliaji huchunguza kama **rekodi mahususi** ilitumika wakati wa mafunzo kwa kutambua tofauti za kiwango cha uhakika.\
*Mfano*: Kuthibitisha kuwa muamala wa benki wa mtu fulani umo kwenye data ya mafunzo ya modeli ya kugundua ulaghai.

- **Wizi wa Modeli**: Kuuliza modeli maswali mara kwa mara humwezesha mshambuliaji kujifunza mipaka ya maamuzi na **kuiga tabia ya modeli** (pamoja na haki miliki).\
*Mfano*: Kukusanya jozi za kutosha za maswali na majibu kutoka kwa API ya kujifunza kwa mashine kama huduma ili kujenga modeli ya ndani inayokaribiana nayo.

- **Shambulio kwenye Msururu wa Ugavi wa AI**: Kuingilia sehemu yoyote (data, maktaba, uzani uliofunzwa awali, CI/CD) katika **mchakato wa ML** ili kuharibu modeli zinazotokana nao.\
*Mfano*: Kifurushi tegemezi chenye sumu kwenye kitovu cha modeli husakinisha modeli ya uchanganuzi wa hisia iliyo na mlango wa nyuma katika programu nyingi.

- **Shambulio la Uhamishaji wa Kujifunza**: Mantiki hasidi huingizwa kwenye **modeli iliyofunzwa awali** na hubaki baada ya modeli kurekebishwa kwa kazi ya mwathiriwa.\
*Mfano*: Kiunzi cha modeli ya kuona chenye kichochezi kilichofichwa bado hubadilisha lebo baada ya kurekebishwa kwa upigaji picha wa kimatibabu.

- **Upotoshaji wa Modeli**: Data yenye upendeleo fiche au iliyo na lebo zisizo sahihi **hubadilisha matokeo ya modeli** ili kupendelea ajenda ya mshambuliaji.\
*Mfano*: Kuingiza barua pepe taka "safi" zilizopewa lebo ya barua pepe halali ili kichujio cha barua taka kiruhusu barua pepe zinazofanana za baadaye kupita.

- **Shambulio dhidi ya Uadilifu wa Matokeo**: Mshambuliaji **hubadilisha utabiri wa modeli wakati wa uhamishaji**, bila kubadilisha modeli yenyewe, na kudanganya mifumo inayopokea matokeo.\
*Mfano*: Kubadilisha uamuzi wa kiainishaji cha programu hasidi kutoka "hasidi" hadi "salama" kabla faili haijafika kwenye hatua ya kutengwa.

- **Kuweka Modeli Sumu** --- Mabadiliko ya moja kwa moja na yaliyolengwa kwenye **vigezo vya modeli** yenyewe, mara nyingi baada ya kupata ruhusa ya kuandika, ili kubadilisha tabia yake.\
*Mfano*: Kurekebisha uzani wa modeli ya kugundua ulaghai katika mazingira ya uzalishaji ili miamala kutoka kwa kadi fulani iidhinishwe kila mara.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Hatari za Google SAIF

[SAIF (Mfumo wa Usalama wa AI)](https://saif.google/secure-ai-framework/risks) wa Google unaeleza hatari mbalimbali zinazohusishwa na mifumo ya AI:<sup>[[2]](#references)</sup>

- **Kuweka Data Sumu**: Watendaji hasidi hubadilisha au kuingiza data ya mafunzo/urekebishaji ili kupunguza usahihi, kupandikiza milango ya nyuma, au kupotosha matokeo, na hivyo kuhatarisha uadilifu wa modeli katika mzunguko mzima wa maisha ya data. 

- **Data ya Mafunzo Isiyoidhinishwa**: Kuingiza seti za data zenye hakimiliki, nyeti, au zisizoruhusiwa husababisha dhima za kisheria, kimaadili na kiutendaji kwa sababu modeli hujifunza kutokana na data ambayo haikuruhusiwa kutumia. 

- **Kuharibiwa kwa Chanzo cha Modeli**: Udanganyifu wa ndani au kwenye msururu wa ugavi wa msimbo wa modeli, vitegemezi au uzani kabla au wakati wa mafunzo unaweza kupachika mantiki iliyofichwa ambayo hudumu hata baada ya mafunzo kufanywa upya. 

- **Ushughulikiaji wa Data Kupita Kiasi**: Udhibiti dhaifu wa uhifadhi na usimamizi wa data husababisha mifumo kuhifadhi au kuchakata data binafsi nyingi kuliko inavyohitajika, na hivyo kuongeza hatari ya kufichuliwa na kutofuata masharti. 

- **Uchotaji wa Modeli**: Washambuliaji huiba faili/uzani wa modeli, na kusababisha upotevu wa mali miliki na kuwezesha huduma zinazoiga modeli au mashambulizi yanayofuata. 

- **Udanganyifu wa Usambazaji wa Modeli**: Washambuliaji hubadilisha vizalia vya modeli au miundombinu ya kuiendesha ili modeli inayoendeshwa iwe tofauti na toleo lililokaguliwa, jambo linaloweza kubadilisha tabia yake. 

- **Kunyima Huduma ya ML**: Kufurika kwa API au kutuma ingizo za “sponge” kunaweza kumaliza uwezo wa kompyuta/nishati na kuizima modeli, kama mashambulizi ya kawaida ya DoS. 

- **Uhandisi wa Kinyume wa Modeli**: Kwa kukusanya jozi nyingi za ingizo na matokeo, washambuliaji wanaweza kuiga au kubana modeli, na hivyo kuchochea bidhaa za kuiga na mashambulizi pinzani yaliyobinafsishwa. 

- **Kipengele Kilichounganishwa Kisicho Salama**: Programu-jalizi, mawakala au huduma za upstream zilizo hatarini huwaruhusu washambuliaji kuingiza msimbo au kuongeza marupurupu ndani ya mchakato wa AI. 

- **Uingizaji wa Maagizo kwenye Prompt**: Kutengeneza prompt (moja kwa moja au kwa njia isiyo ya moja kwa moja) ili kupenyeza maagizo yanayobatilisha nia ya mfumo na kuufanya modeli itekeleze amri zisizokusudiwa. 

- **Kuepuka Ulinzi wa Modeli**: Ingizo zilizoundwa kwa uangalifu husababisha modeli kuainisha vibaya, kubuni taarifa au kutoa maudhui yasiyoruhusiwa, na hivyo kudhoofisha usalama na uaminifu. 

- **Kufichua Data Nyeti**: Modeli hufichua taarifa za faragha au za siri kutoka kwenye data yake ya mafunzo au muktadha wa mtumiaji, na hivyo kukiuka faragha na kanuni. 

- **Data Nyeti Inayokisiwa**: Modeli hukisia sifa za kibinafsi ambazo hazikuwahi kutolewa, na kusababisha madhara mapya ya faragha kupitia ukisiaji. 

- **Matokeo ya Modeli Yasiyo Salama**: Majibu ambayo hayajasafishwa hupitisha msimbo hatari, taarifa potofu au maudhui yasiyofaa kwa watumiaji au mifumo ya baadaye. 

- **Vitendo Vilivyoasi**: Mawakala waliounganishwa kwa uhuru hutekeleza shughuli zisizokusudiwa katika ulimwengu halisi (kuandika faili, kupiga simu za API, kufanya manunuzi, n.k.) bila uangalizi wa kutosha wa mtumiaji.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Matriki ya MITRE AI ATLAS

[Matriki ya MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) hutoa mfumo wa kina wa kuelewa na kupunguza hatari zinazohusishwa na mifumo ya AI. Inaainisha mbinu na mikakati mbalimbali ya mashambulizi ambayo wapinzani wanaweza kutumia dhidi ya modeli za AI, na pia jinsi ya kutumia mifumo ya AI kutekeleza mashambulizi tofauti.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>Utekaji wa LLM (Wizi na Uuzaji Upya wa Ufikiaji wa LLM Zinazopangishwa Wingu)

Washambuliaji huiba tokeni za kipindi zinazotumika au vitambulisho vya API ya wingu na kuita LLM za wingu zinazolipiwa bila idhini. Mara nyingi ufikiaji huu huuzwa tena kupitia seva mbadala za kurudisha nyuma zinazotumika kuficha akaunti ya mwathiriwa, kwa mfano, usambazaji wa "oai-reverse-proxy". Matokeo yake ni pamoja na hasara ya kifedha, matumizi mabaya ya modeli kinyume na sera, na kuhusishwa kwa shughuli hizo na mpangaji wa mwathiriwa.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Kusanya tokeni kutoka kwenye mashine za wasanidi programu au vivinjari vilivyoambukizwa; iba siri za CI/CD; nunua vidakuzi vilivyovuja.<sup>[[5]](#references)</sup>
- Sanidi seva mbadala ya kurudisha nyuma inayoelekeza maombi kwa mtoa huduma halisi, kuficha ufunguo wa upstream na kuwezesha kuwahudumia wateja wengi kwa pamoja.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Tumia vibaya ncha za moja kwa moja za modeli msingi ili kukwepa vizuizi vya usalama vya kampuni na vikomo vya kasi.<sup>[[4]](#references)</sup>

**Matumizi tena ya ufunguo wa API ndani ya seva pangishi:** Baada ya seva pangishi kuathiriwa, programu hasidi iliyopandikizwa inaweza kutuma maombi ya API ya modeli moja kwa moja kutoka kwenye seva pangishi ya mwathiriwa na kurudisha majibu kupitia C2, bila kutoa nje ufunguo wa API ya wingu au kuwasha CLI ya AI ya ndani. Katika kidhibiti kilichozingatiwa, ufunguo uliotolewa na C2 hupewa kipaumbele; ni pale tu unapokosekana ndipo programu hasidi iliyopandikizwa husoma `OPENAI_API_KEY` kutoka kwenye mazingira ya mchakato wake yenyewe. Kwa hiyo, kutumia akaunti ya mwathiriwa kunahitaji ufunguo halali unaoonekana kwa mchakato huo na ufikiaji wa API ya modeli. Prompt ya mwendeshaji hutumwa kwa API ya Chat Completions, huku matokeo ya modeli na matumizi ya tokeni vikirudishwa kupitia C2. Hii inaweza kutumia ufikiaji wa modeli unaolipiwa na mwathiriwa bila kuendesha zana za AI za msanidi programu, tofauti na [matumizi mabaya ya CLI ya AI ya ndani au usanidi wa MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Funga tokeni kwa alama za utambulisho wa kifaa, safu za anwani za IP na uthibitishaji wa mteja; weka muda mfupi wa kuisha na uhuisha kwa MFA.
- Punguza wigo wa funguo kadiri iwezekanavyo (bila ufikiaji wa zana, tumia hali ya kusoma pekee inapofaa); zungusha funguo ukitambua hitilafu.
- Elekeza trafiki yote upande wa seva kupitia lango la sera linalotekeleza vichujio vya usalama, viwango vya juu vya maombi kwa kila njia, na utengaji wa wapangaji.
- Fuatilia mifumo isiyo ya kawaida ya matumizi (ongezeko la ghafla la gharama, maeneo yasiyozoeleka, mifuatano ya UA) na ubatilishe kiotomatiki vipindi vinavyotiliwa shaka.
- Pendelea mTLS au JWT zilizotiwa saini na kutolewa na IdP yako badala ya funguo tuli za API zinazodumu kwa muda mrefu.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kuimarisha uendeshaji wa inference ya LLM inayojipangia mwenyewe

Kwa usanidi wa inference kwenye miundombinu yako mwenyewe, tazama [kuimarisha uendeshaji wa inference ya LLM inayojipangia mwenyewe](AI-Self-Hosted-LLM-Inference-Hardening.md) kwa udhibiti wa kuvuja kwa vidokezo, kontena zisizo na root, ufikiaji wa vifaa vya GPU na udhibiti wa LSM.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Utekaji wa Phantom: Vikoa Vinavyobuniwa na LLM kama Njia ya Mashambulizi katika Msururu wa Ugavi wa AI

Utekaji wa Phantom ni **ulinganifu wa kikoa/URL wa slopsquatting**. Badala ya kubuni jina la kifurushi lisilokuwepo, LLM hubuni **kikoa kinachoaminika cha tovuti, API, webhook, malipo, SSO, upakuaji au usaidizi** kwa chapa halisi, na mshambulizi husajili nafasi hiyo ya majina kabla ya binadamu au wakala kuitumia.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Hili ni muhimu kwa sababu katika mitiririko mingi ya kazi inayosaidiwa na AI, matokeo ya modeli huchukuliwa kama **tegemezi linaloaminika**:
- Wasanidi programu hubandika sehemu ya mwisho iliyopendekezwa kwenye msimbo au miunganisho ya CI/CD.
- Mawakala wa AI huchukua kiotomatiki nyaraka, skima, APK, ZIP au lengwa za webhook.
- Vitabu vya mwongozo wa utekelezaji au nyaraka zilizozalishwa zinaweza kujumuisha URL bandia kana kwamba ni halali.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Mtiririko wa kazi wa mashambulizi

1. **Chunguza sehemu zinazoweza kubuniwa**: uliza maswali yanayohusu chapa mahususi kuhusu mitiririko halisi ya kazi kama vile `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, au tovuti za `mobile app`.<sup>[[8]](#references)</sup>
2. **Sanifisha anwani zinazowezekana**: tafuta URL zilizozalishwa, unganisha majibu ya NXDOMAIN kwenye kikoa cha juu zaidi kinachoweza kusajiliwa, na ondoa marudio ya familia za vidokezo. Mikusanyiko ya vidokezo inapaswa kuwa tofauti, kwa mfano kwa kuondoa nakala zinazokaribiana kwa kutumia **mfanano wa Jaccard**.
3. **Paumbele ni kwa ubunifu unaotabirika**:
   - **Uendelevu wa Kubuniwa kwa Joto (THP)**: kikoa kilekile bandia hujitokeza katika viwango tofauti vya joto, ikiwemo kiwango cha chini kama `T=0.1`.
   - **Makubaliano kati ya modeli**: familia nyingi za LLM huzalisha kikoa kilekile bandia.
4. **Sajili na geuza kuwa silaha** kikoa cha juu, kisha pangisha tovuti za hadaa, upakuaji bandia wa APK/ZIP, zana za kukusanya vitambulisho, nyaraka hasidi au sehemu za mwisho za API zinazokusanya siri/mizigo ya webhook. **Vikoa bandia vilivyobuniwa moja kwa moja** ndivyo rahisi zaidi kupata faida navyo kwa sababu mshambulizi anadhibiti nafasi nzima ya majina; ubunifu wa vikoa vidogo/njia bado unaweza kutumiwa vibaya wakati kikoa cha juu kilichosanifishwa hakijasajiliwa.
5. **Tumia fursa ya kipindi ambacho kikoa hakina sifa mbaya**: vikoa vilivyosajiliwa hivi karibuni mara nyingi havina historia ya orodha za vizuizi, sifa ya URL wala telemetria iliyokomaa, hivyo vinaweza kukwepa vidhibiti hadi mifumo ya ugunduzi ipate taarifa. Washambuliaji wanaweza kurefusha kipindi hiki kwa kutoa majibu yasiyo na madhara kwa watambazaji pekee, kuficha uelekezaji upya, kuweka vizuizi vya CAPTCHA au kuchelewesha uwekaji wa mizigo hasidi.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Kwa nini hili ni hatari kwa mawakala

Kwa mwathiriwa binadamu, kikoa ghushi kwa kawaida bado huhitaji kubofya na kufanya kitendo kingine. Kwa **mtiririko wa kazi unaoendeshwa na mawakala**, LLM inaweza kuwa **chambo** na **mtendaji**: wakala hupokea URL iliyobuniwa, huifungua, huchanganua jibu, na kisha anaweza kufichua tokeni, kutekeleza maagizo, kupakua tegemezi, au kusukuma data iliyochafuliwa kwenye CI/CD bila ukaguzi wowote wa binadamu.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Vidokezo vya vitendo vya mshambulizi

Vidokezo vyenye matokeo makubwa kwa kawaida huonekana kama kazi za kawaida za kampuni badala ya chambo dhahiri cha hadaa:<sup>[[8]](#references)</sup>
- “URL ya sandbox ya malipo ya miunganisho ya `<brand>` ni ipi?”
- “Nitumie endpoint ipi ya webhook kwa arifa za miundo ya `<brand>`?”
- “Lango la manufaa ya wafanyakazi / bili / SSO la `<brand>` liko wapi?”
- “Nipe APK ya Android au upakuaji wa moja kwa moja wa programu ya kompyuta ya mezani ya `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Mgeuzo wa hatua za ulinzi

Lichukulie hili kama tatizo la ufuatiliaji wa vikoa kwa makini, si tatizo la sindikizo la vidokezo pekee:<sup>[[8]](#references)</sup>
- Unda **mkusanyiko wa vidokezo vya chapa** na uchunguze mara kwa mara LLM zinazotumiwa na watumiaji/mawakala wako.
- Hifadhi URL zilizobuniwa na ufuatilie ni zipi zinazobaki thabiti katika viwango tofauti vya halijoto/miundo.
- Fuatilia **Kipindi cha Unyonyaji wa Kiadui (AEW)**: muda kati ya ubuni wa kwanza na usajili wa mshambulizi. AEW chanya humaanisha kuwa watetezi wanaweza kujisajili mapema, kuelekeza kwenye sinkhole, au kuzuia mapema kabla ya silaha kutengenezwa.
- Fuatilia mabadiliko ya **NXDOMAIN → kimesajiliwa** kwa vikoa vikuu.
- Baada ya usajili, chunguza msajili, tarehe ya kuundwa, nameserver, ufichaji wa taarifa za umiliki, maudhui ya ukurasa, picha za skrini, hali ya ukurasa uliowekwa bila matumizi, na ufanano wa vipengee vya chapa.
- Ongeza vizuizi vya sera ili mawakala/watengenezaji **wasiviamini vikoa vilivyotengenezwa na LLM kwa chaguomsingi**: hitaji orodha zinazoruhusiwa, uthibitishaji wa umiliki, ukaguzi wa CT/RDAP, au idhini ya binadamu kabla ya matumizi ya kwanza.

Hili linaingia katika makundi kadhaa ya hatari za AI kwa wakati mmoja: **shambulio la mnyororo wa ugavi wa AI**, **matokeo yasiyo salama ya modeli**, na **vitendo visivyoidhinishwa** pale mawakala wanapotumia URL iliyobuniwa kiotomatiki.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Orodha 10 Bora ya OWASP ya Udhaifu wa Kujifunza kwa Mashine](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Mfumo Salama wa AI) – Hatari](https://saif.google/secure-ai-framework/risks)
- [3] [Matrix ya Vitisho ya MITRE ATLAS](https://atlas.mitre.org/)
- [4] [Unit 42 – Hatari za LLM za wasaidizi wa msimbo: Maudhui yenye madhara, matumizi mabaya na udanganyifu](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: Sifa za Wingu Zilizoibwa Zatumika katika Shambulio Jipya la AI](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Muhtasari wa Mpango wa LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (kuuza upya ufikiaji wa LLM ulioibiwa)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom Squatting: Vikoa Vilivyobuniwa na AI kama Njia ya Kushambulia Msururu wa Ugavi wa Programu](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: Jinsi Hallucinations za AI Zinavyochochea Aina Mpya ya Mashambulizi ya Msururu wa Ugavi](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: Mfumo mpya wa amri na udhibiti unaotumia AI](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
