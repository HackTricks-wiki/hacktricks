# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Mawasiliano na Kushiriki Yanayolinda Faragha

{{#include ../banners/hacktricks-training.md}}

Usimbaji fiche kutoka mwisho hadi mwisho hulinda maudhui. Haufichi kiotomatiki akaunti, nambari ya simu, mtandao wa anwani, anwani ya IP, tokeni ya arifa, muhtasari wa arifa, muda, metadata ya faili au tabia ya mpokeaji. Chagua zana kulingana na metadata inayoondoa na waangalizi inaowaongeza.

Kwa uvujaji wa metadata unaohusiana na programu za kutuma ujumbe, [muda wa risiti ya uwasilishaji](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) huchunguza shughuli za mteja na makisio ya eneo katika WhatsApp, Signal na Threema, huku [upungufu wa vifurushi vya prekey vya WhatsApp](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) ukiwa ni njia tofauti ya kutambua ujazaji upya upande wa seva ambayo haihitaji ujumbe kuwasilishwa.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Linganisha mifumo ya mawasiliano

| Tool/model | Sifa muhimu | Waangalizi waliobaki na vikwazo |
|---|---|---|
| Signal | Usimbaji fiche thabiti kutoka mwisho hadi mwisho; majina ya watumiaji yanaweza kuanzisha mawasiliano bila kushiriki nambari; mtumaji aliyefichwa hupunguza metadata inayoonekana kwa huduma | Nambari ya simu inahitajika kwa usajili; huduma, mtoa huduma wa arifa, anwani na vifaa vya mwisho huhifadhi baadhi ya taarifa zinazoonekana |
| SimpleX | Hakuna kitambulisho cha jumla cha mtumiaji; foleni tofauti kwa kila anwani; usafirishaji kupitia Tor ni wa hiari | Muda/usafirishaji wa relay, huduma ya arifa, mialiko na vifaa vya mwisho; mfumo ikolojia mpya/ndogo zaidi |
| Briar | Usawazishaji wa moja kwa moja; Tor ikiwa mtandaoni; Bluetooth/Wi-Fi ikiwa nje ya mtandao; hakuna hifadhi kuu ya ujumbe | Anwani na vifaa vya mwisho; waangalizi wa redio ya ndani; hulenga Android; pande zote mbili lazima ziwepo au zitumie Mailbox |
| OnionShare | Faili/kupokea/mazungumzo/tovuti ya moja kwa moja kupitia huduma ya onion ya muda; hakuna mtoa huduma wa hifadhi | Kompyuta ya mtumaji ndiyo huduma; mwenye kiungo hujua ufikiaji; muda na vifaa vya mwisho hubaki wazi |
| Faili iliyosimbwa kwa `age` | Usimbaji fiche rahisi kwa ufunguo wa mpokeaji, usiotegemea njia ya usafirishaji | Njia ya usafirishaji huona mtumaji/mpokeaji/muda/ukubwa; majina ya faili/metadata ya kumbukumbu na vifaa vya mwisho hubaki wazi |
| Barua pepe ya kawaida + TLS | Usimbaji fiche wa njia kati ya seva | Watoa huduma wote wawili wa barua pepe kwa kawaida wanaweza kusoma maudhui na kuhifadhi metadata ya uelekezaji/akaunti |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: mawasiliano ya faragha bila kufichua nambari

Majina ya watumiaji ya Signal yanaweza kuanzisha mazungumzo bila kumfichulia mtu mpya anayewasiliana naye nambari ya simu ya mtumiaji, lakini nambari ya simu bado inahitajika ili kujisajili.<sup>[[1]](#references)</sup> Sealed sender ni ulinzi wa ziada wa metadata, si kinga dhidi ya uhusishaji wote wa IP/muda.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Mtiririko wa kazi

1. Sakinisha Signal kutoka kwenye duka rasmi la programu/tovuti ya mradi na usasishe mfumo wa uendeshaji kwanza.
2. Jisajili kwa nambari ambayo una haki ya kuitumia kisheria. Usitumie huduma za kukodisha nambari za SMS, nambari ya mtu mwingine au akaunti ya mtoa huduma iliyopatikana kwa kutumia utambulisho wa uongo.
3. Katika **Mipangilio → Faragha → Nambari ya Simu**, weka mipangilio ya wanaoweza kuona nambari na wanaoweza kupata akaunti kwa kutumia nambari hiyo kulingana na modeli ya vitisho.
4. Unda jina la mtumiaji ili watu wapya wakupate. Shiriki kiungo/QR yake halisi kupitia njia ambayo tayari imethibitishwa; majina ya watumiaji yanaweza kubadilika na si jina la wasifu.
5. Zima upakiaji wa anwani/ruhusa ikiwa urahisi huo haufai hatari ya kuhusishwa, na ongeza anwani wewe mwenyewe pale ambapo mfumo unaruhusu.
6. Fungua maelezo ya anwani na ulinganishe nambari ya usalama/QR kupitia njia ya pili au ana kwa ana kabla ya kutuma maudhui nyeti.
7. Kagua vifaa vilivyounganishwa, kufuli ya usajili/PIN, muhtasari wa arifa, usalama wa skrini, uelekezaji wa simu, mipangilio chaguomsingi ya ujumbe unaopotea na namna hifadhi rudufu inavyofanya kazi.
8. Tuma ujumbe na upige simu ya majaribio isiyo na taarifa nyeti. Kagua athari kwenye skrini iliyofungwa, kompyuta, kifaa cha kuvaliwa na arifa za wingu za pande zote mbili.
9. Ichukulie nambari ya usalama iliyobadilika au kifaa kilichounganishwa bila kutarajiwa kama tukio linalohitaji uchunguzi, wala si arifa ya kupuuza kiotomatiki.

Usichanganye picha ya wasifu, wasifu mfupi, uanachama wa vikundi au ratiba ya jina bandia na muktadha wa Signal unaotambulisha utambulisho wako.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: miunganisho ya kila mtu bila kitambulisho cha jumla

SimpleX huelekeza ujumbe kupitia foleni za njia moja na haitoi kitambulisho cha mtumiaji kinachotumika katika mtandao mzima. Hata hivyo, sera yake yenyewe inaeleza vipindi vya usafirishaji, data ya muda ya seva, athari za arifa za push na wajibu wa kulinda vifaa vya mwisho.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Mtiririko wa kazi

1. Pakua programu-tumizi inayodumishwa kutoka kwenye duka/tovuti rasmi ya mradi na uthibitishe mchapishaji. Tumia wasifu maalum wa mfumo wa uendeshaji/programu ikiwa utambulisho haupaswi kuchanganywa.
2. Unda wasifu wa **ndani ya kifaa** wenye jina na picha ya kuonyesha inayofaa muktadha. Kufuta programu bila nakala rudufu kunaweza kusababisha kupotea kwa wasifu na miunganisho.
3. Unapofungua programu kwa mara ya kwanza, chagua kwa makini namna ya kupokea arifa. Arifa za papo hapo kupitia huduma za simu zinaweza kufichua metadata ya ziada kwa mifumo ya Apple/Google.
4. Unda kiungo cha mwaliko cha matumizi ya mara moja kwa mtu mmoja. Kishiriki kupitia njia iliyothibitishwa; mtu yeyote atakayepata mwaliko unaotumika anaweza kujaribu kuutumia.
5. Baada ya kuunganishwa, fungua maelezo ya anwani na ulinganishe msimbo wa usalama ana kwa ana au kupitia njia huru iliyothibitishwa.<sup>[[4]](#references)</sup>
6. Tumia wasifu fiche wa kila kikundi pale unapowezekana badala ya kutumia tena wasifu uleule katika vikundi visivyohusiana.
7. Sanidi usafirishaji wa Tor unaoungwa mkono na programu ikiwa mtandao/seva ya eneo lako haipaswi kuona IP ya moja kwa moja. Thibitisha muunganisho baada ya mabadiliko; usilazimishe proksi ya mfumo isiyoungwa mkono.
8. Kagua stakabadhi za uwasilishaji, uhakiki wa viungo, simu, upakuaji wa kiotomatiki na uhamishaji/chelezo wa hifadhidata. Kila moja hubadilisha metadata au kufichua sehemu za mwisho.
9. Jaribu urejeshaji kwenye kifaa cha ziada kilichotengwa, bila kuendesha hali rudufu ya wasifu unaotumika; mradi unaonya kuwa nakala zinazoendeshwa kwa wakati mmoja zinaweza kuvuruga mazungumzo.

Kutokuwepo kwa kitambulishi cha jumla hakumzuii mtu wa mawasiliano kumtambua mtumiaji kupitia maudhui, kutumia tena wasifu, uwasilishaji wa mwaliko, muda au mtandao wa kijamii.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: ujumbe wa moja kwa moja unaostahimili kukatizwa

Briar husawazisha data moja kwa moja kati ya vifaa, kupitia Tor ikiwa vimeunganishwa kwenye intaneti na kupitia Bluetooth/Wi-Fi wakati wa kukatika kwa huduma za eneo husika. Muundo rasmi wa vitisho huchukulia kuwa ufuatiliaji hasidi wa masafa mafupi ya redio ni mdogo tu, kwa hiyo mawasiliano ya ndani yasiyotumia waya hayaonekani kabisa.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Mtiririko wa kazi

1. Sakinisha Briar kutoka kwenye usambazaji rasmi na uthibitishe chanzo cha kifurushi. Tumia kifaa cha Android kinachotumika chenye masasisho ya sasa ya usalama.
2. Fungua akaunti ya ndani yenye jina la utani la kipekee kwa muktadha huu na nenosiri imara. Hakuna njia ya kuweka upya nenosiri; hakikisha kuwa unaweza kurejesha siri ya kufungua.
3. Ongeza watu wa mawasiliano ana kwa ana kwa kuchanganua misimbo ya QR ya kila mmoja inapowezekana. Hii huthibitisha mtu wa mawasiliano na huepusha kutuma kiungo kupitia njia inayoweza kuhusishwa na mtumaji.
4. Katika mipangilio ya muunganisho, washa njia za mawasiliano zinazohitajika tu: Tor/Intaneti, Wi-Fi na/au Bluetooth. Zima redio za ndani zisipohitajika.
5. Kwa uwasilishaji usiohitaji pande zote kuwa mtandaoni kwa wakati mmoja, tathmini matumizi ya Briar Mailbox kwenye kifaa maalum kinachowashwa kila wakati; orodhesha na kilinde kimwili kama seva ya ujumbe.
6. Tuma ujumbe wa majaribio usio na madhara intaneti inapopatikana, kisha jaribu njia iliyopangwa ya kukabiliana na hitilafu ukiwa umezima intaneti katika eneo lililoidhinishwa na mmiliki.
7. Kagua nakala rudufu za Android, muhtasari wa arifa, picha za skrini na maudhui yaliyohamishwa. Hifadhi ya ndani iliyosimbwa kwa njia fiche hufichuliwa kifaa cha mwisho kinapofunguliwa au kuathiriwa.
8. Ondoa watu wa mawasiliano/vifaa vilivyopotea na acha kutumia muktadha mzima iwapo udhibiti wa kimwili au nenosiri la akaunti limeathiriwa.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: uhamishaji wa moja kwa moja wa muda

OnionShare huendesha huduma ya onion kwenye kompyuta ya mtumaji/mpokeaji; faili hazipakiiwi kwa mtoa huduma ya hifadhi, na trafiki husimbwa kwa njia fiche kutoka mwisho mmoja hadi mwingine ndani ya Tor.<sup>[[6]](#references)</sup> URL kamili ya onion ni uwezo wa ufikiaji unaompa yeyote aliye nayo ruhusa ya kutumia huduma hiyo, na lazima ilindwe.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Mchakato wa kushiriki faili kwa kiolesura cha picha

1. Sakinisha OnionShare kutoka kwenye usambazaji wake rasmi uliotiwa saini na Tor Browser upande wa mpokeaji.
2. Weka **nakala zilizotakaswa** za faili kwenye saraka maalum ya maandalizi. Usielekeze OnionShare kwenye saraka ya nyumbani ya kibinafsi.
3. Fungua **Shiriki Faili**, ongeza faili za maandalizi pekee, acha ufunguo binafsi/ulinzi wa ufikiaji ukiwashwa, na uache **Simamisha kushiriki baada ya faili kutumwa** ikiwa imewashwa kwa mpokeaji mmoja.
4. Anza kushiriki na utume URL kamili ya onion kupitia njia ya E2EE ambayo tayari imethibitishwa. Usiibandike kwenye barua pepe, mifumo ya kufuatilia masuala au gumzo za umma.
5. Mpokeaji hufungua URL hiyo kwenye Tor Browser, huthibitisha majina/ukubwa wa faili unaotarajiwa na mtumaji, kisha hupakua.
6. Pande zote mbili hulinganisha muhtasari wa SHA-256 uliokubaliwa mapema au uliowasilishwa kivyake ili kuthibitisha uadilifu, ikiwa faili yenyewe ndiyo mpaka wa usalama.
7. Thibitisha kuwa OnionShare ilisimama baada ya upakuaji; la sivyo, isimamishe mwenyewe na ufunge programu.
8. Futa nakala iliyowekwa tayari kulingana na sera ya muda wa kuhifadhi, na ukague mipangilio ya historia/rekodi za OnionShare ili kubaini kama majina ya faili yamefichuliwa bila kukusudia.

### <span class="translation-source-anchor" id="cli-workflow"></span>Mtiririko wa kazi wa CLI

CLI rasmi hupokea faili kama hoja za nafasi na husimama baada ya kushiriki mara moja kwa chaguomsingi kukamilika. Kwenye mashine iliyosakinishwa CLI/Tor rasmi:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Wasilisha URL kamili inayotokana nayo kwa njia salama. Usiongeze `--public`, `--no-autostop-sharing`, uwekaji wa majina ya faili kwenye rekodi kwa kina au uhifadhi wa kudumu, isipokuwa modeli ya vitisho ihitaji wazi udhihirisho unaotokana na hayo.<sup>[[7]](#references)</sup>

Chukulia hati zilizopokewa kuwa hatari. Zifungue kwenye VM inayoweza kutupwa/kitoleo cha aina ya Dangerzone badala ya mashine inayohusishwa na utambulisho wako.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Simba faili kivyake kwa kutumia `age`

Usimbaji fiche usiofungamana na njia ya uhamishaji ni muhimu pale ambapo mtoa huduma wa hifadhi/barua pepe anaweza kuona faili. Haufichi mtumaji, mpokeaji, ukubwa, muda au jina la faili isipokuwa vipengele hivyo vishughulikiwe kando.

### <span class="translation-source-anchor" id="recipient-setup"></span>Kuweka mpokeaji tayari

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Thibitisha mfuatano wa maandishi wa mpokeaji wa umma kupitia njia ya pili. Kisha mtumaji anaendesha:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Mpokeaji husimbua na kuhifadhi kwenye njia mpya:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

CLI rasmi huonya kwamba `-o` hubatilisha faili ya towe iliyopo, kwa hiyo tumia saraka mpya na uthibitishe muhtasari wa hash/yaliyomo kabla ya kuihamisha.<sup>[[8]](#references)</sup> Usitume kamwe faili ya utambulisho pamoja na maandishi yaliyosimbwa.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Mtiririko wa kazi unaoweza kurudiwa wa kusafisha faili

Uondoaji wa metadata hutegemea umbizo. Hifadhi nakala asilia iliyosimbwa ikiwa uhalisi, uchunguzi wa kitaalamu au mnyororo wa udhibiti ni muhimu; fanyia kazi nakala.

### <span class="translation-source-anchor" id="jpeg-example"></span>Mfano wa JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Hii inafuata mwongozo salama zaidi wa JPEG wa ExifTool: kuondoa kila lebo bila kuchagua kunaweza pia kuondoa maelezo ya rangi.<sup>[[9]](#references)</sup> Kisha kagua picha kwa macho ili kutafuta nyuso, vioo vinavyoakisi, skrini, alama za maeneo na mifumo ya kipekee ya uharibifu/kelele.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Mtiririko wa kazi wa Office/PDF

1. Hifadhi nakala asilia inayoweza kuhaririwa ikiwa imesimbwa na mbali na mazingira ya uchapishaji.
2. Ondoa maoni, mabadiliko yaliyofuatiliwa, slaidi/ laha zilizofichwa, faili zilizopachikwa, violezo binafsi na sifa za hati ndani ya programu ya kuunda hati.
3. Hamisha PDF mpya kutoka kwa wasifu maalum safi; usiichapishe kupitia kichapishi cha mtandaoni.
4. Kagua kwa kutumia zana zinazotambua umbizo pamoja na kitoleo cha kuona kinachoweza kutupwa:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Tafuta majina, njia za faili, anwani za barua pepe na maandishi ya marekebisho kwenye towe lililotolewa. Kubadilisha kuwa picha-rasta kunaweza kuondoa miundo tendaji, lakini hudhoofisha ufikivu/uwezo wa kutafuta na hakuondoi maudhui yanayoonekana au mtindo wa uandishi.
6. Tengeneza hash ya faili ya mwisho na uhamishe **nakala hiyo pekee** kupitia sehemu maalum ya uchapishaji.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: uidhinishaji fiche kwa wabunifu wa huduma

Privacy Pass hutenganisha **utoaji** wa tokeni na **ukombozi** wake. Asili inaweza kujua kwamba mteja ana tokeni iliyoidhinishwa na mtoaji bila kujua mwingiliano mahususi wa mteja wa kuipata. Kutumia tena tokeni, metadata ya kipekee, muda au kula njama kunaweza kurejesha uwezekano wa kuunganisha shughuli hizo.<sup>[[10]](#references)</sup>

Muundo wa uwekaji salama:

1. Fafanua dai ambalo tokeni inathibitisha (kwa mfano, kustahiki kikomo cha kasi), wala si utambulisho wa jumla uliofichwa.
2. Tumia usanifu na itifaki za utoaji zilizosanifishwa; usitekeleze kriptografia ya saini fiche kuanzia mwanzo.
3. Tenganisha usimamizi wa mtoaji/mthibitishaji na wa chanzo pale ambapo sifa inayotakiwa inahitaji hivyo.
4. Punguza metadata ya tokeni ya umma/faragha na uhakikishe vikundi vya kutokujulikana ni vikubwa vya kutosha.
5. Toa tokeni kwa mafungu kabla ya matumizi pale inapowezekana, ili muda wa utoaji usiweze kulinganishwa moja kwa moja na muda wa kukomboa.
6. Komboa kila tokeni mara moja tu, thibitisha changamoto iliyofungamanishwa na chanzo, na ufute hali ya tokeni zilizoisha muda wake.
7. Hakikisha vidakuzi, kumbukumbu za anwani za IP na akaunti za programu hazivunji kimyakimya sifa ya faragha ya tokeni.
8. Jaribu kama kumbukumbu za mtoaji na chanzo zinaweza kuunganisha tukio lililodhibitiwa la utoaji na ukombozi kwa kutumia muda, metadata au hitilafu za kipekee.

Privacy Pass ni kipengele cha programu, si kitu ambacho mtumiaji anaweza kuongeza kwenye akaunti yoyote kiholela.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Orodha hakiki ya uthibitishaji wa mawasiliano

- [ ] Anwani/mwaliko/ufunguo ulithibitishwa kwa njia huru.
- [ ] Ufichuaji wa nambari ya simu, jina la mtumiaji, wasifu, kikundi na upakiaji wa anwani unaeleweka.
- [ ] Waangalizi wa moja kwa moja wa IP, relay, Tor, mtoa huduma wa arifa na redio za karibu wameorodheshwa.
- [ ] Muhtasari wa arifa, vifaa vinavyovaliwa, kompyuta za mezani zilizounganishwa na nakala rudufu vilijaribiwa.
- [ ] Faili ziliondolewa metadata, zikasimbwa kwa njia fiche inapohitajika na kufunguliwa katika mazingira ya muda mfupi.
- [ ] Urejeshaji hufanya kazi bila kuunganisha utambulisho usiohusiana.
- [ ] Kumbukumbu, historia na huduma za muda za kushiriki zina kanuni za kuzima/kuhifadhi.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Signal — Faragha ya Nambari ya Simu na Majina ya Watumiaji](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Mtumaji Aliyefichwa](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Sera ya Faragha na Masharti ya Matumizi](https://simplex.chat/privacy/) na [Muundo wa itifaki](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Mwongozo wa faragha na usalama](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Jinsi inavyofanya kazi](https://briarproject.org/how-it-works/) na [Mwongozo wa Haraka](https://briarproject.org/quick-start/)
- [6] [OnionShare — Muundo wa Usalama](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Matumizi ya Juu na CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — CLI rasmi na matumizi](https://github.com/FiloSottile/age)
- [9] [Maswali Yanayoulizwa Mara kwa Mara kuhusu ExifTool — Kuondoa metadata kwa usalama](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Usanifu wa Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — Uthibitishaji wa HTTP](https://www.rfc-editor.org/rfc/rfc9577.html), na [RFC 9578 — Itifaki za Utoaji](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
