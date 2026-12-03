# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain na Sarafu za Kidijitali

{{#include ../../banners/hacktricks-training.md}}

Sura hii inahusu dhana za blockchain na usalama wa ndani ya blockchain. Kwa nodi ya Bitcoin iliyo wazi, anza na [uchunguzi wa huduma ya Bitcoin P2P](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); kwa kiolesura cha mbele cha kivinjari, muunganisho wa pochi, au mfumo wa nyuma ulio nje ya blockchain, tumia [upimaji wa usalama wa DApp](../../pentesting-web/dapps-DecentralizedApplications.md). Kwa shughuli za faragha za sarafu za kidijitali na mipaka yake, tumia [sura kuhusu faragha ya sarafu za kidijitali](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Dhana za Msingi

- **Mikataba Mahiri** hufafanuliwa kama programu zinazoendeshwa kwenye blockchain masharti fulani yanapotimizwa, na kuendesha utekelezaji wa makubaliano kiotomatiki bila wapatanishi.
- **Programu Zilizogatuliwa (dApps)** hujengwa juu ya mikataba mahiri, zikiwa na kiolesura cha mbele kinachofaa kwa watumiaji na mfumo wa nyuma ulio wazi na unaoweza kukaguliwa.
- **Tokeni na Sarafu** hutofautiana kwa kuwa sarafu hutumika kama pesa za kidijitali, ilhali tokeni huwakilisha thamani au umiliki katika miktadha mahususi.
  - **Tokeni za Huduma** hutoa ufikiaji wa huduma, na **Tokeni za Dhamana** huashiria umiliki wa mali.
- **DeFi** ni kifupi cha Fedha Zilizogatuliwa, zinazotoa huduma za kifedha bila mamlaka kuu.
- **DEX** na **DAO** humaanisha Majukwaa ya Mabadilishano Yaliyogatuliwa na Mashirika Huru Yaliyogatuliwa, mtawalia.

Kwa istilahi za oda za papo hapo, hatima, ukopeshaji wenye kiinuzi na chaguo zinazotumika katika masoko ya sarafu za kidijitali, tazama [Istilahi za Uwekezaji](investment-terms.md). Kwa matumizi mabaya ya viwango vya ufadhili katika itifaki za mikataba isiyo na kikomo, tazama [Unyonyaji wa Viwango vya Ufadhili vya Mikataba Isiyo na Kikomo](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Mbinu za Makubaliano

Mbinu za makubaliano huhakikisha uthibitishaji wa miamala kwenye blockchain unaofanyika kwa usalama na kwa makubaliano:

- **Uthibitisho wa Kazi (PoW)** hutegemea uwezo wa kompyuta kuthibitisha miamala.
- **Uthibitisho wa Hisa (PoS)** huhitaji wathibitishaji kumiliki kiasi fulani cha tokeni, na hivyo kupunguza matumizi ya nishati ikilinganishwa na PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Mambo Muhimu kuhusu Bitcoin

### <span class="translation-source-anchor" id="transactions"></span>Miamala

Miamala ya Bitcoin huhusisha uhamishaji wa fedha kati ya anwani. Miamala huthibitishwa kupitia saini za kidijitali, zinazohakikisha kuwa ni mmiliki wa ufunguo binafsi pekee anayeweza kuanzisha uhamishaji.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Vipengele Muhimu:

- **Miamala ya Saini Nyingi** huhitaji saini nyingi ili kuidhinisha muamala.<sup>[[3]](#references)</sup>
- Miamala inajumuisha **miingizo** (chanzo cha fedha), **matokeo** (mahali pa kufikishwa), **ada** (hulipwa kwa wachimbaji), na **skripti** (kanuni za muamala).

### <span class="translation-source-anchor" id="lightning-network"></span>Mtandao wa Lightning

Hulenga kuongeza uwezo wa Bitcoin wa kushughulikia miamala mingi kwa kuruhusu miamala kadhaa kufanyika ndani ya chaneli, huku hali ya mwisho pekee ikitangazwa kwenye blockchain.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Masuala ya Faragha ya Bitcoin

Mashambulizi ya faragha, kama vile **Kudhaniwa kwa Umiliki wa Pamoja wa Ingizo** na **Ugunduzi wa Anwani ya Chenji ya UTXO**, hutumia mifumo ya miamala. Mikakati kama vile **Huduma za Kuchanganya** na **CoinJoin** huboresha kutokujulikana kwa kuficha uhusiano wa miamala kati ya watumiaji.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Kupata Bitcoin Bila Kujulikana

Mbinu zinajumuisha biashara ya fedha taslimu, uchimbaji madini na kutumia huduma za kuchanganya. **CoinJoin** huchanganya miamala mingi ili kufanya ufuatiliaji kuwa mgumu, huku **PayJoin** ikificha CoinJoin kama miamala ya kawaida kwa ajili ya faragha zaidi.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Muhtasari wa Mashambulizi ya Faragha ya Bitcoin

Katika ulimwengu wa Bitcoin, faragha ya miamala na kutokujulikana kwa watumiaji mara nyingi huwa mambo yanayozua wasiwasi. Huu hapa muhtasari rahisi wa mbinu kadhaa za kawaida ambazo washambuliaji wanaweza kutumia kuhatarisha faragha ya Bitcoin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Dhana ya Umiliki wa Pamoja wa Ingizo**

Kwa kawaida ni nadra kwa ingizo kutoka kwa watumiaji tofauti kuunganishwa katika muamala mmoja kutokana na ugumu unaohusika. Kwa hivyo, **mara nyingi hudhaniwa kuwa anwani mbili za ingizo katika muamala mmoja zinamilikiwa na mtu yuleyule**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Ugunduzi wa Anwani ya Chenji ya UTXO**

UTXO, au **Matokeo ya Muamala Yasiyotumika**, lazima itumike yote katika muamala. Ikiwa sehemu yake tu itatumwa kwa anwani nyingine, salio hutumwa kwenye anwani mpya ya chenji. Watazamaji wanaweza kudhani kwamba anwani hii mpya ni ya mtumaji, na hivyo kuhatarisha faragha.

### <span class="translation-source-anchor" id="example"></span>Mfano

Ili kupunguza hatari hii, huduma za kuchanganya au kutumia anwani nyingi kunaweza kusaidia kuficha umiliki.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Kufichuliwa kwenye Mitandao ya Kijamii na Mijadala**

Wakati mwingine watumiaji hushiriki anwani zao za Bitcoin mtandaoni, jambo linalofanya **iwe rahisi kuhusisha anwani na mmiliki wake**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Uchanganuzi wa Grafu ya Miamala**

Miamala inaweza kuwakilishwa kama grafu, zikionyesha miunganisho inayowezekana kati ya watumiaji kulingana na mtiririko wa fedha.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Heuristiki ya Ingizo Lisilo la Lazima (Heuristiki ya Chenji Bora)**

Heuristiki hii inategemea kuchanganua miamala yenye ingizo na matokeo mengi ili kubashiri ni matokeo gani ni chenji inayorudishwa kwa mtumaji.

### <span class="translation-source-anchor" id="example-1"></span>Mfano

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Kuongeza ingizo zaidi kukifanya matokeo ya chenji kuwa makubwa kuliko ingizo lolote moja, kunaweza kuichanganya heuristiki.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Kulazimisha Kutumia Tena Anwani**

Washambuliaji wanaweza kutuma kiasi kidogo cha fedha kwenye anwani zilizotumika hapo awali, wakitumaini kwamba mpokeaji ataviunganisha na ingizo nyingine katika miamala ya baadaye, na hivyo kuhusisha anwani hizo.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Tabia Sahihi ya Mkoba

Pochi zinapaswa kuepuka kutumia sarafu zilizopokelewa kwenye anwani tupu ambazo tayari zimetumika, ili kuzuia uvujaji huu wa faragha.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Mbinu Nyingine za Uchambuzi wa Blockchain**

- **Malipo Yenye Kiasi Halisi:** Miamala isiyo na chenji huenda ikawa kati ya anwani mbili zinazomilikiwa na mtumiaji yuleyule.
- **Nambari Zilizokamilika:** Nambari iliyokamilika kwenye muamala huashiria kuwa ni malipo, huku kiasi kisichokamilika kwenye matokeo huenda kikawa chenji.
- **Utambuzi wa Pochi:** Pochi tofauti zina mifumo ya kipekee ya kuunda miamala, inayowawezesha wachanganuzi kutambua programu iliyotumika na huenda hata anwani ya chenji.
- **Uwiano wa Kiasi na Muda:** Kufichua nyakati au kiasi cha miamala kunaweza kufanya miamala ifuatiliwe.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Uchanganuzi wa Trafiki**

Kwa kufuatilia trafiki ya mtandao, washambuliaji wanaweza kuhusisha miamala au bloku na anwani za IP, na kuhatarisha faragha ya watumiaji. Hili ni kweli hasa ikiwa shirika linaendesha nodi nyingi za Bitcoin, na hivyo kuongeza uwezo wake wa kufuatilia miamala.

## <span class="translation-source-anchor" id="more"></span>Zaidi

Kwa orodha kamili ya mashambulizi dhidi ya faragha na njia za kujilinda, tembelea [Faragha ya Bitcoin kwenye Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Miamala ya Bitcoin Isiyojulikana

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Njia za Kupata Bitcoin Bila Kujulikana

- **Miamala ya Pesa Taslimu**: Kupata bitcoin kwa kutumia pesa taslimu.
- **Njia Mbadala za Pesa Taslimu**: Kununua kadi za zawadi na kuzibadilisha mtandaoni kwa bitcoin.
- **Uchimbaji**: Njia ya faragha zaidi ya kupata bitcoins ni kupitia uchimbaji, hasa unapofanywa peke yako, kwa sababu vikundi vya uchimbaji vinaweza kujua anwani ya IP ya mchimbaji. [Maelezo kuhusu Vikundi vya Uchimbaji](https://en.bitcoin.it/wiki/Pooled_mining)
- **Wizi**: Kinadharia, kuiba bitcoin kunaweza kuwa njia nyingine ya kuipata bila kujulikana, ingawa ni kinyume cha sheria na haipendekezwi.

## <span class="translation-source-anchor" id="mixing-services"></span>Huduma za Kuchanganya

Kwa kutumia huduma ya kuchanganya, mtumiaji anaweza **kutuma bitcoins** na kupokea **bitcoins tofauti badala yake**, jambo linalofanya iwe vigumu kufuatilia mmiliki wa awali. Hata hivyo, hili linahitaji kuiamini huduma hiyo kwamba haitahifadhi kumbukumbu na kwamba itarudisha bitcoins kweli. Njia nyingine za kuchanganya ni pamoja na kasino za Bitcoin.

## CoinJoin

**CoinJoin** huunganisha miamala mingi kutoka kwa watumiaji tofauti na kuifanya muamala mmoja, na hivyo kutatiza kazi ya mtu yeyote anayejaribu kuoanisha pembejeo na matokeo. Licha ya ufanisi wake, miamala yenye ukubwa wa kipekee wa pembejeo na matokeo bado inaweza kufuatiliwa.

Mifano ya miamala ambayo huenda ilitumia CoinJoin ni pamoja na `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` na `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Kwa maelezo zaidi, tembelea [CoinJoin](https://coinjoin.io/en). Kwa kichanganyaji cha mikataba-erevu ya Ethereum kinachotenganisha amana na utoaji wa baadaye, tazama [Tornado Cash](https://tornado.cash).

## PayJoin

Toleo la CoinJoin, **PayJoin** (au P2EP), huficha muamala kati ya pande mbili (kwa mfano, mteja na mfanyabiashara) na kuufanya uonekane kama muamala wa kawaida, bila matokeo yenye thamani sawa yanayotambulisha CoinJoin. Hili hufanya iwe vigumu sana kugundua na huenda ikabatilisha dhana ya umiliki wa pamoja wa pembejeo inayotumiwa na mashirika ya ufuatiliaji wa miamala.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Miamala kama iliyo hapo juu inaweza kuwa PayJoin, ikiboresha faragha huku ikiwa haiwezi kutofautishwa na miamala ya kawaida ya bitcoin.

**Matumizi ya PayJoin yanaweza kuvuruga kwa kiasi kikubwa mbinu za jadi za ufuatiliaji**, na kuifanya kuwa maendeleo yenye matumaini katika jitihada za kulinda faragha ya miamala.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Mbinu Bora za Kulinda Faragha katika Sarafu za Kidijitali

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Mbinu za Kusawazisha Wallet**

Ili kudumisha faragha na usalama, ni muhimu kusawazisha wallet na blockchain. Mbinu mbili zinajitokeza:

- **Node kamili**: Kwa kupakua blockchain yote, node kamili huhakikisha faragha ya kiwango cha juu. Miamala yote iliyowahi kufanywa huhifadhiwa ndani ya kifaa, hivyo kuwafanya washambuliaji washindwe kutambua ni miamala au anwani zipi zinazomvutia mtumiaji.
- **Uchujaji wa bloku upande wa mteja**: Mbinu hii huhusisha kuunda vichujio kwa kila bloku kwenye blockchain, na kuziwezesha wallet kutambua miamala inayohusika bila kufichua mambo mahususi yanayomvutia mtumiaji kwa wachunguzi wa mtandao. Wallet nyepesi hupakua vichujio hivi, na kupakua bloku kamili tu pale anwani za mtumiaji zinapolingana na kichujio.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Kutumia Tor kwa Kutokujulikana**

Kwa kuwa Bitcoin hutumia mtandao wa rika-kwa-rika, inashauriwa kutumia Tor kuficha anwani yako ya IP na kuimarisha faragha unapowasiliana na mtandao.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Kuzuia Kutumia Tena Anwani**

Ili kulinda faragha, ni muhimu kutumia anwani mpya kwa kila muamala. Kutumia tena anwani kunaweza kuhatarisha faragha kwa kuunganisha miamala na huluki ileile. Wallet za kisasa zimeundwa ili kukatisha tamaa matumizi ya anwani tena.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Mikakati ya Kulinda Faragha ya Miamala**

- **Miamala mingi**: Kugawa malipo katika miamala kadhaa kunaweza kuficha kiasi cha muamala na kuzuia mashambulizi yanayolenga faragha.
- **Kuepuka chenji**: Kuchagua miamala isiyohitaji matokeo ya chenji huimarisha faragha kwa kuvuruga mbinu za kugundua chenji.
- **Matokeo mengi ya chenji**: Ikiwa haiwezekani kuepuka chenji, kuunda matokeo mengi ya chenji bado kunaweza kuboresha faragha.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: Nguzo ya Kutokujulikana**

Monero imeundwa ili kutanguliza faragha ya miamala.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: Gas na Miamala**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Kuelewa Gas**

Gas hupima kiwango cha juhudi za kikokotozi kinachohitajika kutekeleza shughuli kwenye Ethereum, na bei yake huonyeshwa kwa **gwei**. Kwa mfano, muamala unaogharimu gwei 2,310,000 (au ETH 0.00231) huhusisha kikomo cha gas na ada ya msingi, pamoja na ada ya kipaumbele inayohamasisha wathibitishaji kuujumuisha. Watumiaji wanaweza kuweka ada ya juu zaidi ili kuhakikisha hawalipi kupita kiasi; kiasi cha ziada hurejeshwa.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Kutekeleza Miamala**

Miamala katika Ethereum huhusisha mtumaji na mpokeaji, ambao wanaweza kuwa anwani za mtumiaji au za mkataba mahiri. Huhitaji ada na lazima ijumuishwe kwenye bloku. Taarifa muhimu katika muamala ni pamoja na mpokeaji, sahihi ya mtumaji, thamani, data ya hiari, kikomo cha gesi na ada. Jambo la muhimu ni kwamba anwani ya mtumaji hubainishwa kutokana na sahihi, hivyo hakuna haja ya kuijumuisha kwenye data ya muamala.<sup>[[4]](#references)</sup>

Mbinu na taratibu hizi ni za msingi kwa yeyote anayetaka kutumia sarafu-fiche huku akipa kipaumbele faragha na usalama.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Upimaji wa Usalama wa Web3 Unaolenga Thamani

- Orodhesha vipengele vyenye thamani (watia saini, oracle, madaraja, mifumo ya kiotomatiki) ili kuelewa ni nani anayeweza kuhamisha fedha na kwa njia gani.
- Linganishia kila kipengele na mbinu husika za MITRE AADAPT ili kufichua njia za kupandisha marupurupu.
- Fanyia mazoezi misururu ya mashambulizi ya mikopo ya papo hapo/oracle/uthibitishaji/ya kuvuka minyororo ili kuthibitisha athari na kurekodi masharti ya awali yanayoweza kutumiwa vibaya.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Kuhujumu Mtiririko wa Uwekaji Sahihi wa Web3

- Kuharibu vipengele vya UI ya pochi katika mnyororo wa ugavi kunaweza kubadilisha data ya EIP-712 kabla tu ya kusainiwa, na hivyo kuvuna sahihi halali kwa ajili ya kuteka mamlaka ya proksi zinazotumia delegatecall (kwa mfano, kubatilisha slot-0 ya Safe masterCopy).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Uondoaji wa Uhitaji wa Akaunti (ERC-4337)

- Hali za kawaida za kushindwa kwa akaunti mahiri ni pamoja na kukwepa udhibiti wa ufikiaji wa `EntryPoint`, sehemu za gesi zisizosainiwa, uthibitishaji unaohifadhi hali, marudio ya ERC-1271, na kumaliza ada kwa kutumia revert baada ya uthibitishaji.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Usalama wa Mikataba Mahiri

- Upimaji wa mabadiliko ili kupata mapengo katika seti za majaribio:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Uadilifu wa Uthibitisho wa ZK / Mgeni wa zkVM

Mthibitishaji anapotumia **zkVM** au mzunguko wa uthibitisho mahususi wa programu kuthibitisha dai, kinachojifunza mfumo wa uthibitishaji ni kwamba **programu ya mgeni ilitekelezwa kama ilivyoandikwa**. Ikiwa programu ya mgeni ina **uondoshaji salama wa mfululizo wa data**, **tabia isiyobainishwa**, au **vikwazo vya kisemantiki vinavyokosekana**, mthibitishaji hasidi anaweza kutoa uthibitisho unaokubaliwa ilhali **vipimo vya umma au kigezo kisichobadilika kilichodaiwa ni cha uongo**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Uondoshaji usio salama wa mfululizo wa data ndani ya programu za wageni wa uthibitisho

- Chukulia baiti za ushahidi wa siri/mzunguko kama **ingizo lisiloaminika kutoka kwa mshambuliaji** , hata kama zimefichwa na uthibitisho.
- Epuka kuziondoa kutoka kwenye mfululizo wa data kwa kutumia vitendaji vya usaidizi visivyokagua, kama vile `rkyv::access_unchecked`, isipokuwa baiti hizo zilithibitishwa awali nje ya mfumo.
- Viashiria vya enum, vielekezi vya uhusiano, urefu na faharasa zilizopakiwa kutoka kwenye data ya mfululizo isiyoaminika lazima zithibitishwe kabla hazijaathiri mtiririko wa udhibiti au ufikiaji wa kumbukumbu.

Mbinu ya ukaguzi wa vitendo:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Ikiwa sehemu kama vile `op.kind` ni enum na mshambuliaji anaweza kuingiza **kiashiria kilicho nje ya masafa**, kila `match` ya chini inayotegemea thamani hiyo inapaswa kuchunguzwa kwa mashaka.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Ukwepaji wa kihesabu cha kuruka / kaunta ya UB

Rust ikibadilisha `match` kubwa kuwa **jedwali la kuruka**, alama batili ya enum inaweza kusababisha **mtiririko wa udhibiti usiofafanuliwa**. Muundo hatari ni:<sup>[[7]](#references)[[9]](#references)</sup>

1. `match` moja husasisha **kaunta/vizuizi muhimu kwa usalama**.
2. `match` ya pili hutekeleza **semantiki halisi za maagizo**.
3. Alama iliyo nje ya masafa huweka faharasa nje ya jedwali la kwanza la kuruka na kuelekeza utekelezaji kwenye msimbo unaohusishwa na la pili.

Matokeo: operesheni bado hutekelezwa, lakini njia ya uhasibu hurukwa. Katika zkVM, hili linaweza kutengeneza uthibitisho unaoripoti vipimo visivyowezekana, kama vile geti chache zaidi, operesheni chache ghali, au rasilimali nyingine zenye kikomo zilizoghushiwa.

Orodha ya ukaguzi:

- Tafuta enum zinazodhibitiwa na mshambuliaji na kusomeshwa kutoka kwenye ingizo la ushahidi/la faragha.
- Kagua kauli za `match` zinazorudiwa kwenye uga uleule wa opcode/aina.
- Chukulia muunganiko wa `unsafe` + usomeshaji usiokaguliwa + ugawaji mkubwa wa opcode kuwa mchanganyiko hatari sana.
- Fanya uhandisi wa kinyume wa bainari iliyotolewa inapohitajika; mpangilio wa jedwali la kuruka unaweza kuwa muhimu zaidi kuliko msimbo chanzo.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Vizuizi vya kisemantiki vinavyokosekana katika wakalimani wanaoweza kugeuzwa/maalum

Usihakiki usalama wa kumbukumbu pekee; hakiki pia **kanuni za kisemantiki** ambazo uthibitisho unapaswa kutekeleza.

Kwa seti za maagizo zinazoweza kugeuzwa/zilizo kama za quantum, hakikisha kwamba operandi zinazopaswa kutofautiana zimewekewa sharti la kutofautiana. Operesheni inayofanana na Toffoli/CCX iliyotekelezwa kama:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

huwa si salama ikiwa programu ya mgeni haitakataa:

```text
op.q_control1 == op.q_control2 == op.q_target
```

Katika hali hiyo, mpito huo hubadilika na kuwa:

```text
q = q ^ (q & q) = 0
```

Hili huunda **primitive ya kuweka upya kwa uhakika**, huvunja dhana za ugeuzikaji na kuwezesha hesabu zisizokusudiwa zinazogharimu kidogo. Katika mifumo ya uthibitisho inayothibitisha matumizi ya rasilimali, hili linaweza kuwawezesha washambuliaji kutimiza ukaguzi wa utendaji huku wakikwepa modeli ya gharama ambayo kihalalishaji kinaamini kuwa inatekelezwa.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Ushauri wa mthibitishaji usio na vizuizi vya kutosha na hesabu za moduli

Thamani zinazopakiwa kutoka kwenye **rundo la ushauri/ushahidi zinadhibitiwa na mthibitishaji**, hata zinapoelezwa kuwa ni vigawo, mabaki, inversi au vidokezo vilivyokokotolewa awali. Uthibitisho huonyesha tu kwamba ushahidi unatimiza vizuizi vilivyotekelezwa; hauonyeshi kwamba hesabu iliyokusudiwa imefanywa ikiwa vizuizi hivyo havijumuishi ukaguzi wa aina, masafa au umbo kanoniki.<sup>[[13]](#references)</sup>

Kwa kipunguza au msaidizi wa ugawaji wa Euclidean, kagua uhusiano kamili wa nambari kamili badala ya kutoa au kuzidisha kwa mwisho pekee. Kila sehemu ya `q` na `r` lazima izuiwe kufikia upana wake uliotangazwa, ujenzi upya `x = q * m + r` lazima utimie katika uwakilishi uliokusudiwa wa nambari kamili, na sharti la kanoniki `0 <= r < m` lazima litekelezwe. Thibitisha thamani **kabla** ya kuipitisha kwa agizo finyu zaidi la `u32`/`u64`; operesheni finyu haithibitishi baadaye kwamba kipengele asilia cha uga au thamani ya sehemu nyingi ilikuwa na aina iliyotarajiwa.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Hitilafu ya `mod_12289` katika Miden inaonyesha muundo wa unyonyaji: kigawo kilikaguliwa kama thamani ya biti 64 yenye sehemu mbili, lakini baki lililotolewa na ushauri lilifikia `u32overflowing_sub` bila uthibitishaji sawa. Mthibitishaji hasidi angeweza kuratibu thamani batili za mgawo na baki ili vizuizi vilivyotekelezwa vya kutoa viendelee kutimizwa huku utaratibu ukirudisha baki lisilo sahihi kihisabati. Kwa kuwa matokeo haya yalitumika katika uthibitishaji wa Falcon, hitilafu ya uthabiti ingeweza kukuzwa na kusababisha sahihi ghushi za uidhinishaji, badala ya kutoa tu matokeo yasiyo sahihi ya hesabu.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Ukaguzi wa VM za kriptografia zenye stack fiche

Lugha za stack huficha operandi, kwa hiyo kwanza inua maagizo hadi kwenye IR ambamo kila thamani inayotumika au kuzalishwa kwenye stack ni usemi wenye asili inayoweza kufuatiliwa. Kisha mchakato wa uchanganuzi wa tahadhari unaweza:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Jenga grafu ya miito na ukadirie athari za stack za ingizo/tokeo za taratibu.
2. Tekeleza maagizo yanayotumika kiishara na inua mtiririko wa udhibiti kuwa usemi wa SSA/uliopangwa.
3. Sambaza ukweli dhahania kama vile `Unknown`, `ProvenU32`, `Bool`, asili ya thamani na uanzishaji wa vigeu vya ndani hadi kufikia nukta isiyobadilika.
4. Weka alama kwa thamani zinazotokana na ushauri ambazo hufikia hesabu za aina maalum au sehemu za matumizi zinazohitaji thamani isiyo sifuri bila kisafishaji katika **kila** njia inayoingia.
5. Linganisha sahihi zilizotangazwa na zilizokadiriwa, na uhakikishe kuwa kila njia ya kutoka huhifadhi thamani za stack zinazomilikiwa na mpigaji.

Chukulia sahihi isiyojulikana au muundo usiotumika kama **pengo la uchanganuzi**, si matokeo safi. Miito inayobadilika, mizunguko isiyo na athari sifuri kwenye stack, na matawi yenye athari tofauti za stack vinaweza kufanya ufuatiliaji sahihi wa nafasi za stack usiwezekane; kitenganishi salama zaidi cha msimbo hukataa au kuweka alama kwenye hali hizi badala ya kutoa msimbo bandia unaoonekana sahihi lakini si sahihi.<sup>[[10]](#references)[[13]](#references)</sup>

Katika miunganisho ya mtiririko wa udhibiti, hifadhi sifa tu inapokuwa kweli kwa kila mtangulizi (kwa mfano, `ProvenU32 join Unknown = Unknown`). Pia tofautisha muunganiko wa nukta isiyobadilika na kufikia kikomo cha marudio: ukadiriaji wa juu tu ulio sahihi na ulioungana unaweza kuhalalisha kuchukulia kutokuwepo kwa tahadhari kama ushahidi kwamba utekelezaji wote unaowakilishwa unatimiza sifa hiyo.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Tumia masharti ya uthibitisho kufichua masharti ya awali yaliyofichika

Kwa seti ndogo za maagizo, geuza taratibu kuwa modeli rasmi ya VM inayoweza kutekelezwa, kisha thibitisha matokeo pamoja na mabadiliko kamili ya stack. Nadharia hiyo inapaswa kujumuisha kusitisha, ingizo zenye aina sahihi, kiambishi awali cha matokeo kinachotarajiwa, na uhifadhi wa stack ya mpigaji ambayo haijaguswa. Kagua kauli ya nadharia kwa umakini sawa na uthibitisho: kiini kinaweza kuthibitisha ushahidi wa dai lililodhoofishwa kimakosa.<sup>[[12]](#references)[[13]](#references)</sup>

Dhana zisizotarajiwa ni matokeo muhimu. Katika ukaguzi wa Miden, uthibitisho wa mzunguko wa kulia wa biti 64 ulihitaji `shift mod 32 != 0`, jambo lililofichua hali ya ukingo inayoshindwa kwa ingizo kubwa wakati shift ilikuwa kigawe cha 32; uthibitisho mwingine uligundua kuwa `wrapping_mul` ya biti 256 ilitupa thamani za stack zinazomilikiwa na mpigaji. Ongeza hali ya ukingo iliyogunduliwa kwenye majaribio, kisha rekebisha utekelezaji au uimarishe kwa makusudi sharti la awali la umma badala ya kukubali kimyakimya dhana hiyo ya ziada.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Mambo ya kujaribu katika mifumo ya ZK

- Fanya fuzzing kwa vichanganuzi vyote vya wageni ukitumia usimbaji wenye hitilafu wa ushahidi/ingizo la faragha.
- Thibitisha masafa ya enum kabla ya kuelekeza maagizo.
- Ongeza ukaguzi wa kisemantiki wa majina bandia ya operandi na aina nyingine za maagizo yasiyo sahihi.
- Fuatilia kila chanzo cha ushauri/shahidi hadi kila sinki ya hesabu yenye aina maalum, na uhakikishe uthibitishaji katika kila njia.<sup>[[11]](#references)[[13]](#references)</sup>
- Jaribu visaidizi vya hesabu kwa viungo visivyo vya kawaida, mabaki yaliyo nje ya masafa, na hesabu za mipaka za uhamishaji biti.<sup>[[12]](#references)[[13]](#references)</sup>
- Thibitisha urefu wa steki na uhifadhi wa thamani zilizo chini ya hoja zilizotangazwa za utaratibu katika kila urejeshaji.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Linganisha vihesabio vilivyoripotiwa/vya umma na utekelezaji huru wa marejeleo.
- Kumbuka kwamba uthibitisho halali bado unaweza kuthibitisha **kauli isiyo sahihi** ikiwa programu ya mgeni ina hitilafu.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Uidhinishaji Unaotegemea Hali

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Unyonyaji wa DeFi/AMM

Ikiwa unatafiti unyonyaji wa vitendo wa DEX na AMM (hooks za Uniswap v4, matumizi mabaya ya uviringishaji/usahihi, ubadilishaji unaovuka kiwango cha juu na kuimarishwa kwa mikopo ya muda mfupi), angalia:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Kwa pool zenye uzani wa vipengee vingi zinazohifadhi akiba ya salio pepe na zinazoweza kuathiriwa wakati `supply == 0`, soma:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Uthibitisho wa hisa - Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Ufunguo wa umma na ufunguo wa faragha umefafanuliwa - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Miamala yenye saini nyingi ni nini? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Miamala | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gesi na ada | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Faragha - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Tumeishinda uthibitisho wa Google wa maarifa sifuri kuhusu uchanganuzi fiche wa quantum](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Kulinda sarafu fiche za mikunjo ya duaradufu dhidi ya udhaifu wa quantum: Makadirio ya rasilimali na hatua za kupunguza hatari (toleo lililorekebishwa)](https://arxiv.org/abs/2603.28846v2)
- [9] [Hifadhi ya uthibitisho wa dhana ya Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Muundo wa decompiler ya MASM](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [Injini ya uchanganuzi tuli ya MASM](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [Muundo wa MASM-to-Lean na uthibitisho wa usahihi](https://github.com/trailofbits/masm-lean)
- [13] [Ukaguzi katika enzi ya AI (inayotosha kwa kiasi)](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
