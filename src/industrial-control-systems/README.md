# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Udukuzi wa Mifumo ya Udhibiti wa Viwandani

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Kuhusu Sehemu Hii

Sehemu hii inatanguliza vipengele, usanifu, itifaki na mbinu za kutathmini usalama wa mifumo ya udhibiti wa viwandani (ICS). ICS ni sehemu ya uga mpana zaidi wa teknolojia ya uendeshaji (OT): mifumo na vifaa vinavyoweza kuratibiwa ambavyo hufuatilia au kusababisha mabadiliko katika michakato ya kimwili. Mifano ya kawaida ni pamoja na mifumo ya udhibiti wa usimamizi na upataji data (SCADA), mifumo ya udhibiti iliyosambazwa (DCS), na vidhibiti vya mantiki vinavyoweza kuratibiwa (PLC).<sup>[[1]](#references)</sup>

Kazi ya usalama katika mazingira haya lazima izingatie mahitaji ambayo hutofautiana na yale ya TEHAMA ya kawaida, yakiwemo usalama wa mchakato, kutegemewa, upatikanaji, uendeshaji unaotabirika, na muda wa matumizi ya vifaa. Udhibiti wa usalama unaweza kuwa sahihi kitaalamu lakini bado usifae ikiwa unatatiza mchakato wa kimwili; kwa hiyo, majaribio na urekebishaji vinapaswa kuratibiwa na mmiliki wa mfumo na wafanyakazi wa uendeshaji.<sup>[[1]](#references)</sup>

Kuvamiwa au kutatizwa kwa bahati mbaya kunaweza kusimamisha uzalishaji, kuharibu vifaa, kuachia nyenzo hatari, kudhuru mazingira, au kusababisha majeraha na vifo. Athari hii inayoweza kutokea katika ulimwengu wa kimwili ndiyo sababu kuelewa mchakato unaodhibitiwa na mipaka yake salama ya uendeshaji lazima kutangulie majaribio tendaji.<sup>[[1]](#references)</sup>

Miundombinu mingi ya OT bado hutumia mifumo ya uendeshaji, programu na itifaki za zamani kwa sababu vifaa vina muda mrefu wa matumizi na mabadiliko huhitaji majaribio ya kiutendaji na kiusalama. Baadhi ya itifaki ziliundwa bila uthibitishaji au usimbaji fiche wa kisasa, na uwekaji wa viraka unaweza kuzuiwa na usaidizi wa muuzaji au vipindi vya matengenezo; tumia ugawaji wa mtandao, udhibiti wa ufikiaji na ufuatiliaji kama njia mbadala pale ambapo uboreshaji wa moja kwa moja hauwezekani.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Vipaumbele vya Tathmini

Anza kwa kuelewa mchakato unaodhibitiwa, mipaka ya mfumo, topolojia ya mtandao, rasilimali, mtiririko wa data, mahusiano ya uaminifu na miunganisho ya nje. Aina zinazofanana za vifaa zinaweza kutekeleza kazi tofauti katika maeneo mbalimbali, kwa hiyo usidhani kwamba usanifu au modeli ya athari ya usakinishaji mmoja inatumika kwa mwingine.<sup>[[1]](#references)</sup>

Pendelea ugunduzi usiotenda na nyaraka zilizopo za uhandisi inapowezekana. Uchanganuzi tendaji au unyonyaji wowote wa udhaifu unapaswa kufuata mpango wa majaribio ulioidhinishwa unaobainisha vikwazo vya usalama, vipindi vya matengenezo, taratibu za kurejesha mfumo na masharti ya kusitisha. Matokeo yanapaswa kutathminiwa kwa kuzingatia athari za usalama wa mtandao na pia athari zinazoweza kutokea kwa mchakato wa kimwili.<sup>[[1]](#references)</sup>

Uelewa huo huo wa usanifu husaidia shughuli za ulinzi kama vile kuorodhesha rasilimali, kugawa mtandao, ufuatiliaji, kukabiliana na matukio na usimamizi wa udhaifu unaozingatia hatari.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Matumizi mabaya ya vidhibiti vya majokofu vya usimamizi

Kidhibiti cha mfumo wa majokofu huratibu vidhibiti vya vibandizi na vya vitengo vya kuonyesha bidhaa, lakini hakivipoezi vitengo hivyo vyenyewe. Kwa hiyo, ufikiaji wa kiolesura chake cha usimamizi unaweza kutoa udhibiti wa vifaa vingi tegemezi kupitia usambazaji wa kawaida wa usanidi. Hii ni tofauti na kubadilisha kidhibiti joto kimoja au kuendesha kibandizi moja kwa moja.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Kuingia kwa msimbo wa matengenezo unaotokana na tarehe

Kwenye vidhibiti vya mfumo vya Danfoss vilivyoathiriwa, njia mbadala ya kuingia ya XML hukubali msimbo unaotokana na tarehe ya kidhibiti badala ya nenosiri la akaunti.<sup>[[2]](#references)[[3]](#references)</sup> Kwenye SM800 na SC255, Synacktiv ilifuatilia sifa za `eds_only` na `quantum_only` kupitia `xml_load_file` na `check_authorize` hadi `check_code_of_day`. Ushauri wake pia unaonyesha kuwa `read_date_time` kwenye `xml.cgi` hufichua tarehe ya kidhibiti bila uthibitishaji.<sup>[[2]](#references)</sup> Claroty ilipata njia inayolingana ya `getauth` kwenye AK-SM 800A, lakini ilificha sifa zinazoanzisha njia hiyo; majina ya sifa za miundo ya zamani hayapaswi kudhaniwa kuwa yanafanya kazi kwenye mfumo huo.<sup>[[3]](#references)</sup>

Synacktiv inaeleza swali la tarehe lisilohitaji uthibitishaji kama ifuatavyo:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Msimbo hauna siri mahususi kwa kifaa: kurejesha algoriti kutoka kwenye [programu dhibiti](../hardware-physical-access/firmware-analysis/) kunaweza kutoa kitambulisho kinachotumika kwa tarehe husika kwa vifaa vyenye utekelezaji uleule ulioathiriwa .<sup>[[2]](#references)[[3]](#references)</sup> Thibitisha modeli na programu dhibiti kwanza. Jibu la tarehe pekee halithibitishi kuwa njia mbadala ya kuingia ipo au kwamba kipindi cha kuingia kimeanzishwa.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Usanidi wa wingi na matumizi mabaya ya hita za kuondoa barafu

Baada ya kupata ufikiaji wa kiutawala, bainisha vidhibiti vya makabati vilivyounganishwa na msimamizi wa mfumo, na kama kipengele chake cha kusambaza usanidi kinaweza kusasisha vyote kwa pamoja. Kwa kawaida, kubadilisha kiwango cha joto kilichowekwa kwenye kabati hulipasha joto hadi karibu na halijoto ya chumba tu. Ili kulipasha joto zaidi ya halijoto ya mazingira, kidhibiti husika ni hita ya umeme ya kuondoa barafu kwenye kivukizo cha kabati: uondoaji wa barafu husimamisha ubaridi na kuwasha hita hiyo hadi kihisi au kipima muda kisimamishe mzunguko. Kubadilisha mbinu ya kuondoa barafu, ratiba, halijoto ya kusitisha na kikomo cha muda kunaweza kufanya hita iendelee kuwaka. Msimamizi anaweza kusambaza mabadiliko hayo kwenye makabati mengi na kuzima kengele zinazohusiana nayo, na hivyo kugeuza uvunjaji mmoja wa mfumo wa usimamizi kuwa mabadiliko ya mchakato katika duka zima.<sup>[[4]](#references)</sup>

Hii ni hatari kwa mchakato halisi wa kimwili, si uthibitisho salama wa dhana kwenye mfumo unaotumika. Pale zinapokuwepo, vidhibiti vya joto kupita kiasi vinaweza kupunguza muda wa hita kufanya kazi, lakini matumizi endelevu bado yanaweza kusababisha muunganisho dhaifu wa umeme uliokuwepo awali kupata joto kupita kiasi. Thibitisha usanidi na athari katika maabara iliyoidhinishwa pekee, au kwa kufuata mpango wa usalama wa mchakato wa mwendeshaji.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Njia za kuingia za itifaki

Sura za majaribio mahususi kwa itifaki ziko kwenye Huduma za Mtandao; chagua itifaki iliyoonekana kwenye kifaa lengwa badala ya kuchukulia muhtasari huu wa tathmini ya OT kuwa mbadala wa ukaguzi wa huduma husika:

- [Ugunduzi wa DDS/RTPS na uigaji wa huduma](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) unahusu mipaka ya uaminifu ya washiriki, mada na lango la huduma katika roboti na mifumo mingine ya wakati halisi.
- [Modbus (aina za TCP na mfululizo)](../network-services-pentesting/pentesting-modbus.md) inahusu misimbo ya vitendaji na ufikiaji wa rejista.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) inahusu huduma ya MMS na trafiki husika ya GOOSE/SV.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) inahusu uorodheshaji wa huduma na sehemu za udhibiti.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) inahusu misimbo ya vitendaji na maana ya udhibiti.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) inahusu utambulisho wa kifaa na uorodheshaji wa CIP.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) inahusu DCP, RT na CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) inahusu huduma ya kubadilishana data za viwandani.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) inashughulikia mitandao ya udhibiti wa otomatiki wa majengo.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [NIST SP 800-82 Rev. 3 - Mwongozo wa Usalama wa Teknolojia ya Uendeshaji (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Kukwepa uthibitishaji katika Danfoss System-Managers SM800 na SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Timu ya Claroty Team82 - Kufungia Kidhibiti, Kuyeyusha Chakula](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Huhitaji taifa lenye nguvu ili kupasha jokofu joto](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
