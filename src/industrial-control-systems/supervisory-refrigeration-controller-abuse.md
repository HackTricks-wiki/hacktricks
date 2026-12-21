# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Matumizi Mabaya ya Kidhibiti Kikuu cha Majokofu

{{#include ../banners/hacktricks-training.md}}

Kwa masharti ya awali ya usalama wa mchakato wa OT kabla ya tathmini hai, angalia [Tathmini ya OT/ICS na Usalama](README.md#assessment-priorities).

Kidhibiti cha mfumo wa majokofu huratibu vidhibiti vya vibandizi na vya vitengo vya kuonyesha bidhaa, lakini hakivipoezi vitengo hivyo vyenyewe. Kwa hiyo, ufikiaji wa kiolesura chake cha usimamizi unaweza kutoa udhibiti wa vifaa vingi tegemezi kupitia usambazaji wa kawaida wa usanidi. Hili ni tofauti na kubadilisha kidhibiti kimoja cha halijoto au kuendesha kompresor moja kwa moja.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Kuingia kwa msimbo wa matengenezo unaotokana na tarehe

Kwenye vidhibiti vikuu vya mfumo vya Danfoss vilivyoathiriwa, njia mbadala ya kuingia ya XML inakubali msimbo unaotokana na tarehe ya kidhibiti badala ya nenosiri la akaunti.<sup>[[1]](#references)[[2]](#references)</sup> Kwenye SM800 na SC255, Synacktiv ilifuatilia sifa za `eds_only` na `quantum_only` kupitia `xml_load_file` na `check_authorize` hadi `check_code_of_day`. Pia, ushauri wake unaonyesha kwamba `read_date_time` kwenye `xml.cgi` hufichua tarehe ya kidhibiti bila uthibitishaji.<sup>[[1]](#references)</sup> Claroty ilipata njia inayolingana ya `getauth` kwenye AK-SM 800A, lakini ilificha sifa zinazoiwezesha; majina ya sifa ya miundo ya zamani hayapaswi kudhaniwa kuwa yatafanya kazi kwenye jukwaa hilo.<sup>[[2]](#references)</sup>

Synacktiv inaeleza ombi la tarehe lisilohitaji uthibitishaji kama ifuatavyo:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Msimbo huu hauna siri mahususi ya kifaa: kurejesha algoriti kutoka kwenye [programu dhibiti](../hardware-physical-access/firmware-analysis/) kunaweza kutoa kitambulisho kinachotumika kwa tarehe husika kwa vifaa vyenye utekelezaji uleule ulioathiriwa .<sup>[[1]](#references)[[2]](#references)</sup> Thibitisha kwanza modeli na programu dhibiti. Jibu la tarehe pekee halithibitishi kuwa njia mbadala ya kuingia ipo au kwamba kipindi cha kuingia kimeanzishwa.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Usanidi wa wingi na matumizi mabaya ya hita za kuondoa barafu

Baada ya kupata ufikiaji wa kiutawala, bainisha vidhibiti vya makabati vilivyounganishwa na msimamizi wa mfumo, na kama kipengele chake cha kusambaza usanidi kinaweza kusasisha vyote kwa pamoja. Kwa kawaida, kubadilisha kiwango cha joto kilichowekwa kwenye kabati hulipasha joto hadi karibu na halijoto ya chumba tu. Ili kulipasha joto zaidi ya halijoto ya mazingira, kidhibiti husika ni hita ya umeme ya kuondoa barafu kwenye kivukizo cha kabati: uondoaji wa barafu husimamisha ubaridi na kuwasha hita hiyo hadi kihisi au kipima muda kisimamishe mzunguko. Kubadilisha mbinu ya kuondoa barafu, ratiba, halijoto ya kusitisha na kikomo cha muda kunaweza kufanya hita iendelee kuwaka. Kidhibiti kinaweza kusambaza mabadiliko hayo kwenye makabati mengi ya kuhifadhi bidhaa na kuzima kengele zinazohusiana nayo, na hivyo kugeuza udukuzi mmoja wa mfumo mkuu kuwa mabadiliko ya mchakato katika duka zima.<sup>[[3]](#references)</sup>

Hii ni hatari kwa mchakato halisi wa kimwili, si uthibitisho salama wa dhana kwenye mfumo unaotumika. Pale zinapokuwepo, vidhibiti vya joto kupita kiasi vinaweza kupunguza muda wa hita kufanya kazi, lakini matumizi endelevu bado yanaweza kusababisha muunganisho dhaifu wa umeme uliokuwepo awali kupata joto kupita kiasi. Thibitisha usanidi na athari katika maabara iliyoidhinishwa tu au kwa kufuata mpango wa usalama wa mchakato wa mwendeshaji.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Synacktiv - Njia ya kukwepa uthibitishaji katika Danfoss System-Managers SM800 na SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Ganda Kidhibiti, Yeyusha Chakula](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Huhitaji taifa lenye nguvu za kijasusi ili kupasha friji joto](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
