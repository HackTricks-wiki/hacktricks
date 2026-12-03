# <span class="translation-source-anchor" id="building-a-portable-hid-maxiprox-125-khz-mobile-cloner"></span>Kutengeneza Kifaa cha Kubebeka cha Kunakili Kadi cha HID MaxiProx 125 kHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="goal"></span>Lengo
Badilisha kisomaji cha masafa marefu cha HID MaxiProx 5375 cha 125 kHz kinachotumia umeme wa mains kuwa kifaa cha kunakili beji kinachotumia betri na kinachoweza kutumika popote, ambacho hukusanya kadi za ukaribu kimyakimya wakati wa tathmini za usalama wa kimwili.

Marekebisho yanayoelezwa hapa yanategemea mfululizo wa utafiti wa TrustedSec “Let’s Clone a Cloner – Part 3: Putting It All Together” na yanajumuisha masuala ya kiufundi ya umekanika, umeme na RF ili kifaa cha mwisho kiweze kubebwa kwenye begi na kutumiwa mara moja eneo husika.<sup>[[1]](#references)</sup>

> [!warning]
> Kufanyia kazi vifaa vinavyotumia umeme wa mains na betri za Lithium-ion kunaweza kuwa hatari. Hakikisha miunganisho yote **kabla** ya kuwasha saketi, na uhifadhi antena, nyaya koaksia na ndege za ardhini jinsi zilivyokuwa katika usanifu wa kiwandani ili kuepuka kubadilisha mpangilio wa kisomaji.

## <span class="translation-source-anchor" id="bill-of-materials-bom"></span>Orodha ya Vifaa (BOM)

* Kisomaji cha HID MaxiProx 5375 (au kisomaji chochote cha HID Prox® cha masafa marefu cha 12 V)
* ESP RFID Tool v2.2 (kifaa cha kunasa/kurekodi Wiegand chenye msingi wa ESP32)
* Moduli ya kichochezi cha USB-PD (Power-Delivery) inayoweza kujadiliana kuhusu 12 V @ ≥3 A
* Benki ya betri ya USB-C ya 100 W (hutoa wasifu wa PD wa 12 V)
* Waya wa kuunganisha wa 26 AWG wenye maboksi ya silikoni – nyekundu/nyeupe
* Swichi ya kugeuza ya SPST ya kufungia kwenye paneli (kwa swichi ya kuzima mlio)
* Kinga ya swichi ya NKK AT4072 / kifuniko cha kuzuia kubonyezwa kimakosa
* Chuma cha kutengenezea, utepe wa kunyonya bati na pampu ya kuondoa bati
* Zana za mkono zinazofaa kwa ABS: msumeno wa kukatia, kisu cha matumizi mbalimbali, na mafaili bapa na ya nusu duara
* Vichimba vya 1/16″ (1.5 mm) na 1/8″ (3 mm)
* Mkanda wa pande mbili wa 3 M VHB na vifungo vya Zip-ties

## <span class="translation-source-anchor" id="1-power-sub-system"></span>1. Mfumo Ndogo wa Umeme

1. Ondoa kwa kuyeyusha bati na uondoe ubao mdogo wa kigeuzi cha buck wa kiwandani unaotumika kutoa 5 V kwa PCB ya mantiki.
2. Funga kichochezi cha USB-PD kando ya ESP RFID Tool na elekeza tundu la USB-C la kichochezi hadi nje ya kifuniko.
3. Kichochezi cha PD hujadiliana kupata 12 V kutoka kwa benki ya betri na kupeleka umeme huo moja kwa moja kwa MaxiProx (kisomaji kinahitaji 10–14 V kiasili). Reli ya ziada ya 5 V hutolewa kutoka kwenye ubao wa ESP ili kuwasha vifaa saidizi.
4. Kifurushi cha betri cha 100 W huwekwa kikiwa kimegusa stendi ya ndani ili **kusiwe** na nyaya za umeme zinazopita juu ya antena ya ferrite, hivyo kudumisha utendaji wa RF.

## <span class="translation-source-anchor" id="2-beeper-kill-switch--silent-operation"></span>2. Swichi ya Kuzima Mlio – Uendeshaji Bila Sauti

1. Tafuta pedi mbili za spika kwenye ubao wa mantiki wa MaxiProx.
2. Safisha pedi *zote mbili* kwa utambi wa kuondoa solder, kisha solder tena pedi ya **hasi** pekee.
3. Solder waya za AWG 26 (nyeupe = hasi, nyekundu = chanya) kwenye pedi za buzzer na uzipitishie kwenye nafasi mpya iliyokatwa hadi kwenye swichi ya SPST ya kupachika kwenye paneli.
4. Swichi ikiwa wazi, saketi ya buzzer hukatika na kisomaji hufanya kazi kimya kabisa – bora kwa kunasa beji kisiri.
5. Weka kifuniko cha usalama cha NKK AT4072 chenye spring juu ya swichi ya kugeuza.  Panua tundu kwa uangalifu kwa msumeno wa kupasua / faili hadi kifuniko kibane na kushikilia kwenye kiunzi cha swichi.  Kinga hii huzuia swichi kuwashwa kwa bahati mbaya ndani ya mkoba.

## <span class="translation-source-anchor" id="3-enclosure--mechanical-work"></span>3. Kasha na kazi za kiufundi

• Tumia koleo la kukatia sambamba na uso, kisha kisu na faili, ili *kuondoa* “kibonge” cha ndani cha ABS na kufanya betri kubwa ya USB-C ikae sawasawa kwenye nguzo ya kuiegemeza.
• Chonga mifereji miwili sambamba kwenye ukuta wa kasha kwa kebo ya USB-C; hii huifunga betri mahali pake na kuondoa kusogea/kutetemeka.
• Tengeneza tundu la mstatili kwa kitufe cha **kuwasha** betri:
  1. Bandika kiolezo cha karatasi juu ya eneo hilo.
  2. Toboa mashimo ya kuanzia ya 1/16″ kwenye pembe zote nne.
  3. Panua kwa kutumia biti ya 1/8″.
  4. Unganisha mashimo kwa msumeno wa kupasua; malizia kingo kwa faili.  
  ✱  Kifaa cha Dremel kinachozunguka *hakikutumika* – biti inayozunguka kwa kasi huyeyusha ABS nene na kuacha ukingo usiopendeza.

## <span class="translation-source-anchor" id="4-final-assembly"></span>4. Kukusanya mwisho

1. Rudisha ubao wa mantiki wa MaxiProx na solder tena waya mfupi wa SMA kwenye pedi ya ardhi ya PCB ya kisomaji.
2. Pachika ESP RFID Tool na kichochezi cha USB-PD kwa kutumia tepu ya 3M VHB.
3. Funga nyaya zote kwa vifungio vya plastiki, huku nyaya za umeme zikiwa **mbali** na kitanzi cha antena.
4. Kaza skrubu za kasha hadi betri ibanwe kidogo; msuguano wa ndani huzuia kifurushi cha betri kusogea wakati kifaa kinaporudi nyuma baada ya kila usomaji wa kadi.

## <span class="translation-source-anchor" id="5-range--shielding-tests"></span>5. Majaribio ya umbali na kinga

* Kwa kutumia kadi ya majaribio ya **Pupa** ya 125 kHz, kifaa cha kubebeka cha kunakili kilisoma kwa uthabiti umbali wa **≈ 8 cm** hewani – sawa kabisa na kilipokuwa kikitumia umeme wa mains.<sup>[[1]](#references)</sup>
* Kuweka kisomaji ndani ya kisanduku cha chuma chenye kuta nyembamba (kuiga dawati la ukumbi wa benki) kulipunguza umbali hadi ≤ 2 cm, na kuthibitisha kuwa makasha makubwa ya chuma hufanya kazi kama kinga madhubuti dhidi ya RF.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="usage-workflow"></span>Mtiririko wa matumizi

1. Chaji betri ya USB-C, iunganishe, kisha washa swichi kuu ya umeme.
2. (Si lazima) Fungua kinga ya buzzer na uwashe mrejesho wa sauti unapojaribu kwenye benchi; ifunge kabla ya kuitumia kisiri uwandani.
3. Pita karibu na mwenye beji lengwa – MaxiProx itatia nguvu kwenye kadi na ESP RFID Tool itanasa mtiririko wa Wiegand.
4. Hamisha taarifa za uthibitishaji zilizonaswa kupitia Wi-Fi au USB-UART na uzirudie/uzinakili inapohitajika.

## <span class="translation-source-anchor" id="troubleshooting"></span>Utatuzi wa matatizo

| Dalili | Sababu inayowezekana | Suluhisho |
|---------|--------------|------|
| Kisomaji hujiwasha upya kadi inapowasilishwa | Kichochezi cha PD kilikubaliana na 9 V badala ya 12 V | Thibitisha mipangilio ya swichi za kichochezi / jaribu kebo ya USB-C yenye uwezo mkubwa zaidi wa nishati |
| Hakuna umbali wa kusoma | Betri au nyaya zimewekwa *juu* ya antena | Elekeza upya nyaya na uache nafasi ya sentimita 2 kuzunguka kitanzi cha feriti |
| Kipiga-bipu bado kinatoa mlio mfupi | Swichi imeunganishwa kwenye waya chanya badala ya hasi | Hamisha swichi ya kuzima ili ikate njia ya spika ya **hasi** |

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Tunajifunzaje Kutengeneza Nakala ya Kifaa cha Kunakili? – Sehemu ya 3 (TrustedSec)](https://trustedsec.com/blog/lets-clone-a-cloner-part-3-putting-it-all-together)

{{#include ../../banners/hacktricks-training.md}}