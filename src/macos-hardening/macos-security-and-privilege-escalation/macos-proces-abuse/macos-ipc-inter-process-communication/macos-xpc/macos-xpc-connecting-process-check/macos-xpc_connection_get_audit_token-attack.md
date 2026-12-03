# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Shambulio la macOS xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**Kwa maelezo zaidi, angalia chapisho asilia:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Huu ni muhtasari:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Maelezo ya msingi kuhusu Mach Messages

Ikiwa hujui Mach Messages ni nini, anza kwa kuangalia ukurasa huu:


{{#ref}}
../../
{{#endref}}

Kwa sasa, kumbuka kwamba ([ufafanuzi kutoka hapa](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Ujumbe wa Mach hutumwa kupitia _mlango wa mach_, ambao ni njia ya mawasiliano ya **mpokeaji mmoja na watumaji wengi** iliyojengwa ndani ya kerneli ya mach. **Michakato mingi inaweza kutuma ujumbe** kwenye mlango wa mach, lakini wakati wowote **mchakato mmoja tu unaweza kuusoma**. Kama vile vifafanuzi vya faili na soketi, milango ya mach hutengwa na kusimamiwa na kerneli, na michakato huona nambari kamili tu, ambayo inaweza kuitumia kuonyesha kwa kerneli ni milango ipi ya mach inayotaka kutumia.

## <span class="translation-source-anchor" id="xpc-connection"></span>Muunganisho wa XPC

Ikiwa hujui jinsi muunganisho wa XPC unavyoanzishwa, angalia:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Muhtasari wa udhaifu

Jambo la muhimu kwako kujua ni kwamba **dhahania ya XPC ni muunganisho wa mmoja-kwa-mmoja**, lakini imejengwa juu ya teknolojia ambayo **inaweza kuwa na watumaji wengi, kwa hiyo:**

- Milango ya Mach ina mpokeaji mmoja na **watumaji wengi**.
- Tokeni ya ukaguzi ya muunganisho wa XPC ni tokeni ya ukaguzi **iliyonakiliwa kutoka kwenye ujumbe uliopokewa hivi karibuni zaidi**.
- Kupata **tokeni ya ukaguzi** ya muunganisho wa XPC ni muhimu kwa **ukaguzi mwingi wa usalama**.<sup>[[1]](#references)</sup>

Ingawa hali iliyotangulia inaonekana kutia matumaini, kuna baadhi ya hali ambazo hazitasababisha matatizo ([kutoka hapa](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Tokeni za ukaguzi hutumiwa mara nyingi katika ukaguzi wa uidhinishaji ili kuamua kama muunganisho ukubaliwe. Kwa kuwa hili hufanyika kwa kutumia ujumbe unaotumwa kwenye mlango wa huduma, **bado hakuna muunganisho ulioanzishwa**. Ujumbe zaidi kwenye mlango huu utashughulikiwa tu kama maombi ya ziada ya muunganisho. Kwa hiyo, **ukaguzi unaofanywa kabla ya kukubali muunganisho hauko katika hatari** (hii pia inamaanisha kuwa tokeni ya ukaguzi iko salama ndani ya `-listener:shouldAcceptNewConnection:`). Kwa hiyo **tunatafuta miunganisho ya XPC inayothibitisha vitendo maalum**.
- Vidhibiti matukio vya XPC hushughulikiwa kwa mfuatano. Hii inamaanisha kuwa kidhibiti tukio cha ujumbe mmoja lazima kikamilike kabla ya kuitwa kwa ujumbe unaofuata, hata kwenye foleni za usambazaji zinazotumia ulinganifu. Kwa hiyo, ndani ya **kidhibiti tukio cha XPC, tokeni ya ukaguzi haiwezi kubadilishwa** na ujumbe mwingine wa kawaida (usio wa kujibu!).<sup>[[1]](#references)</sup>

Njia mbili tofauti ambazo hili linaweza kutumiwa vibaya:

1. Variant1:
   - **Mshambulizi** **huunganisha** kwenye huduma **A** na huduma **B**
     - Huduma **B** inaweza kuita **utendaji wenye mapendeleo** katika huduma A ambao mtumiaji hawezi
   - Huduma **A** huita **`xpc_connection_get_audit_token`** huku _**ikiwa**_ si ndani ya **kidhibiti tukio** cha muunganisho katika **`dispatch_async`**.
     - Kwa hiyo, ujumbe **tofauti** unaweza **kubatilisha Tokeni ya Ukaguzi** kwa sababu unatolewa bila kusawazishwa nje ya kidhibiti tukio.
   - Unyonyaji huu hupitisha **haki ya SEND ya huduma A kwa huduma B**.
     - Kwa hiyo, huduma **B** ndiyo itakayokuwa **ikituma** **ujumbe** kwa huduma **A**.
   - **Unyonyaji** hujaribu **kuita** **kitendo chenye mapendeleo.** Katika huduma ya RC **A** **hukagua** uidhinishaji wa **kitendo** hiki huku **huduma B ikiwa imebatilisha tokeni ya ukaguzi** (na kuipa unyonyaji uwezo wa kuita kitendo chenye mapendeleo).
2. Toleo la 2:
   - Huduma **B** inaweza kuita **utendaji wenye mapendeleo** katika huduma A ambao mtumiaji hawezi
   - Unyonyaji huu huunganisha na **huduma A** , ambayo **hutuma** ujumbe kwa unyonyaji unaotarajia **jibu** kwenye **bandari** maalum ya **replay**.
   - Unyonyaji huu huitumia **huduma** B ujumbe unaopitisha **bandari hiyo ya majibu**.
   - Huduma **B inapojibu**, hu**tuma ujumbe kwa huduma A**, **wakati** **unyonyaji** unatuma **ujumbe mwingine kwa huduma A** ukijaribu **kufikia utendaji wenye mapendeleo** na kutarajia kwamba jibu kutoka huduma B litabatilisha Tokeni ya Ukaguzi katika wakati mwafaka (Hali ya Mashindano).

## Toleo la 1: kuita xpc_connection_get_audit_token nje ya kidhibiti tukio <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Huduma mbili za mach **`A`** na **`B`** ambazo tunaweza kuunganisha nazo zote mbili (kutegemea wasifu wa sandbox na ukaguzi wa uidhinishaji kabla ya kukubali muunganisho).
- _**A**_ lazima iwe na **ukaguzi wa uidhinishaji** kwa kitendo maalum ambacho **`B`** inaweza kupitisha (lakini programu yetu haiwezi).
  - Kwa mfano, ikiwa B ina **haki za entitlements** fulani au inaendeshwa kama **root**, inaweza kuruhusiwa kuiomba A itekeleze kitendo chenye mapendeleo.
- Kwa ukaguzi huu wa uidhinishaji, **`A`** hupata tokeni ya ukaguzi bila kusawazishwa, kwa mfano kwa kuita `xpc_connection_get_audit_token` kutoka **`dispatch_async`**.

> [!CAUTION]
> Katika hali hii, mshambulizi anaweza kusababisha **Hali ya Mashindano** na kuunda **unyonyaji** unao**iomba A itekeleze kitendo** mara kadhaa huku **akiifanya B itume ujumbe kwa `A`**. RC **inapofanikiwa**, **tokeni ya ukaguzi** ya **B** itanakiliwa kwenye kumbukumbu **wakati** ombi la **unyonyaji** wetu **linashughulikiwa** na A, na kuupa **ufikiaji wa kitendo chenye mapendeleo ambacho B pekee ingeweza kuomba**.

Hili lilitokea kwa **`A`** ikiwa `smd` na **`B`** ikiwa `diagnosticd`. Kazi ya [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) kutoka smb inaweza kutumika kusakinisha zana mpya ya usaidizi yenye mamlaka ya juu (kama **root**). Ikiwa **mchakato unaoendeshwa kama root utawasiliana na** **smd**, hakuna ukaguzi mwingine utakaofanywa.

Kwa hiyo, huduma **B** ni **`diagnosticd`** kwa sababu inaendeshwa kama **root** na inaweza kutumika **kufuatilia** mchakato, kwa hiyo ufuatiliaji unapoanza, **itatuma ujumbe mwingi kwa sekunde.**

Ili kutekeleza shambulio:

1. Anzisha **muunganisho** kwenye huduma inayoitwa `smd` kwa kutumia itifaki sanifu ya XPC.
2. Anzisha **muunganisho** wa pili kwa `diagnosticd`. Kinyume na utaratibu wa kawaida, badala ya kuunda na kutuma milango miwili mipya ya mach, haki ya kutuma ya mlango wa mteja inabadilishwa na nakala ya **haki ya kutuma** inayohusishwa na muunganisho wa `smd`.
3. Kwa matokeo hayo, ujumbe wa XPC unaweza kuelekezwa kwa `diagnosticd`, lakini majibu kutoka `diagnosticd` yanaelekezwa upya kwa `smd`. Kwa `smd`, inaonekana kana kwamba ujumbe kutoka kwa mtumiaji na `diagnosticd` unatoka kwenye muunganisho uleule.

![Picha inayoonyesha mchakato wa kutumia hitilafu](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Hatua inayofuata ni kuiagiza `diagnosticd` ianze kufuatilia mchakato uliochaguliwa (huenda wa mtumiaji mwenyewe). Wakati huohuo, mafuriko ya ujumbe wa kawaida wa 1004 yanatumwa kwa `smd`. Lengo hapa ni kusakinisha zana yenye mamlaka ya juu.
5. Kitendo hiki husababisha hali ya mashindano ndani ya chaguo la kukokotoa `handle_bless`. Muda ni muhimu: mwito wa chaguo la kukokotoa `xpc_connection_get_pid` lazima urudishe PID ya mchakato wa mtumiaji (kwa kuwa zana yenye mamlaka ya juu iko ndani ya kifurushi cha programu cha mtumiaji). Hata hivyo, chaguo la kukokotoa `xpc_connection_get_audit_token`, hasa ndani ya utaratibu mdogo wa `connection_is_authorized`, lazima lirejelee tokeni ya ukaguzi ya `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Toleo la 2: uelekezaji wa majibu

Katika mazingira ya XPC (Mawasiliano kati ya Michakato), ingawa vidhibiti vya matukio havitekelezwi kwa wakati mmoja, ushughulikiaji wa ujumbe wa majibu una tabia ya kipekee. Hasa, kuna mbinu mbili tofauti za kutuma ujumbe unaotarajia jibu:

1. **`xpc_connection_send_message_with_reply`**: Hapa, ujumbe wa XPC hupokelewa na kuchakatwa kwenye foleni maalum.
2. **`xpc_connection_send_message_with_reply_sync`**: Kinyume chake, katika mbinu hii, ujumbe wa XPC hupokelewa na kuchakatwa kwenye foleni ya usambazaji iliyo sasa.

Tofauti hii ni muhimu kwa sababu inaruhusu uwezekano wa **pakiti za majibu kuchanganuliwa kwa wakati mmoja na utekelezaji wa kidhibiti tukio cha XPC**. Jambo la kuzingatia ni kwamba ingawa `_xpc_connection_set_creds` hutumia kufunga ili kulinda dhidi ya kufutwa kwa sehemu kwa tokeni ya ukaguzi, haipanui ulinzi huo kwa kitu kizima cha muunganisho. Kwa hiyo, hali hii husababisha udhaifu ambapo tokeni ya ukaguzi inaweza kubadilishwa katika muda kati ya kuchanganua pakiti na kutekeleza kidhibiti chake cha tukio.

Ili kutumia udhaifu huu, usanidi ufuatao unahitajika:

- Huduma mbili za mach, zinazoitwa **`A`** na **`B`**, ambazo zote zinaweza kuanzisha muunganisho.
- Huduma **`A`** inapaswa kujumuisha ukaguzi wa uidhinishaji kwa kitendo maalum ambacho **`B`** pekee inaweza kutekeleza (programu ya mtumiaji haiwezi).
- Huduma **`A`** inapaswa kutuma ujumbe unaotarajia jibu.
- Mtumiaji anaweza kutuma ujumbe kwa **`B`** ambao utaujibu.

Mchakato wa kutumia udhaifu huu unahusisha hatua zifuatazo:

1. Subiri huduma **`A`** itume ujumbe unaohitaji jibu.
2. Badala ya kumjibu moja kwa moja **`A`**, lango la majibu hutekwa na kutumiwa kutuma ujumbe kwa huduma **`B`**.
3. Kisha, ujumbe unaohusisha kitendo kilichokatazwa hutumwa, huku ikitarajiwa kuwa utachakatwa kwa wakati mmoja na jibu kutoka kwa **`B`**.<sup>[[1]](#references)</sup>

Hapa chini kuna kielelezo cha kuona cha hali ya shambulio iliyoelezwa:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Matatizo ya Ugunduzi

- **Ugumu wa Kutafuta Matukio**: Kutafuta matukio ya matumizi ya `xpc_connection_get_audit_token` kulikuwa kugumu, kwa uchanganuzi tuli na wa wakati wa utekelezaji.
- **Mbinu**: Frida ilitumika kunasa utendaji wa `xpc_connection_get_audit_token`, huku ikichuja miito isiyotoka kwa vidhibiti matukio. Hata hivyo, mbinu hii ilikuwa na ukomo wa mchakato uliokuwa umenaswa na ilihitaji matumizi amilifu.
- **Zana za Uchanganuzi**: Zana kama IDA/Ghidra zilitumika kuchunguza huduma za mach zinazoweza kufikiwa, lakini mchakato huo ulichukua muda na ulitatizwa na miito iliyohusisha akiba ya pamoja ya dyld.
- **Vikwazo vya Uandishi wa Hati**: Majaribio ya kuandika hati za kuchanganua miito ya `xpc_connection_get_audit_token` kutoka kwenye vizuizi vya `dispatch_async` yalikwamishwa na ugumu wa kuchanganua vizuizi na mwingiliano na akiba ya pamoja ya dyld.<sup>[[1]](#references)</sup>

## Marekebisho <a href="#the-fix" id="the-fix"></a>

- **Masuala Yaliyoripotiwa**: Ripoti iliwasilishwa kwa Apple ikieleza masuala ya jumla na mahususi yaliyopatikana ndani ya `smd`.
- **Jibu la Apple**: Apple ilishughulikia suala hilo katika `smd` kwa kubadilisha `xpc_connection_get_audit_token` na `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Asili ya Marekebisho**: Kazi ya `xpc_dictionary_get_audit_token` inachukuliwa kuwa salama kwa kuwa hupata tokeni ya ukaguzi moja kwa moja kutoka kwenye ujumbe wa mach unaohusishwa na ujumbe wa XPC uliopokelewa. Hata hivyo, si sehemu ya API ya umma, kama ilivyo kwa `xpc_connection_get_audit_token`.
- **Kukosekana kwa Marekebisho Mapana Zaidi**: Bado haijulikani kwa nini Apple haikutekeleza marekebisho ya kina zaidi, kama vile kutupa ujumbe usiolingana na tokeni ya ukaguzi iliyohifadhiwa ya muunganisho. Uwezekano wa tokeni za ukaguzi kubadilika kihalali katika hali fulani (kwa mfano, matumizi ya `setuid`) unaweza kuwa sababu.
- **Hali ya Sasa**: Suala hili bado lipo katika iOS 17 na macOS 14, na hivyo kuwapa changamoto wale wanaotaka kulitambua na kulielewa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Kutafuta njia za msimbo zilizo hatarini katika vitendo (2024–2025)

Unapokagua huduma za XPC ili kubaini aina hii ya hitilafu, lenga uidhinishaji unaofanywa nje ya kidhibiti tukio cha ujumbe au kwa wakati mmoja na uchakataji wa majibu.

Vidokezo vya uchunguzi tuli:
- Tafuta miito ya `xpc_connection_get_audit_token` inayoweza kufikiwa kutoka kwenye vizuizi vilivyowekwa kwenye foleni kupitia `dispatch_async`/`dispatch_after` au foleni nyingine za kazi zinazoendeshwa nje ya kidhibiti ujumbe.
- Tafuta visaidizi vya uidhinishaji vinavyochanganya hali ya kila muunganisho na hali ya kila ujumbe (kwa mfano, kupata PID kutoka kwa `xpc_connection_get_pid` lakini tokeni ya ukaguzi kutoka kwa `xpc_connection_get_audit_token`).
- Katika msimbo wa NSXPC, hakikisha kwamba ukaguzi unafanywa katika `-listener:shouldAcceptNewConnection:` au, kwa ukaguzi wa kila ujumbe, kwamba utekelezaji unatumia tokeni ya ukaguzi ya kila ujumbe (kwa mfano, kamusi ya ujumbe kupitia `xpc_dictionary_get_audit_token` katika msimbo wa kiwango cha chini).

Vidokezo vya uchunguzi unaobadilika:
- Hook `xpc_connection_get_audit_token` na uweke alama kwa miito ambayo steki ya mtumiaji haitajumuisha njia ya uwasilishaji wa tukio (kwa mfano, `_xpc_connection_mach_event`). Mfano wa hook ya Frida:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- Kwenye macOS, kuweka instrumentation kwenye jozi zilizolindwa/za Apple kunaweza kuhitaji SIP izimwe au utumie mazingira ya usanidi; pendelea kujaribu miundo yako mwenyewe au huduma za userland.
- Kwa mbio za mashindano za uelekezaji wa majibu (Lahaja ya 2), fuatilia uchanganuzi wa wakati mmoja wa pakiti za majibu kwa kubadilisha muda wa `xpc_connection_send_message_with_reply` dhidi ya maombi ya kawaida, kisha uangalie kama tokeni halisi ya ukaguzi inayotumika wakati wa uidhinishaji inaweza kuathiriwa.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Vijenzi vya unyonyaji utakavyohitaji huenda vikawa hivi

- Usanidi wa watumaji wengi (Lahaja ya 1): unda miunganisho kwa A na B; nakili haki ya kutuma ya mlango wa mteja wa A na uitumie kama mlango wa mteja wa B ili majibu ya B yawasilishwe kwa A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Utekaji wa jibu (Lahaja ya 2): nasa haki ya kutuma mara moja kutoka kwa ombi linalosubiri la A (mlango wa jibu), kisha tuma ujumbe ulioundwa kwa B ukitumia mlango huo wa jibu ili jibu la B liwasili kwa A huku ombi lako lenye upendeleo likichanganuliwa.

Haya yanahitaji uundaji wa ujumbe wa mach wa kiwango cha chini kwa miundo ya bootstrap ya XPC na ujumbe; kagua kurasa za utangulizi wa mach/XPC katika sehemu hii ili kuona mpangilio kamili wa pakiti na bendera.

## <span class="translation-source-anchor" id="useful-tooling"></span>Zana muhimu

- Kunasa/kukagua XPC wakati wa utekelezaji: gxpc (zana huria ya kunasa XPC) inaweza kusaidia kuorodhesha miunganisho na kuona trafiki ili kuthibitisha usanidi wa watumaji wengi na muda. Mfano: `gxpc -p <PID> --whitelist <service-name>`.
- Uingiliaji wa kawaida wa dyld kwa libxpc: ingilia `xpc_connection_send_message*` na `xpc_connection_get_audit_token` ili kurekodi maeneo ya miito na steki wakati wa majaribio ya kisanduku cheusi.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Sector 7 – Msizungumze Wote kwa Wakati Mmoja!Kupandisha Haki za Ufikiaji kwenye macOS kwa Kughushi Tokeni ya Ukaguzi](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Kuhusu maudhui ya usalama ya macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

