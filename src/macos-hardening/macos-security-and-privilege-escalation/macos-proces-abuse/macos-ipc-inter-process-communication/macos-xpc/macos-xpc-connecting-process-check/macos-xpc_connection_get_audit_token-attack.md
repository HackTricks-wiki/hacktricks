# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS xpc_connection_get_audit_token-aanval

{{#include ../../../../../../banners/hacktricks-training.md}}

**Raadpleeg die oorspronklike plasing vir verdere inligting:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Hier volg ’n opsomming:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="basiese-inligting-oor-mach-messages"></span><span class="translation-source-anchor" id="mach-messages-basic-info"></span>Basiese inligting oor Mach-boodskappe

As jy nie weet wat Mach-boodskappe is nie, begin deur hierdie bladsy te lees:


{{#ref}}
../../
{{#endref}}

Onthou vir eers dat ([definisie van hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Mach-boodskappe word oor ’n _mach-poort_ gestuur, wat ’n **kommunikasiekanaal met ’n enkele ontvanger en verskeie senders** is wat in die mach-kern ingebou is. **Verskeie prosesse kan boodskappe stuur** na ’n mach-poort, maar op enige gegewe tydstip **kan slegs ’n enkele proses daaruit lees**. Net soos lêerbeskrywers en sokke word mach-poorte deur die kern toegewys en bestuur, en prosesse sien slegs ’n heelgetal waarmee hulle vir die kern kan aandui watter van hul mach-poorte hulle wil gebruik.

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC-verbinding

As jy nie weet hoe ’n XPC-verbinding tot stand gebring word nie, kyk hier:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Opsomming van die kwesbaarheid

Wat belangrik is om te weet, is dat **XPC se abstraksie ’n een-tot-een-verbinding is**, maar dat dit gebou is op ’n tegnologie wat **verskeie senders kan hê, dus:**

- Mach-poorte het ’n enkele ontvanger en **verskeie senders**.
- ’n XPC-verbinding se ouditbewys word **uit die mees onlangs ontvangde boodskap gekopieer**.
- Die verkryging van ’n XPC-verbinding se **ouditbewys** is van kritieke belang vir baie **sekuriteitskontroles**.<sup>[[1]](#references)</sup>

Al klink die voorafgaande situasie belowend, is daar scenario’s waarin dit nie probleme sal veroorsaak nie ([van hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Ouditbewyse word dikwels vir ’n magtigingskontrole gebruik om te besluit of ’n verbinding aanvaar moet word. Omdat dit deur middel van ’n boodskap aan die dienspoort gebeur, is daar **nog geen verbinding tot stand gebring nie**. Verdere boodskappe op hierdie poort sal bloot as bykomende verbindingsversoeke hanteer word. Enige **kontroles voordat ’n verbinding aanvaar word, is dus nie kwesbaar nie** (dit beteken ook dat die ouditbewys binne `-listener:shouldAcceptNewConnection:` veilig is). Ons **soek dus na XPC-verbindings wat spesifieke aksies verifieer**.
- XPC-gebeurtenishanteerders word sinchronies hanteer. Dit beteken dat die gebeurtenishanteerder vir een boodskap voltooi moet wees voordat dit vir die volgende een aangeroep word, selfs op gelyklopende dispatch-toue. Binne ’n **XPC-gebeurtenishanteerder kan die ouditbewys dus nie deur ander gewone (nie-antwoord- nie!) boodskappe oorskryf word nie**.<sup>[[1]](#references)</sup>

Twee verskillende maniere waarop dit moontlik uitgebuit kan word:

1. Variant 1:
   - Die **exploit** **koppel** aan diens **A** en diens **B**
     - Diens **B** kan ’n **bevoorregte funksie** in diens A aanroep wat die gebruiker nie kan nie
   - Diens **A** roep **`xpc_connection_get_audit_token`** aan terwyl dit _**nie**_ binne die **gebeurtenishanteerder** vir ’n verbinding in ’n **`dispatch_async`** is nie.
     - ’n **Ander** boodskap kan dus **die ouditbewys oorskryf** omdat dit asinchronies buite die gebeurtenishanteerder verwerk word.
   - Die exploit gee aan **diens B die SEND-reg tot diens A**.
     - **B** sal dus in werklikheid die **boodskappe** na diens **A** **stuur**.
   - Die **exploit** probeer om die **bevoorregte aksie aan te roep.** Tydens ’n race condition **kontroleer** diens **A** die magtiging vir hierdie **aksie** terwyl **diens B die ouditbewys oorskryf het** (wat die exploit toegang gee om die bevoorregte aksie aan te roep).
2. Variant 2:
   - Diens **B** kan ’n **bevoorregte funksie** in diens A aanroep wat die gebruiker nie kan nie
   - Die exploit koppel aan **diens A**, wat ’n **boodskap** aan die exploit **stuur en ’n antwoord verwag** op ’n spesifieke **antwoordpoort**.
   - Die exploit stuur aan **diens** B ’n boodskap wat **daardie antwoordpoort** oordra.
   - Wanneer diens **B antwoord**, **stuur dit die boodskap na diens A**, **terwyl** die **exploit** ’n ander **boodskap na diens A** stuur om **’n bevoorregte funksie te bereik**, in die verwagting dat die antwoord van diens B die ouditbewys op presies die regte oomblik sal oorskryf (race condition).

## Variant 1: aanroep van xpc_connection_get_audit_token buite ’n gebeurtenishanteerder <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Twee mach-dienste, **`A`** en **`B`**, waaraan ons albei kan koppel (op grond van die sandbox-profiel en die magtigingskontroles voordat die verbinding aanvaar word).
- _**A**_ moet ’n **magtigingskontrole** hê vir ’n spesifieke aksie wat **`B`** kan slaag (maar ons toepassing nie).
  - As B byvoorbeeld sekere **entitlements** het of as **root** loop, kan dit B toelaat om A te vra om ’n bevoorregte aksie uit te voer.
- Vir hierdie magtigingskontrole verkry **`A`** die ouditbewys asinchronies, byvoorbeeld deur `xpc_connection_get_audit_token` vanuit **`dispatch_async`** aan te roep.

> [!CAUTION]
> In hierdie geval kan ’n aanvaller ’n **race condition** ontketen deur ’n **exploit** te maak wat **A herhaaldelik vra om ’n aksie uit te voer** terwyl **B boodskappe na `A` stuur**. Wanneer die race condition **slaag**, word **B** se **ouditbewys** in die geheue gekopieer **terwyl** A ons **exploit** se versoek **hanteer**, wat dit **toegang gee tot die bevoorregte aksie wat slegs B kon versoek**.

Dit het gebeur met **`A`** as `smd` en **`B`** as `diagnosticd`. Die funksie [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) van smb kan gebruik word om ’n nuwe bevoorregte hulpprogram (as **root**) te installeer. As ’n **proses wat as root loop, kontak maak met** **smd**, sal geen ander kontroles uitgevoer word nie.

Diens **B** is dus **`diagnosticd`** omdat dit as **root** loop en gebruik kan word om ’n proses te **monitor**; sodra monitering begin het, sal dit **verskeie boodskappe per sekonde stuur.**

Om die aanval uit te voer:

1. Begin ’n **verbinding** met die diens genaamd `smd` deur die standaard-XPC-protokol te gebruik.
2. Vorm ’n tweede **verbinding** met `diagnosticd`. Anders as die normale prosedure word die kliëntpoort se sendreg met ’n duplikaat van die **sendreg** wat met die `smd`-verbinding geassosieer word, vervang, eerder as om twee nuwe mach-poorte te skep en te stuur.
3. Gevolglik kan XPC-boodskappe na `diagnosticd` gestuur word, maar antwoorde van `diagnosticd` word na `smd` herlei. Vir `smd` lyk dit asof die boodskappe van sowel die gebruiker as `diagnosticd` uit dieselfde verbinding kom.

![Beeld wat die exploit-proses uitbeeld](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Die volgende stap behels dat `diagnosticd` opdrag kry om ’n gekose proses (moontlik die gebruiker se eie proses) te begin monitor. Terselfdertyd word ’n groot stroom gewone 1004-boodskappe na `smd` gestuur. Die doel is om ’n hulpmiddel met verhoogde voorregte te installeer.
5. Hierdie aksie ontketen ’n race condition binne die `handle_bless`-funksie. Tydsberekening is van kritieke belang: die aanroep van `xpc_connection_get_pid` moet die PID van die gebruiker se proses teruggee (aangesien die bevoorregte hulpmiddel in die gebruiker se toepassingbundel is). Die `xpc_connection_get_audit_token`-funksie, spesifiek binne die `connection_is_authorized`-subroetine, moet egter na die ouditbewys van `diagnosticd` verwys.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variant 2: aanstuur van antwoorde

Hoewel gebeurtenishanteerders in ’n XPC-omgewing (kommunikasie tussen prosesse) nie gelyktydig uitgevoer word nie, word antwoordboodskappe op ’n besondere manier hanteer. Daar is spesifiek twee verskillende metodes om boodskappe te stuur waarop ’n antwoord verwag word:

1. **`xpc_connection_send_message_with_reply`**: Hier word die XPC-boodskap op ’n aangewese tou ontvang en verwerk.
2. **`xpc_connection_send_message_with_reply_sync`**: By hierdie metode word die XPC-boodskap daarenteen op die huidige dispatch-tou ontvang en verwerk.

Hierdie onderskeid is van kardinale belang, want dit maak dit moontlik dat **antwoordpakkies gelyktydig met die uitvoering van ’n XPC-gebeurtenishanteerder ontleed word**. Hoewel `_xpc_connection_set_creds` wel ’n slot gebruik om teen die gedeeltelike oorskrywing van die ouditbewys te beskerm, strek dié beskerming nie tot die hele verbindingsobjek nie. Dit skep gevolglik ’n kwesbaarheid waardeur die ouditbewys vervang kan word in die tydperk tussen die ontleding van ’n pakkie en die uitvoering van die gebeurtenishanteerder daarvan.

Om hierdie kwesbaarheid uit te buit, word die volgende opstelling vereis:

- Twee mach-dienste, wat **`A`** en **`B`** genoem word, waarmee albei ’n verbinding tot stand gebring kan word.
- Diens **`A`** moet ’n magtigingskontrole insluit vir ’n spesifieke aksie wat slegs **`B`** kan uitvoer (die gebruiker se toepassing kan nie).
- Diens **`A`** moet ’n boodskap stuur waarop dit ’n antwoord verwag.
- Die gebruiker kan ’n boodskap aan **`B`** stuur waarop dit sal antwoord.

Die uitbuitingsproses behels die volgende stappe:

1. Wag dat diens **`A`** ’n boodskap stuur waarop dit ’n antwoord verwag.
2. In plaas daarvan om direk aan **`A`** te antwoord, word die antwoordpoort gekaap en gebruik om ’n boodskap aan diens **`B`** te stuur.
3. Daarna word ’n boodskap oor die verbode aksie gestuur, in die verwagting dat dit gelyktydig met die antwoord van **`B`** verwerk sal word.<sup>[[1]](#references)</sup>

Hieronder is ’n visuele voorstelling van die beskryfde aanvalscenario:

!\[https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png]\(../../../../../../images/image (1) (1) (1) (1) (1) (1) (1).png)

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="ontdekkingsprobleme"></span><span class="translation-source-anchor" id="discovery-problems"></span>Probleme met die opsporing

- **Probleme om gevalle op te spoor**: Dit was moeilik om gevalle van die gebruik van `xpc_connection_get_audit_token` op te spoor, sowel staties as dinamies.
- **Metodologie**: Frida is gebruik om die `xpc_connection_get_audit_token`-funksie te hook, met aanroepe wat nie uit gebeurtenishanteerders afkomstig was nie, uitgefilter. Hierdie metode was egter beperk tot die proses wat gehook is en het aktiewe gebruik vereis.
- **Ontledingshulpmiddels**: Hulpmiddels soos IDA/Ghidra is gebruik om bereikbare mach-dienste te ondersoek, maar die proses was tydrowend en is verder bemoeilik deur aanroepe wat die dyld-gedeelde kas betrek.
- **Beperkings van skripte**: Pogings om die ontleding van aanroepe na `xpc_connection_get_audit_token` vanuit `dispatch_async`-blokke met skripte te outomatiseer, is bemoeilik deur die kompleksiteit van die ontleding van blokke en interaksies met die dyld-gedeelde kas.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="die-oplossing"></span>Die regstelling <a href="#the-fix" id="the-fix"></a>

- **Aangemelde probleme**: ’n Verslag wat die algemene en spesifieke probleme in `smd` uiteensit, is aan Apple voorgelê.
- **Apple se reaksie**: Apple het die probleem in `smd` aangespreek deur `xpc_connection_get_audit_token` met `xpc_dictionary_get_audit_token` te vervang.<sup>[[1]](#references)[[2]](#references)</sup>
- **Aard van die regstelling**: Die `xpc_dictionary_get_audit_token`-funksie word as veilig beskou omdat dit die ouditbewys direk uit die mach-boodskap verkry wat aan die ontvangde XPC-boodskap gekoppel is. Soos `xpc_connection_get_audit_token` is dit egter nie deel van die openbare API nie.
- **Geen omvattender regstelling nie**: Dit bly onduidelik waarom Apple nie ’n omvattender regstelling geïmplementeer het nie, soos om boodskappe te verwerp wat nie ooreenstem met die verbinding se gestoorde ouditbewys nie. Die moontlikheid dat ouditbewyse in sekere scenario’s regmatig verander (bv. deur die gebruik van `setuid`), kan ’n faktor wees.
- **Huidige status**: Die probleem bestaan steeds in iOS 17 en macOS 14 en hou ’n uitdaging in vir diegene wat dit wil opspoor en verstaan.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Hoe om kwesbare kodepaaie in die praktyk te vind (2024–2025)

Wanneer jy XPC-dienste vir hierdie klas foute oudit, konsentreer op magtiging wat buite die boodskap se gebeurtenishanteerder of gelyktydig met antwoordverwerking plaasvind.

Wenke vir statiese triage:
- Soek na aanroepe na `xpc_connection_get_audit_token` wat bereik kan word vanaf blokke wat via `dispatch_async`/`dispatch_after` of ander werkertoue buite die boodskaphanteerder op die tou geplaas word.
- Soek na magtigingshulpfunksies wat toestand per verbinding en per boodskap meng (bv. wat die PID met `xpc_connection_get_pid` verkry, maar die ouditbewys met `xpc_connection_get_audit_token`).
- Verifieer in NSXPC-kode dat kontroles in `-listener:shouldAcceptNewConnection:` gedoen word of, vir kontroles per boodskap, dat die implementering ’n ouditbewys per boodskap gebruik (bv. die boodskap se woordeboek via `xpc_dictionary_get_audit_token` in laervlakkode).

Wenke vir dinamiese triage:
- Hook `xpc_connection_get_audit_token` en merk aanroepe waarvan die gebruikersaanroepstapel nie die gebeurtenisafleweringspad bevat nie (bv. `_xpc_connection_mach_event`). Voorbeeld van ’n Frida-hook:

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

Notas:
- Op macOS kan instrumentering van beskermde/Apple-binêre programme vereis dat SIP gedeaktiveer word of dat ’n ontwikkelingsomgewing gebruik word; toets verkieslik jou eie bouweergawes of gebruikersvlakdienste.
- Vir wedrenne tydens die aanstuur van antwoorde (Variant 2), monitor die gelyktydige ontleding van antwoordpakkies deur die tydsberekening van `xpc_connection_send_message_with_reply` teenoor normale versoeke te fuzz en te kontroleer of die effektiewe ouditteken wat tydens magtiging gebruik word, beïnvloed kan word.

## <span class="translation-source-anchor" id="exploitation-primitives-wat-jy-waarskynlik-sal-benodig"></span><span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Ontginningstegnieke wat jy waarskynlik sal nodig hê

- Opstelling met verskeie senders (Variant 1): skep verbindings met A en B; dupliseer die stuurreg van A se kliëntpoort en gebruik dit as B se kliëntpoort sodat B se antwoorde by A afgelewer word.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Antwoordkaping (Variant 2): onderskep die eenmalige stuurreg van A se hangende versoek (antwoordpoort), en stuur dan ’n saamgestelde boodskap na B met daardie antwoordpoort sodat B se antwoord by A aankom terwyl jou bevoorregte versoek ontleed word.

Dit vereis die samestelling van laevlak-mach-boodskappe vir die XPC-bootstrap en boodskapformate; raadpleeg die mach/XPC-inleidingsbladsye in hierdie afdeling vir die presiese pakketuitlegte en vlae.

## <span class="translation-source-anchor" id="nuttige-tooling"></span><span class="translation-source-anchor" id="useful-tooling"></span>Nuttige gereedskap

- XPC-verkeersonderskepping/dinamiese ondersoek: gxpc (’n oopbron-XPC-verkeersonderskepper) kan help om verbindings te lys en verkeer waar te neem om opstellings met verskeie senders en tydsberekening te bevestig. Voorbeeld: `gxpc -p <PID> --whitelist <service-name>`.
- Klassieke dyld-interponering vir libxpc: interponer op `xpc_connection_send_message*` en `xpc_connection_get_audit_token` om oproepplekke en stapels tydens swartbokstoetsing aan te teken.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Sector 7 – Moenie almal gelyk praat nie! Verkryging van verhoogde voorregte op macOS deur ouditteken-nabootsing](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Oor die sekuriteitsinhoud van macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

