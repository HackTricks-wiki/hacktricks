# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS xpc_connection_get_audit_token-aanval

{{#include ../../../../../../banners/hacktricks-training.md}}

**Vir verdere inligting, raadpleeg die oorspronklike plasing:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Hier is ’n opsomming:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Basiese inligting oor Mach-boodskappe

As jy nie weet wat Mach-boodskappe is nie, begin deur hierdie bladsy te lees:


{{#ref}}
../../
{{#endref}}

Onthou vir eers dat ([definisie hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Mach-boodskappe word oor ’n _Mach-poort_ gestuur, wat ’n **kommunikasiekanaal met ’n enkele ontvanger en verskeie senders** is, ingebou in die Mach-kern. **Verskeie prosesse kan boodskappe** na ’n Mach-poort stuur, maar op enige gegewe tydstip **kan slegs een proses daaruit lees**. Net soos lêerbeskrywers en sokkette, word Mach-poorte deur die kern toegewys en bestuur, en prosesse sien slegs ’n heelgetal wat hulle kan gebruik om aan die kern aan te dui watter van hul Mach-poorte hulle wil gebruik.

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC-verbinding

As jy nie weet hoe ’n XPC-verbinding tot stand kom nie, lees:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Opsomming van die kwesbaarheid

Wat belangrik is om te weet, is dat **XPC se abstraksie ’n een-tot-een-verbinding is**, maar dit is gebou op ’n tegnologie wat **verskeie senders kan hê, dus:**

- Mach-poorte het ’n enkele ontvanger en **verskeie senders**.
- ’n XPC-verbinding se ouditbewys is die ouditbewys wat **van die mees onlangs ontvangde boodskap gekopieer is**.
- Die verkryging van die **ouditbewys** van ’n XPC-verbinding is noodsaaklik vir baie **sekuriteitskontroles**.<sup>[[1]](#references)</sup>

Hoewel die vorige situasie belowend klink, is daar scenario’s waarin dit nie probleme sal veroorsaak nie ([hiervandaan](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Ouditbewyse word dikwels vir ’n magtigingskontrole gebruik om te besluit of ’n verbinding aanvaar moet word. Aangesien dit met behulp van ’n boodskap aan die dienspoort gebeur, is daar **nog geen verbinding tot stand gebring nie**. Verdere boodskappe op hierdie poort sal bloot as bykomende verbindingsversoeke hanteer word. Geen **kontroles voordat ’n verbinding aanvaar word, is dus kwesbaar nie** (dit beteken ook dat die ouditbewys binne `-listener:shouldAcceptNewConnection:` veilig is). Ons **soek dus XPC-verbindings wat spesifieke handelinge verifieer**.
- XPC-gebeurtenishanteerders word sinchronies hanteer. Dit beteken dat die gebeurtenishanteerder vir een boodskap voltooi moet wees voordat dit vir die volgende boodskap opgeroep word, selfs op gelyktydige versendingsrye. Dus kan die ouditbewys binne ’n **XPC-gebeurtenishanteerder nie oorskryf word nie** deur ander gewone (nie-antwoord!) boodskappe nie.<sup>[[1]](#references)</sup>

Twee verskillende maniere waarop dit moontlik uitgebuit kan word:

1. Variant1:
   - **Die aanvaller** **verbind** met diens **A** en diens **B**
     - Diens **B** kan ’n **bevoorregte funksionaliteit** in diens A aanroep wat die gebruiker nie kan nie
   - Diens **A** roep **`xpc_connection_get_audit_token`** aan terwyl dit _**nie**_ binne die **gebeurtenishanteerder** vir ’n verbinding in ’n **`dispatch_async`** is nie.
     - Dus kan ’n **ander** boodskap die **oudittekenaar oorskryf** , omdat dit asinkroon buite die gebeurtenishanteerder versend word.
   - Die uitbuiting gee aan **diens B die SEND-reg op diens A**.
     - Dus sal diens **B** in werklikheid die **boodskappe** na diens **A** **stuur** .
   - Die **uitbuiting** probeer die **bevoorregte aksie** **aanroep.** In ’n RC kontroleer diens **A** die magtiging vir hierdie **aksie** **terwyl** **diens B die oudittekenaar oorskryf het** (wat die uitbuiting toegang gee om die bevoorregte aksie aan te roep).
2. Variant 2:
   - Diens **B** kan ’n **bevoorregte funksionaliteit** in diens A aanroep wat die gebruiker nie kan nie
   - Die uitbuiting koppel aan **diens A** , wat die uitbuiting ’n **boodskap stuur wat ’n antwoord verwag** in ’n spesifieke **terugspeel** -**poort** **stuur** .
   - Die uitbuiting stuur vir **diens** B ’n boodskap en gee **daardie antwoordpoort** deur.
   - Wanneer diens **B antwoord**, **stuur dit die boodskap na diens A**, **terwyl** die **uitbuiting** ’n ander **boodskap na diens A** stuur in ’n poging om **bevoorregte funksionaliteit te bereik** , met die verwagting dat die antwoord van diens B die oudittekenaar op die perfekte oomblik sal oorskryf (rasetoestand).

## Variant 1: roep xpc_connection_get_audit_token aan buite ’n gebeurtenishanteerder <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Twee mach-dienste **`A`** en **`B`** waaraan ons albei kan koppel (op grond van die sandbox-profiel en die magtigingskontroles voordat die verbinding aanvaar word).
- _**A**_ moet ’n **magtigingskontrole** hê vir ’n spesifieke aksie wat **`B`** kan slaag (maar ons toepassing nie).
  - As B byvoorbeeld sekere **regte** het of as **root** loop, kan dit A moontlik vra om ’n bevoorregte aksie uit te voer.
- Vir hierdie magtigingskontrole verkry **`A`** die oudittekenaar asinkroon, byvoorbeeld deur `xpc_connection_get_audit_token` vanuit **`dispatch_async`** aan te roep.

> [!CAUTION]
> In hierdie geval kan ’n aanvaller ’n **rasetoestand** veroorsaak en ’n **uitbuiting** skep wat **A vra om ’n aksie uit te voer** herhaaldelik, terwyl **B boodskappe na `A` stuur**. Wanneer die rasetoestand **suksesvol** is, word die **oudittekenaar** van **B** in die geheue gekopieer **terwyl** A die versoek van ons **uitbuiting** **hanteer** , sodat dit **toegang kry tot die bevoorregte aksie waarvoor slegs B ’n versoek kon indien**.

Dit het gebeur met **`A`** as `smd` en **`B`** as `diagnosticd`. Die funksie [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) vanaf smb kan gebruik word om ’n nuwe bevoorregte helper-program (as **root**) te installeer. As ’n **proses wat as root loop, kontak** **smd**, sal geen verdere kontroles uitgevoer word nie.

Daarom is diens **B** **`diagnosticd`** , omdat dit as **root** loop en gebruik kan word om ’n proses te **monitor** , so sodra monitering begin het, sal dit **verskeie boodskappe per sekonde stuur.**

Om die aanval uit te voer:

1. Begin ’n **verbinding** met die diens genaamd `smd` deur die standaard XPC-protokol te gebruik.
2. Skep ’n sekondêre **verbinding** met `diagnosticd`. In teenstelling met die gewone prosedure, waar twee nuwe mach-poorte geskep en gestuur word, word die kliëntpoort se send-reg vervang met ’n duplikaat van die **send-reg** wat met die `smd`-verbinding geassosieer word.
3. Gevolglik kan XPC-boodskappe na `diagnosticd` gestuur word, maar antwoorde van `diagnosticd` word na `smd` herlei. Vir `smd` lyk dit asof die boodskappe van beide die gebruiker en `diagnosticd` van dieselfde verbinding afkomstig is.

![Beeld wat die uitbuitingsproses uitbeeld](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Die volgende stap behels dat `diagnosticd` opdrag gegee word om ’n gekose proses te monitor (moontlik die gebruiker se eie proses). Terselfdertyd word ’n stortvloed gewone 1004-boodskappe na `smd` gestuur. Die doel is om ’n program met verhoogde regte te installeer.
5. Hierdie aksie veroorsaak ’n resiesituasie binne die funksie `handle_bless`. Die tydsberekening is van kritieke belang: die funksie-oproep `xpc_connection_get_pid` moet die PID van die gebruiker se proses teruggee (aangesien die bevoorregte program in die gebruiker se programbundel geleë is). Die funksie `xpc_connection_get_audit_token`, spesifiek binne die subroetine `connection_is_authorized`, moet egter verwys na die ouditteken wat aan `diagnosticd` behoort.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variant 2: antwoordaanstuur

In ’n XPC-omgewing (Interproseskommunikasie), hoewel gebeurtenishanteerders nie gelyktydig uitgevoer word nie, het die hantering van antwoordboodskappe ’n unieke gedrag. Daar bestaan spesifiek twee afsonderlike metodes om boodskappe te stuur wat ’n antwoord verwag:

1. **`xpc_connection_send_message_with_reply`**: Hier word die XPC-boodskap op ’n aangewese tou ontvang en verwerk.
2. **`xpc_connection_send_message_with_reply_sync`**: Daarteenoor word die XPC-boodskap met hierdie metode op die huidige dispatch-tou ontvang en verwerk.

Hierdie onderskeid is van kritieke belang, omdat dit die moontlikheid skep dat **antwoordpakkies ontleed word terwyl ’n XPC-gebeurtenishanteerder uitgevoer word**. Dit is noemenswaardig dat `_xpc_connection_set_creds` wel sluiting toepas om gedeeltelike oorskrywing van die ouditteken te voorkom, maar hierdie beskerming nie na die hele verbindingsobjek uitbrei nie. Gevolglik ontstaan ’n kwesbaarheid waardeur die ouditteken vervang kan word in die tyd tussen die ontleding van ’n pakkie en die uitvoering van sy gebeurtenishanteerder.

Om hierdie kwesbaarheid uit te buit, is die volgende opstelling nodig:

- Twee mach-dienste, waarna as **`A`** en **`B`** verwys word, wat albei ’n verbinding kan bewerkstellig.
- Diens **`A`** moet ’n magtigingskontrole insluit vir ’n spesifieke aksie wat slegs **`B`** kan uitvoer (die gebruiker se toepassing kan dit nie doen nie).
- Diens **`A`** moet ’n boodskap stuur wat ’n antwoord verwag.
- Die gebruiker kan ’n boodskap aan **`B`** stuur waarop dit sal reageer.

Die uitbuitingsproses behels die volgende stappe:

1. Wag dat diens **`A`** ’n boodskap stuur wat ’n antwoord verwag.
2. In plaas daarvan om direk aan **`A`** te antwoord, word die antwoordpoort gekaap en gebruik om ’n boodskap aan diens **`B`** te stuur.
3. Daarna word ’n boodskap met die verbode handeling versend, met die verwagting dat dit gelyktydig met die antwoord van **`B`** verwerk sal word.<sup>[[1]](#references)</sup>

Hieronder is ’n visuele voorstelling van die beskryfde aanvalscenario:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Probleme met ontdekking

- **Moeilikhede om gevalle op te spoor**: Dit was uitdagend om gevalle van die gebruik van `xpc_connection_get_audit_token` te vind, beide staties en dinamies.
- **Metodologie**: Frida is gebruik om ’n haak op die `xpc_connection_get_audit_token`-funksie te plaas en oproepe wat nie van gebeurtenishanteerders afkomstig was nie, te filter. Hierdie metode was egter beperk tot die proses waarop die haak geplaas is en het aktiewe gebruik vereis.
- **Analisehulpmiddels**: Gereedskap soos IDA/Ghidra is gebruik om bereikbare mach-dienste te ondersoek, maar die proses was tydrowend en is bemoeilik deur oproepe waarby die gedeelde dyld-kas betrokke was.
- **Skripbeperkings**: Pogings om die ontleding van oproepe na `xpc_connection_get_audit_token` vanuit `dispatch_async`-blokke te skrip, is bemoeilik deur die ingewikkeldhede van blokontleding en interaksies met die gedeelde dyld-kas.<sup>[[1]](#references)</sup>

## Die regstelling <a href="#the-fix" id="the-fix"></a>

- **Gerapporteerde probleme**: ’n Verslag is by Apple ingedien waarin die algemene en spesifieke probleme wat in `smd` gevind is, uiteengesit word.
- **Apple se reaksie**: Apple het die probleem in `smd` aangespreek deur `xpc_connection_get_audit_token` met `xpc_dictionary_get_audit_token` te vervang.<sup>[[1]](#references)[[2]](#references)</sup>
- **Aard van die regstelling**: Die funksie `xpc_dictionary_get_audit_token` word as veilig beskou omdat dit die ouditbewys direk uit die mach-boodskap haal wat aan die ontvangde XPC-boodskap gekoppel is. Dit is egter nie deel van die openbare API nie, net soos `xpc_connection_get_audit_token`.
- **Geen breër regstelling nie**: Dit bly onduidelik waarom Apple nie ’n omvattender regstelling geïmplementeer het nie, soos om boodskappe weg te gooi wat nie ooreenstem met die verbinding se gestoorde ouditbewys nie. Die moontlikheid dat ouditbewyse in sekere scenario’s (bv. wanneer `setuid` gebruik word) wettiglik kan verander, kan ’n rol speel.
- **Huidige status**: Die probleem bestaan steeds in iOS 17 en macOS 14, wat dit moeilik maak vir diegene wat dit probeer identifiseer en verstaan.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Vind van kwesbare kodepaaie in die praktyk (2024–2025)

Wanneer XPC-dienste vir hierdie klas foute geoudit word, moet die fokus wees op magtiging wat buite die boodskap se gebeurtenishanteerder uitgevoer word, of gelyktydig met die verwerking van ’n antwoord.

Wenke vir statiese voorlopige ontleding:
- Soek na oproepe na `xpc_connection_get_audit_token` wat bereik kan word vanuit blokke wat via `dispatch_async`/`dispatch_after` of ander werker-toue geplaas word en buite die boodskaphanteerder loop.
- Soek na magtigingshulpfunksies wat toestand per verbinding en per boodskap meng (bv. om die PID met `xpc_connection_get_pid` te verkry, maar die ouditbewys met `xpc_connection_get_audit_token`).
- Kontroleer in NSXPC-kode dat kontroles in `-listener:shouldAcceptNewConnection:` uitgevoer word, of dat die implementering vir kontroles per boodskap ’n ouditbewys per boodskap gebruik (bv. die boodskap se woordeboek via `xpc_dictionary_get_audit_token` in laervlak-kode).

Wenke vir dinamiese voorlopige ontleding:
- Haak by `xpc_connection_get_audit_token` en merk aanroepe waarvan die gebruiker se stapel nie die gebeurtenisafleweringspad insluit nie (bv. `_xpc_connection_mach_event`). Voorbeeld van ’n Frida-haak:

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
- Op macOS kan instrumentering van beskermde/Apple-binêre lêers vereis dat SIP gedeaktiveer is, of dat jy ’n ontwikkelingsomgewing gebruik; toets eerder jou eie bouwerke of gebruikersruimtedienste.
- Vir wedrenne met antwoordaanstuur (Variant 2), monitor gelyktydige ontleding van antwoordpakkies deur die tydsberekening van `xpc_connection_send_message_with_reply` teenoor gewone versoeke te fuzz en te kontroleer of die effektiewe ouditteken wat tydens magtiging gebruik word, beïnvloed kan word.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Uitbuitingsprimitiewe wat jy waarskynlik sal benodig

- Opstelling met veelvuldige senders (Variant 1): skep verbindings na A en B; dupliseer die stuurreg van A se kliëntpoort en gebruik dit as B se kliëntpoort sodat B se antwoorde by A afgelewer word.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Antwoordkaping (Variant 2): vang die send-once-reg van A se hangende versoek (antwoordpoort) op, en stuur dan ’n vervaardigde boodskap na B met daardie antwoordpoort sodat B se antwoord by A aankom terwyl jou bevoorregte versoek ontleed word.

Dit vereis dat mach-boodskappe op lae vlak saamgestel word vir die XPC-bootstrap en boodskapformate; raadpleeg die mach/XPC-inleidingsbladsye in hierdie afdeling vir die presiese pakketuitlegte en vlae.

## <span class="translation-source-anchor" id="useful-tooling"></span>Nuttige gereedskap

- XPC-snuffel/dinamiese inspeksie: gxpc (oopbron-XPC-snuffelaar) kan help om verbindings op te som en verkeer waar te neem om opstellings met veelvuldige senders en tydsberekening te valideer. Voorbeeld: `gxpc -p <PID> --whitelist <service-name>`.
- Klassieke dyld-interposing vir libxpc: interposeer op `xpc_connection_send_message*` en `xpc_connection_get_audit_token` om oproepplekke en stapels tydens swartbokstoetsing aan te teken.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Sektor 7 – Moenie almal gelyk praat nie! Verhoog voorregte op macOS deur ouditteken-spoofing](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Meer oor die sekuriteitsinhoud van macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

