# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>macOS-draadinspuiting via taakpoort

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Kode

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Draadkaping

Aanvanklik word die `task_threads()`-funksie op die taakpoort aangeroep om ’n lys drade van die afgeleë taak te verkry. ’n Draad word vir kaping gekies. Hierdie benadering verskil van konvensionele kode-inspuitingsmetodes, aangesien die skep van ’n nuwe afgeleë draad verbied word deur die versagtingsmaatreël wat `thread_create_running()` blokkeer.<sup>[[1]](#references)</sup>

Om die draad te beheer, word `thread_suspend()` aangeroep, wat die uitvoering daarvan stop.<sup>[[1]](#references)</sup>

Die enigste bewerkings wat op die afgeleë draad toegelaat word, is om dit **te stop** en **te begin** , en om die registerwaardes daarvan **te verkry**/**te wysig** . Afgeleë funksieaanroepe word begin deur registers `x0` tot `x7` op die **argumente** in te stel, `pc` op die teikenfunksie te stel en die draad te hervat. Om te verseker dat die draad nie ná die terugkeer ineenstort nie, moet die terugkeer opgespoor word.<sup>[[1]](#references)</sup>

Een strategie is om ’n **uitsonderingshanteerder** vir die afgeleë draad met `thread_set_exception_ports()` te registreer en die `lr`-register voor die funksieaanroep op ’n ongeldige adres te stel. Dit veroorsaak ’n uitsondering nadat die funksie uitgevoer is, wat ’n boodskap na die uitsonderingspoort stuur en dit moontlik maak om die draad se toestand te ondersoek en die terugkeerwaarde te herwin. Alternatiewelik, soos ontleen aan Ian Beer se *triple_fetch* -uitbuiting, word `lr` gestel om oneindig te lus; die draad se registers word dan voortdurend gemonitor totdat `pc` na daardie instruksie wys.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Mach-poorte vir kommunikasie

Die volgende fase behels die opstel van Mach-poorte om kommunikasie met die afgeleë draad moontlik te maak. Hierdie poorte is noodsaaklik vir die oordrag van arbitrêre stuur-/ontvangregte tussen take.<sup>[[1]](#references)</sup>

Vir tweerigtingkommunikasie word twee Mach-ontvangregte geskep: een in die plaaslike taak en die ander in die afgeleë taak. Daarna word ’n stuurreg vir elke poort na die teenparty se taak oorgedra, wat boodskapuitruiling moontlik maak.<sup>[[1]](#references)</sup>

Wat die plaaslike poort betref, word die ontvangreg deur die plaaslike taak gehou. Die poort word met `mach_port_allocate()` geskep. Die uitdaging is om ’n stuurreg tot hierdie poort na die afgeleë taak oor te dra.<sup>[[1]](#references)</sup>

Een strategie is om `thread_set_special_port()` te gebruik om ’n stuurreg tot die plaaslike poort in die afgeleë draad se `THREAD_KERNEL_PORT` te plaas. Daarna word die afgeleë draad opdrag gegee om `mach_thread_self()` aan te roep om die stuurreg te verkry.<sup>[[1]](#references)</sup>

Vir die afgeleë poort word die proses in wese omgekeer. Die afgeleë draad word opdrag gegee om ’n Mach-poort met `mach_reply_port()` te skep (aangesien `mach_port_allocate()` weens die manier waarop dit terugkeer, nie geskik is nie). Nadat die poort geskep is, word `mach_port_insert_right()` in die afgeleë draad aangeroep om ’n stuurreg te skep. Hierdie reg word dan met `thread_set_special_port()` in die kern gestoor. Terug in die plaaslike taak word `thread_get_special_port()` op die afgeleë draad gebruik om ’n stuurreg te verkry tot die nuut toegewysde Mach-poort in die afgeleë taak.<sup>[[1]](#references)</sup>

Wanneer hierdie stappe voltooi is, is die Mach-poorte opgestel en is die grondslag vir tweerigtingkommunikasie gelê.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Basiese primitiewe vir geheuelees en -skryf

In hierdie afdeling val die fokus op die gebruik van die uitvoerprimitief om basiese primitiewe vir geheuelees en -skryf op te stel. Hierdie aanvanklike stappe is noodsaaklik om meer beheer oor die afgeleë proses te verkry, hoewel die primitiewe op hierdie stadium nie vir baie doeleindes bruikbaar sal wees nie. Binnekort sal hulle opgegradeer word na meer gevorderde weergawes.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Geheue lees en skryf met behulp van die execute-primitief

Die doel is om geheue te lees en te skryf met behulp van spesifieke funksies. Vir **die lees van geheue**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Vir **die skryf van geheue**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Hierdie funksies stem ooreen met die volgende samestelling:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Identifisering van geskikte funksies

’n Skandering van algemene biblioteke het geskikte kandidate vir hierdie bewerkings aan die lig gebring:<sup>[[1]](#references)</sup>

1. **Geheue lees — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Geheue skryf — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Om ’n 64-bis-skryfbewerking by ’n arbitrêre adres uit te voer:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Met hierdie primitiewe gevestig, is die weg gebaan vir die skep van gedeelde geheue, ’n belangrike vordering in die beheer van die afgeleë proses.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Opstelling van gedeelde geheue

Die doel is om gedeelde geheue tussen plaaslike en afgeleë take te vestig, wat data-oordrag vereenvoudig en die aanroep van funksies met veelvuldige argumente vergemaklik. Die benadering maak gebruik van `libxpc` en die `OS_xpc_shmem`-objektipe, wat op Mach-geheue-inskrywings gebaseer is.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Prosesoorsig

1. **Geheuetoewysing**
   * Ken geheue toe om te deel met behulp van `mach_vm_allocate()`.  
   * Gebruik `xpc_shmem_create()` om ’n `OS_xpc_shmem`-objek vir die toegekende geheuedeel te skep.
2. **Skep van gedeelde geheue in die afgeleë proses**
   * Ken geheue vir die `OS_xpc_shmem`-objek in die afgeleë proses toe (`remote_malloc`).  
   * Kopieer die plaaslike sjabloonobjek; die ingebedde Mach-stuurreg by afset `0x18` moet steeds reggestel word.
3. **Regstelling van die Mach-geheue-inskrywing**
   * Voeg ’n stuurreg in met `thread_set_special_port()` en oorskryf die `0x18`-veld met die naam van die afgeleë inskrywing.
4. **Finalisering**
   * Valideer die afgeleë objek en karteer dit met ’n afgeleë oproep na `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Volledige beheer verkry

Sodra arbitrêre uitvoering en ’n gedeeldegeheue-terugkanaal beskikbaar is, het jy in wese volle beheer oor die teikenproses:<sup>[[1]](#references)</sup>

* **Arbitrêre geheue-lees/skryf** — gebruik `memcpy()` tussen plaaslike en gedeelde streke.  
* **Funksie-oproepe met > 8 argumente** — plaas die ekstra argumente op die stapel volgens die arm64-oproepkonvensie.  
* **Mach-poortoordrag** — stuur regte in Mach-boodskappe via die gevestigde poorte.  
* **Lêerbeskrywer-oordrag** — benut fileports (sien *triple_fetch*).

Dit alles is in die [`threadexec`](https://github.com/bazad/threadexec)-biblioteek verpak vir maklike hergebruik.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Nuanses van Apple Silicon (arm64e)

Op Apple Silicon-toestelle (arm64e) beskerm **Pointer Authentication Codes (PAC)** alle terugkeeradresse en baie funksiewysers. Tegnieke wat drade kaap en *bestaande kode hergebruik* , werk steeds omdat die oorspronklike waardes in `lr`/`pc` reeds geldige PAC-handtekeninge bevat. Probleme ontstaan wanneer jy probeer om na geheue onder die aanvaller se beheer te spring:

1. Ken uitvoerbare geheue binne die teiken toe (afgeleë `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Kopieer jou loonvrag.
3. Onderteken die wyser binne die *afgeleë* proses:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Stel `pc = ptr` in die gekaapte draad se toestand.

Bly andersins PAC-versoenbaar deur bestaande gadgets/funksies aan mekaar te skakel (tradisionele ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Opsporing en verharding met EndpointSecurity

Die **EndpointSecurity (ES)** -raamwerk stel kerngebeurtenisse bloot wat verdedigers in staat stel om pogings tot draad-inspuiting waar te neem of te blokkeer:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – word geaktiveer wanneer ’n proses ’n ander taak se poort versoek (bv. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – word uitgestuur wanneer ’n draad in ’n *ander* taak geskep word.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (bygevoeg in macOS 14 Sonoma) – dui op registermanipulasie van ’n bestaande draad.

Minimale Swift-kliënt wat afgeleë-draadgebeurtenisse uitdruk:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Navraag met **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Oorwegings vir versterkte looptyd

As jy jou toepassing **sonder** die `com.apple.security.get-task-allow`-reg aanspraak versprei, verhinder dit nie-wortelaanvallers om die taakpoort daarvan te verkry nie. System Integrity Protection (SIP) blokkeer steeds toegang tot baie Apple-binêre lêers, maar derdeparty-sagteware moet uitdruklik daarvan afstand doen.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Onlangse openbare nutsprogramme (2023–2025)

| Nutsprogram | Jaar | Opmerkings |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Kompakte PoC wat PAC-bewuste draadkaping op Ventura/Sonoma demonstreer<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | EndpointSecurity-helper wat deur verskeie EDR-verskaffers gebruik word om `REMOTE_THREAD_CREATE`-gebeure bloot te lê |

> Om die bronkode van hierdie projekte te lees, is nuttig om API-veranderinge wat in macOS 13/14 ingestel is, te verstaan en versoenbaarheid tussen Intel en Apple Silicon te behou.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Om platformbinêre beperkings met task_threads() te omseil - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/taak_entstof - GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Apple-ontwikkelaardokumentasie](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
