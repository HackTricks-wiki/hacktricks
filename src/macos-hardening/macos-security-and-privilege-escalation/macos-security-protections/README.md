# <span class="translation-source-anchor" id="macos-security-protections"></span>macOS-sekuriteitsbeskermings

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="gatekeeper"></span>Hekwagter

Gatekeeper word gewoonlik gebruik om te verwys na die kombinasie van **Quarantine + Gatekeeper + XProtect**, 3 macOS-sekuriteitsmodules wat sal probeer om **te voorkom dat gebruikers potensieel kwaadwillige sagteware wat afgelaai is, uitvoer**.

Meer inligting in:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Beperkende prosesse

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Stelselintegriteitsbeskerming


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Sandput

MacOS Sandbox **beperk toepassings** wat binne die sandbox loop tot die **toegelate handelinge wat in die Sandbox-profiel gespesifiseer is** waarmee die toepassing loop. Dit help verseker dat **die toepassing slegs toegang tot verwagte hulpbronne verkry**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Deursigtigheid, toestemming en beheer**

**TCC (Deursigtigheid, toestemming en beheer)** is ’n sekuriteitsraamwerk. Dit is ontwerp om die **toestemmings te bestuur** van toepassings, veral deur hul toegang tot sensitiewe kenmerke te reguleer. Dit sluit elemente in soos **liggingdienste, kontakte, foto’s, mikrofoon, kamera, toeganklikheid en volle skyftoegang**. TCC verseker dat programme slegs toegang tot hierdie kenmerke kan kry nadat hulle uitdruklike toestemming van die gebruiker verkry het, en versterk sodoende privaatheid en beheer oor persoonlike data.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Begin-/omgewingsbeperkings en vertrouekas

Beginbeperkings in macOS is ’n sekuriteitskenmerk om **prosesinisiasie te reguleer** deur te bepaal **wie ’n proses kan begin** , **hoe** en **van waar af**. Hulle is in macOS Ventura bekendgestel en kategoriseer stelselbinêre lêers in beperkingskategorieë binne ’n **vertrouekas**. Elke uitvoerbare binêre lêer het vasgestelde **reëls** vir sy **begin**, insluitend **self-**, **ouer-** en **verantwoordelike** beperkings. Hierdie kenmerke is in macOS Sonoma na derdeparty-toepassings uitgebrei as **Omgewings** beperkings en help om moontlike stelseluitbuitings te beperk deur die voorwaardes vir die begin van prosesse te beheer.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Hulpmiddel vir die verwydering van wanware

Die Hulpmiddel vir die verwydering van wanware (MRT) is nog ’n deel van macOS se sekuriteitsinfrastruktuur. Soos die naam aandui, is MRT se hooffunksie om **bekende wanware van besmette stelsels te verwyder**.

Sodra wanware op ’n Mac opgespoor word (hetsy deur XProtect of op ’n ander manier), kan MRT gebruik word om **die wanware te verwyder** outomaties. MRT werk stilweg in die agtergrond en loop gewoonlik wanneer die stelsel opgedateer word of wanneer ’n nuwe wanwaredefinisie afgelaai word (dit lyk asof die reëls waarmee MRT wanware opspoor, binne die binêre lêer is).

Hoewel XProtect en MRT albei deel is van macOS se sekuriteitsmaatreëls, verrig hulle verskillende funksies:

- **XProtect** is ’n voorkomende hulpmiddel. Dit **kontroleer lêers terwyl hulle afgelaai word** (via sekere toepassings), en as dit enige bekende soorte wanware opspoor, **keer dit dat die lêer oopgemaak word**, en voorkom sodoende dat die wanware jou stelsel in die eerste plek besmet.
- **MRT**, aan die ander kant, is ’n **reaktiewe hulpmiddel**. Dit tree in werking nadat wanware op ’n stelsel opgespoor is, met die doel om die kwaadwillige sagteware te verwyder en die stelsel skoon te maak.

Die MRT-toepassing is geleë in **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Bestuur van agtergrondtake

**macOS** **waarsku** nou elke keer wanneer ’n hulpmiddel ’n bekende **tegniek gebruik om kode-uitvoering te behou** (soos aanmelditems, daemons...), sodat die gebruiker beter weet **watter sagteware aanhou loop**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Dit loop met ’n **daemon** geleë in `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` en die **agent** in `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

Die manier waarop **`backgroundtaskmanagementd`** weet dat iets in ’n volgehoue vouer geïnstalleer is, is deur **die FSEvents te ontvang** en ’n paar **hanteerders** daarvoor te skep.<sup>[[1]](#references)</sup>

Daarbenewens is daar ’n plist-lêer met **bekende toepassings** wat gereeld deur Apple onderhou word en volhardend loop, geleë in: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Opsomming

Dit is moontlik om **al** die opgestelde agtergronditems wat loop, met die Apple-opdragreëlnutsding op te som:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Daarbenewens is dit ook moontlik om hierdie inligting met [**DumpBTM**](https://github.com/objective-see/DumpBTM) te lys.<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Hierdie inligting word in **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** gestoor, en die Terminal vereis FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Inmenging met BTM

Wanneer ’n nuwe volhardende item gevind word, word ’n gebeurtenis van die tipe **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** gegenereer. Dus sal enige manier om te **verhoed** dat hierdie **gebeurtenis** gestuur word of dat die **agent die gebruiker waarsku** , ’n aanvaller help om ’n aanvaller te help om BTM te _**omseil**_ .<sup>[[1]](#references)</sup>

- **Stel die databasis terug**: Deur die volgende opdrag uit te voer, word die databasis teruggestel (wat dit van nuuts af behoort te herbou). Nadat dit gedoen is, **verskyn daar geen nuwe waarskuwings oor volhardende items voordat die stelsel herbegin is nie**.<sup>[[1]](#references)</sup>
  - **root** word vereis.

```bash
# Reset the database
sfltool resettbtm
```

- **Stop die agent**: Dit is moontlik om ’n stopsein aan die agent te stuur sodat dit **nie die gebruiker waarsku nie** wanneer nuwe opsporings plaasvind.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Fout**: As die **proses wat die volhardende item geskep het, onmiddellik daarna eindig**, probeer die daemon **inligting** daaroor **verkry, maar slaag nie**, en **kan nie die gebeurtenis stuur nie** wat aandui dat ’n nuwe item volhardend loop.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OBTS v6.0: “Die ontrafeling (& omseiling) van macOS se agtergrondtaakbestuur” – Patrick Wardle & Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Nuwe (ontwikkelaar-)nutsding: “DumpBTM” – Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Bestuur aanmelditems en agtergrondtake op Mac – Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
