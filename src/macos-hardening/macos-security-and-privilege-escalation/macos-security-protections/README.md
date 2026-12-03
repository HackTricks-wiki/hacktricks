# <span class="translation-source-anchor" id="macos-security-protections"></span>Bezbednosne zaštite macOS-a

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper se obično koristi za označavanje kombinacije **karantina + Gatekeeper + XProtect**, tri bezbednosna modula macOS-a koji pokušavaju da **spreče korisnike da pokreću potencijalno zlonameran softver preuzet**.

Više informacija:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Ograničenja procesa

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - zaštita integriteta sistema


{{#ref}}
macos-sip.md
{{#endref}}

### Sandbox

macOS sandbox **ograničava aplikacije** koje se u njemu izvršavaju na **dozvoljene radnje navedene u profilu sandboxa** sa kojim se aplikacija pokreće. Time se obezbeđuje da **aplikacija pristupa samo očekivanim resursima**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **transparentnost, pristanak i kontrola**

**TCC (transparentnost, pristanak i kontrola)** je bezbednosni okvir. Osmišljen je da **upravlja dozvolama** aplikacija, naročito tako što reguliše njihov pristup osetljivim funkcijama. To obuhvata elemente kao što su **usluge lokacije, kontakti, fotografije, mikrofon, kamera, pristupačnost i potpun pristup disku**. TCC obezbeđuje da aplikacije mogu da pristupe ovim funkcijama tek nakon izričitog pristanka korisnika, čime se jačaju privatnost i kontrola nad ličnim podacima.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Ograničenja pokretanja/okruženja i keš pouzdanih komponenti

Ograničenja pokretanja u sistemu macOS su bezbednosna funkcija koja služi da **reguliše pokretanje procesa** određivanjem **ko može da pokrene** proces, **kako** i **odakle**. Uvedena u sistemu macOS Ventura, ona razvrstavaju sistemske binarne datoteke u kategorije ograničenja u okviru **keša pouzdanih komponenti**. Za svaku izvršnu binarnu datoteku utvrđena su **pravila** za njeno **pokretanje**, uključujući ograničenja za **samu datoteku**, **roditeljski proces** i **odgovorni proces** . Proširene na aplikacije trećih strana kao **ograničenja okruženja** u sistemu macOS Sonoma, ove funkcije pomažu u ublažavanju potencijalnih napada na sistem tako što određuju uslove za pokretanje procesa.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - alatka za uklanjanje zlonamernog softvera

Alatka za uklanjanje zlonamernog softvera (MRT) još je jedan deo bezbednosne infrastrukture sistema macOS. Kao što joj ime govori, glavna funkcija MRT-a je da **ukloni poznati zlonamerni softver iz zaraženih sistema**.

Kada se zlonamerni softver otkrije na Mac računaru (bilo pomoću XProtect-a ili na neki drugi način), MRT može da se upotrebi za automatsko **uklanjanje zlonamernog softvera**. MRT neprimetno radi u pozadini i obično se pokreće prilikom ažuriranja sistema ili preuzimanja novih definicija zlonamernog softvera (izgleda da se pravila koja MRT koristi za otkrivanje zlonamernog softvera nalaze u binarnoj datoteci).

Iako su i XProtect i MRT deo bezbednosnih mera sistema macOS, oni imaju različite funkcije:

- **XProtect** је превентивни алат. Он **проверава датотеке док се преузимају** (путем одређених апликација), а ако открије неки познати тип злонамерног софтвера, **спречава отварање датотеке** и тиме спречава да злонамерни софтвер уопште зарази ваш систем.
- **MRT** је, с друге стране, **реактивни алат**. Он се покреће након што се злонамерни софтвер открије на систему, с циљем да уклони спорни софтвер и очисти систем.

Апликација MRT налази се у **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Управљање задацима у позадини

**macOS** сада **обавештава корисника** сваки пут када неки алат користи добро познату **технику за одржавање извршавања кода** (као што су ставке при пријављивању, демони...), тако да корисник боље зна **који софтвер се одржава активним**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Ово покреће **демон** који се налази у `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` и **агент** у `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** утврђује да је нешто инсталирано у фасцикли за трајно покретање тако што **преузима FSEvents** и за њих креира **руковаоце** .<sup>[[1]](#references)</sup>

Поред тога, постоји plist датотека са **добро познатим апликацијама** које се често одржавају активним, а коју одржава Apple. Налази се у: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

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

### <span class="translation-source-anchor" id="enumeration"></span>Enumeracija

Могуће је **излистати све** конфигурисане ставке у позадини помоћу Apple-овог алата командне линије:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Поред тога, ове информације је могуће излистати и помоћу алата [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Ове информације се чувају у **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** , а Терминалу је потребан FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Манипулисање BTM-ом

Када се открије нови механизам трајног покретања, генерише се догађај типа **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Дакле, сваки начин да се **спречи** слање овог **догађаја** или да се **спречи да агент обавести** корисника помоћи ће нападачу да _**заобиђе**_ BTM.<sup>[[1]](#references)</sup>

- **Ресетовање базе података**: Покретањем следеће команде ресетује се база података (која би требало да се поново изгради од почетка). Међутим, након тога, **неће се појављивати обавештења о новим механизмима трајног покретања док се систем поново не покрене**.<sup>[[1]](#references)</sup>
  - Потребне су **root** привилегије.

```bash
# Reset the database
sfltool resettbtm
```

- **Заустављање агента**: Агенту је могуће послати сигнал за заустављање како **не би обавештавао корисника** када се открију нове ставке.<sup>[[1]](#references)</sup>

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

- **Грешка**: Ако **процес који је креирао механизам трајног покретања одмах затим престане да ради**, демон покушава да **добије информације** о њему, али **не успева**, и **не може да пошаље догађај** који указује на то да је нова ставка подешена за трајно покретање.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [OBTS v6.0: „Разоткривање (и заобилажење) управљања задацима у позадини у macOS-у“ – Patrick Wardle и Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Нови алат за програмере: „DumpBTM“ – Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Управљање ставкама при пријављивању и задацима у позадини на Mac-у – Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
