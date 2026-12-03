# <span class="translation-source-anchor" id="macos-security-protections"></span>Ulinzi wa Usalama wa macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper kwa kawaida hutumika kurejelea mchanganyiko wa **Quarantine + Gatekeeper + XProtect**, moduli 3 za usalama za macOS zinazojaribu **kuzuia watumiaji kutekeleza programu zinazoweza kuwa hasidi zilizopakuliwa**.

Taarifa zaidi katika:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Michakato ya Kudhibiti

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Ulinzi wa Uadilifu wa Mfumo


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>Sanduku la mchanga

Sandbox ya MacOS **hupunguza shughuli za programu** zinazoendeshwa ndani ya sandbox hadi kwenye **vitendo vinavyoruhusiwa vilivyoainishwa kwenye wasifu wa Sandbox** ambao programu hiyo inatumia. Hii husaidia kuhakikisha kuwa **programu itafikia tu rasilimali zinazotarajiwa**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Uwazi, Idhini na Udhibiti**

**TCC (Uwazi, Idhini na Udhibiti)** ni mfumo wa usalama. Umeundwa **kusimamia ruhusa** za programu, hasa kwa kudhibiti ufikiaji wake wa vipengele nyeti. Hii inajumuisha vipengele kama **huduma za eneo, anwani, picha, maikrofoni, kamera, ufikivu na ufikiaji kamili wa diski**. TCC huhakikisha kuwa programu zinaweza kufikia vipengele hivi tu baada ya kupata idhini ya wazi kutoka kwa mtumiaji, hivyo kuimarisha faragha na udhibiti wa data ya kibinafsi.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Vizuizi vya Uzinduzi/Mazingira na Akiba ya Uaminifu

Vizuizi vya uzinduzi katika macOS ni kipengele cha usalama cha **kudhibiti uanzishaji wa michakato** kwa kubainisha **nani anaweza kuzindua** mchakato, **jinsi**, na **kutoka wapi**. Vilianzishwa katika macOS Ventura, na huainisha jozi za mfumo katika kategoria za vizuizi ndani ya **akiba ya uaminifu**. Kila jozi inayoweza kutekelezwa ina **kanuni** zilizowekwa za **uzinduzi** wake, ikijumuisha vizuizi vya **kujizindua**, **mchakato mzazi** na **mchakato unaowajibika** . Vilivyopanuliwa hadi programu za wahusika wengine kama vizuizi vya **Mazingira** katika macOS Sonoma, vipengele hivi husaidia kupunguza uwezekano wa matumizi mabaya ya mfumo kwa kudhibiti masharti ya uzinduzi wa michakato.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Zana ya Kuondoa Programu Hasidi

Zana ya Kuondoa Programu Hasidi (MRT) ni sehemu nyingine ya miundombinu ya usalama ya macOS. Kama jina linavyodokeza, kazi kuu ya MRT ni **kuondoa programu hasidi zinazojulikana kwenye mifumo iliyoambukizwa**.

Mara programu hasidi inapogunduliwa kwenye Mac (iwe kupitia XProtect au kwa njia nyingine), MRT inaweza kutumika **kuondoa programu hiyo hasidi** kiotomatiki. MRT hufanya kazi kimyakimya chinichini na kwa kawaida huendeshwa kila mfumo unaposasishwa au ufafanuzi mpya wa programu hasidi unapopakuliwa (inaonekana kuwa kanuni ambazo MRT hutumia kugundua programu hasidi zimo ndani ya jozi inayotekelezeka).

Ingawa XProtect na MRT zote ni sehemu ya hatua za usalama za macOS, hutekeleza kazi tofauti:

- **XProtect** ni zana ya kuzuia. **Hukagua faili zinapopakuliwa** (kupitia programu fulani), na ikitambua aina yoyote inayojulikana ya programu hasidi, **huzuia faili kufunguliwa**, hivyo kuzuia programu hasidi isiambukize mfumo wako tangu mwanzo.
- **MRT**, kwa upande mwingine, ni **zana tendaji**. Hufanya kazi baada ya programu hasidi kutambuliwa kwenye mfumo, kwa lengo la kuondoa programu husika na kusafisha mfumo.

Programu ya MRT iko katika **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Usimamizi wa Kazi za Mandharinyuma

**macOS** sasa **hutoa arifa** kila wakati zana inapotumia **mbinu inayojulikana ya kudumisha utekelezaji wa msimbo** (kama vile Vipengee vya Kuingia, Daemon...), ili mtumiaji ajue vyema zaidi **ni programu gani inayodumisha**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Hii huendeshwa na **daemon** iliyo katika `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` na **wakala** aliye katika `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

Jinsi **`backgroundtaskmanagementd`** inavyotambua kuwa kitu kimesakinishwa kwenye folda endelevu ni kwa **kupokea FSEvents** na kuunda baadhi ya **vishughulikiaji** vya matukio hayo.<sup>[[1]](#references)</sup>

Zaidi ya hayo, kuna faili ya plist iliyo na **programu zinazojulikana** ambazo mara nyingi hudumishwa, na inayotunzwa na Apple; iko katika: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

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

### <span class="translation-source-anchor" id="enumeration"></span>Uchunguzi

Inawezekana **kuorodhesha vipengee vyote** vya mandharinyuma vilivyosanidiwa kwa kutumia zana ya CLI ya Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Zaidi ya hayo, inawezekana pia kuorodhesha maelezo haya kwa kutumia [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Maelezo haya huhifadhiwa katika **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** na Terminal inahitaji FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Kuchezea BTM

Kipengee kipya cha kudumu kinapogunduliwa, tukio la aina ya **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** hutokea. Kwa hivyo, njia yoyote ya **kuzuia** **tukio** hili kutumwa au **wakala asimuarifu** mtumiaji itamsaidia mshambuliaji mshambuliaji _**kukwepa**_ BTM.<sup>[[1]](#references)</sup>

- **Kuweka upya hifadhidata**: Kuendesha amri ifuatayo huweka upya hifadhidata (ambayo inapaswa kujengwa upya kuanzia mwanzo). Hata hivyo, baada ya kufanya hivyo, **hakuna arifa mpya za uendelevu zinazoonekana hadi mfumo uanzishwe upya**.<sup>[[1]](#references)</sup>
  - **root** inahitajika.

```bash
# Reset the database
sfltool resettbtm
```

- **Kusimamisha Wakala**: Inawezekana kutuma ishara ya kusimamisha kwa wakala ili **isimupe mtumiaji arifa** vipengee vipya vinapogunduliwa.<sup>[[1]](#references)</sup>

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

- **Hitilafu**: Ikiwa **mchakato uliounda kipengee kinachoendelea kuwepo unatoka mara moja baadaye**, daemon hujaribu **kupata taarifa** kukihusu, **hushindwa**, na **haiwezi kutuma tukio** linaloonyesha kuwa kipengee kipya kinaendelea kuhifadhiwa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [OBTS v6.0: "Kufafanua (& Kukwepa) Usimamizi wa Kazi za Mandharinyuma wa macOS" - Patrick Wardle na Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Zana Mpya ya (Wasanidi Programu): "DumpBTM" - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Kudhibiti vipengee vya kuingia na kazi za mandharinyuma kwenye Mac - Usambazaji wa Mfumo wa Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
