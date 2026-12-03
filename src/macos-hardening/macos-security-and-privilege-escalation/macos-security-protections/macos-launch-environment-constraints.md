# <span class="translation-source-anchor" id="macos-launchenvironment-constraints--trust-cache"></span>Vikwazo vya Uzinduzi/Mazingira na Akiba ya Uaminifu ya macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Vikwazo vya uzinduzi katika macOS vilianzishwa ili kuimarisha usalama kwa **kudhibiti jinsi, nani, na kutoka wapi mchakato unaweza kuanzishwa**. Vilianzishwa katika macOS Ventura na kutoa mfumo unaoweka **kila mfumo jozi wa mfumo katika kategoria tofauti za vikwazo**, zinazofafanuliwa ndani ya **akiba ya uaminifu**, orodha iliyo na mifumo jozi ya mfumo pamoja na heshi zake. Vikwazo hivi vinahusu kila mfumo jozi unaoweza kutekelezwa ndani ya mfumo, na vinajumuisha seti ya **kanuni** zinazoeleza mahitaji ya **kuanzisha mfumo jozi fulani**. Kanuni hizo zinajumuisha vikwazo binafsi ambavyo mfumo jozi lazima utimize, vikwazo vya mchakato mzazi ambavyo mchakato mzazi wake lazima utimize, na vikwazo vinavyowajibika ambavyo huluki nyingine husika lazima zifuate​.<sup>[[1]](#references)[[4]](#references)</sup>

Utaratibu huu unajumuisha pia programu za wahusika wengine kupitia **Vikwazo vya Mazingira**, kuanzia macOS Sonoma, na kuwawezesha wasanidi programu kulinda programu zao kwa kubainisha **seti ya funguo na thamani za vikwazo vya mazingira.**<sup>[[5]](#references)</sup>

Unafafanua **vikwazo vya mazingira ya uzinduzi na vya maktaba** katika kamusi za vikwazo ambazo unazihifadhi katika **faili za orodha za sifa za `launchd`**, au katika faili **tofauti za orodha za sifa** unazotumia katika kutia sahihi msimbo.<sup>[[5]](#references)</sup>

Kuna aina 4 za vikwazo:

- **Vikwazo Binafsi**: Vikwazo vinavyotumika kwa mfumo jozi **unaotekelezwa** .
- **Mchakato Mzazi**: Vikwazo vinavyotumika kwa **mzazi wa mchakato** (kwa mfano, **`launchd`** inayoendesha huduma ya XPC)
- **Vikwazo vya Mchakato Unaowajibika**: Vikwazo vinavyotumika kwa **mchakato unaoita huduma** katika mawasiliano ya XPC
- **Vikwazo vya upakiaji wa maktaba**: Tumia vikwazo vya upakiaji wa maktaba kueleza kwa kuchagua msimbo unaoweza kupakiwa

Kwa hiyo, mchakato unapojaribu kuzindua mchakato mwingine — kwa kuita `execve(_:_:_:)` au `posix_spawn(_:_:_:_:_:_:)` — mfumo wa uendeshaji hukagua kama faili **linaloweza kutekelezwa** **linatimiza** **kizuizi chake binafsi**. Pia hukagua kama faili linaloweza kutekelezwa la **mchakato** **mzazi** **linatimiza** **kizuizi cha mzazi** cha faili linaloweza kutekelezwa, na kama faili linaloweza kutekelezwa la **mchakato** **unaowajibika** **linatimiza kizuizi cha mchakato unaowajibika** cha faili linaloweza kutekelezwa. Ikiwa mojawapo ya vikwazo hivi vya uzinduzi havitatimizwa, mfumo wa uendeshaji hauendeshi programu.

Ikiwa wakati wa kupakia maktaba sehemu yoyote ya **sharti la maktaba si kweli**, mchakato wako **hautapakia** maktaba hiyo.

## <span class="translation-source-anchor" id="lc-categories"></span>Kategoria za LC

LC huundwa na **ukweli** na **operesheni za kimantiki** (na, au...) zinazounganisha ukweli.

[**Ukweli ambao LC inaweza kutumia umeandikwa kwenye nyaraka**](https://developer.apple.com/documentation/security/defining_launch_environment_and_library_constraints). Kwa mfano:

- is-init-proc: Thamani ya Boolean inayoonyesha kama faili linaloweza kutekelezwa lazima liwe mchakato wa uanzishaji wa mfumo wa uendeshaji (`launchd`).
- is-sip-protected: Thamani ya Boolean inayoonyesha kama faili linaloweza kutekelezwa lazima lilindwe na System Integrity Protection (SIP).
- `on-authorized-authapfs-volume:` Thamani ya Boolean inayoonyesha kama mfumo wa uendeshaji ulipakia faili linaloweza kutekelezwa kutoka kwenye ujazo wa APFS ulioidhinishwa na kuthibitishwa.
- `on-authorized-authapfs-volume`: Thamani ya Boolean inayoonyesha ikiwa mfumo wa uendeshaji ulipakia faili-tekelezi kutoka kwenye ujazo wa APFS ulioidhinishwa na kuthibitishwa.
  - Ujazo wa Cryptexes
- `on-system-volume:`Thamani ya Boolean inayoonyesha ikiwa mfumo wa uendeshaji ulipakia faili-tekelezi kutoka kwenye ujazo wa mfumo ulioanzishwa kwa sasa.
  - Ndani ya /System...
- ...

Faili ya Apple inapotiwa sahihi, **hupewa kategoria ya LC** ndani ya **akiba ya uaminifu**.

- **Kategoria za LC za iOS 16** [**zimechambuliwa na kurekodiwa hapa**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056).<sup>[[6]](#references)</sup>
- **Kategoria za sasa za LC (macOS 14** - Somona) zimechambuliwa, na [**maelezo yake yanapatikana hapa**](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53).<sup>[[7]](#references)</sup>

Kwa mfano, Kategoria ya 1 ni:<sup>[[7]](#references)</sup>

```
Category 1:
        Self Constraint: (on-authorized-authapfs-volume || on-system-volume) && launch-type == 1 && validation-category == 1
        Parent Constraint: is-init-proc
```

- `(on-authorized-authapfs-volume || on-system-volume)`: Lazima iwe kwenye ujazo wa System au Cryptexes.
- `launch-type == 1`: Lazima iwe huduma ya mfumo (plist katika LaunchDaemons).
- `validation-category == 1`: Faili-tekelezi ya mfumo wa uendeshaji.
- `is-init-proc`: Launchd

### <span class="translation-source-anchor" id="reversing-lc-categories"></span>Kuchambua Kategoria za LC

Una maelezo zaidi [**kuhusu hili hapa**](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints), lakini kimsingi, hufafanuliwa katika **AMFI (AppleMobileFileIntegrity)**, kwa hiyo unahitaji kupakua Kifurushi cha Uendelezaji wa Kernel ili kupata **KEXT**. Alama zinazoanza na **`kConstraintCategory`** ndizo **muhimu** . Ukizitoa utapata mtiririko uliosimbwa kwa DER (ASN.1), ambao utahitaji kuufungua kwa kutumia [ASN.1 Decoder](https://holtstrom.com/michael/tools/asn1decoder.php) au maktaba ya python-asn1 na hati yake ya `dump.py`, [andrivet/python-asn1](https://github.com/andrivet/python-asn1/tree/master) ambayo itakupa mfuatano unaoeleweka zaidi.<sup>[[3]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="environment-constraints"></span>Vizuizi vya Mazingira

Hivi ni Vizuizi vya Uzinduzi vilivyowekwa katika **programu za wahusika wengine**. Msanidi anaweza kuchagua **ukweli** na **viendeshaji mantiki vya kutumia** katika programu yake ili kuzuia ufikiaji wake.

Inawezekana kuorodhesha Vizuizi vya Mazingira vya programu kwa kutumia:

```bash
codesign -d -vvvv app.app
```

## <span class="translation-source-anchor" id="trust-caches"></span>Akiba za Uaminifu

Katika **macOS** kuna akiba chache za uaminifu:

- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4`**
- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4`**
- **`/System/Library/Security/OSLaunchPolicyData`**

Na katika iOS inaonekana kuwa iko kwenye **`/usr/standalone/firmware/FUD/StaticTrustCache.img4`**.

> [!WARNING]
> Kwenye macOS inayotumia vifaa vya Apple Silicon, ikiwa faili ya Apple iliyotiwa sahihi haipo kwenye akiba ya uaminifu, AMFI itakataa kuipakia.

### <span class="translation-source-anchor" id="enumerating-trust-caches"></span>Kuhesabu Akiba za Uaminifu

Faili za akiba za uaminifu zilizotangulia ziko katika umbizo la **IMG4** na **IM4P**; IM4P ikiwa sehemu ya data ya ndani ya umbizo la IMG4.

Unaweza kutumia [**pyimg4**](https://github.com/m1stadev/PyIMG4) kutoa data ya ndani ya hifadhidata:

```bash
# Installation
python3 -m pip install pyimg4

# Extract payloads data
cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/BaseSystemTrustCache.img4 -p /tmp/BaseSystemTrustCache.im4p
pyimg4 im4p extract -i /tmp/BaseSystemTrustCache.im4p -o /tmp/BaseSystemTrustCache.data

cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/StaticTrustCache.img4 -p /tmp/StaticTrustCache.im4p
pyimg4 im4p extract -i /tmp/StaticTrustCache.im4p -o /tmp/StaticTrustCache.data

pyimg4 im4p extract -i /System/Library/Security/OSLaunchPolicyData -o /tmp/OSLaunchPolicyData.data
```

(Chaguo jingine linaweza kuwa kutumia zana ya [**img4tool**](https://github.com/tihmstar/img4tool), ambayo itaendesha hata kwenye M1 ingawa toleo hilo ni la zamani, na kwenye x86_64 ukiisakinisha katika maeneo yanayofaa).

Sasa unaweza kutumia zana ya [**trustcache**](https://github.com/CRKatri/trustcache) kupata maelezo katika umbizo linalosomeka:

```bash
# Install
wget https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_arm64
sudo mv ./trustcache_macos_arm64 /usr/local/bin/trustcache
xattr -rc /usr/local/bin/trustcache
chmod +x /usr/local/bin/trustcache

# Run
trustcache info /tmp/OSLaunchPolicyData.data | head
trustcache info /tmp/StaticTrustCache.data | head
trustcache info /tmp/BaseSystemTrustCache.data | head

version = 2
uuid = 35EB5284-FD1E-4A5A-9EFB-4F79402BA6C0
entry count = 969
0065fc3204c9f0765049b82022e4aa5b44f3a9c8 [none] [2] [1]
00aab02b28f99a5da9b267910177c09a9bf488a2 [none] [2] [1]
0186a480beeee93050c6c4699520706729b63eff [none] [2] [2]
0191be4c08426793ff3658ee59138e70441fc98a [none] [2] [3]
01b57a71112235fc6241194058cea5c2c7be3eb1 [none] [2] [2]
01e6934cb8833314ea29640c3f633d740fc187f2 [none] [2] [2]
020bf8c388deaef2740d98223f3d2238b08bab56 [none] [2] [3]
```

Akiba ya uaminifu hufuata muundo huu, kwa hiyo **kategoria ya LC iko katika safu wima ya 4**

```c
struct trust_cache_entry2 {
	uint8_t cdhash[CS_CDHASH_LEN];
	uint8_t hash_type;
	uint8_t flags;
	uint8_t constraintCategory;
	uint8_t reserved0;
} __attribute__((__packed__));
```

Kisha unaweza kutumia hati kama [**hii**](https://gist.github.com/xpn/66dc3597acd48a4c31f5f77c3cc62f30) kutoa data.

Kutokana na data hiyo unaweza kukagua programu zilizo na **thamani ya vizuizi vya uanzishaji ya `0`** , ambazo hazina vizuizi ([**angalia hapa**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056) ili kuona kila thamani inamaanisha nini).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="attack-mitigations"></span>Hatua za Kupunguza Mashambulizi

Vizuizi vya Uanzishaji vingepunguza mashambulizi kadhaa ya zamani kwa **kuhakikisha kwamba mchakato hautatekelezwa katika hali zisizotarajiwa:** Kwa mfano, kutoka maeneo yasiyotarajiwa au kwa kuanzishwa na mchakato mzazi usiotarajiwa (ikiwa launchd pekee ndiyo inapaswa kuuanzisha)

Zaidi ya hayo, Vizuizi vya Uanzishaji pia **hupunguza mashambulizi ya kushusha toleo.**

Hata hivyo, **havipunguzi matumizi mabaya ya kawaida ya XPC** , sindano za msimbo za **Electron** au **sindano za dylib** bila uthibitishaji wa maktaba (isipokuwa vitambulisho vya timu vinavyoweza kupakia maktaba vijulikane).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="xpc-daemon-protection"></span>Ulinzi wa Daemon ya XPC

Katika toleo la Sonoma, jambo muhimu ni **usanidi wa uwajibikaji** wa huduma ya XPC ya daemon. Huduma ya XPC inawajibika yenyewe, tofauti na hali ambapo mteja anayeunganisha ndiye anayewajibika. Jambo hili limeandikwa katika ripoti ya maoni FB13206884. Mpangilio huu unaweza kuonekana kuwa na dosari, kwa kuwa unaruhusu mwingiliano fulani na huduma ya XPC:

- **Kuanzisha Huduma ya XPC**: Ikiwa mpangilio huu unachukuliwa kuwa hitilafu, hauruhusu kuanzisha huduma ya XPC kupitia msimbo wa mshambulizi.
- **Kuunganisha kwenye Huduma Inayotumika**: Ikiwa huduma ya XPC tayari inaendeshwa (huenda ikiwa imewashwa na programu yake asilia), hakuna vizuizi vya kuunganishwa nayo.

Ingawa kuweka vizuizi kwenye huduma ya XPC kunaweza kusaidia kwa **kupunguza muda wa fursa za mashambulizi yanayoweza kutokea**, hakushughulikii tatizo kuu. Ili kuhakikisha usalama wa huduma ya XPC, kimsingi ni lazima **kuhakiki ipasavyo mteja anayeunganisha**. Hii ndiyo njia pekee ya kuimarisha usalama wa huduma hiyo. Pia, inafaa kutambua kwamba usanidi wa uwajibikaji uliotajwa unafanya kazi kwa sasa, jambo ambalo huenda lisilingane na muundo uliokusudiwa.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="electron-protection"></span>Ulinzi wa Electron

Hata kama inahitajika kwamba programu **ifunguliwe na LaunchService** (katika vizuizi vya michakato yake mzazi), hili linaweza kufanywa kwa kutumia **`open`** (ambayo inaweza kuweka vigeu vya mazingira) au kwa kutumia **API ya Launch Services** (ambapo vigeu vya mazingira vinaweza kubainishwa).<sup>[[3]](#references)</sup>

Kwa maelezo ya jumla kuhusu utaratibu wa MACF unaowezesha sifa za uzinduzi mahususi kwa sera, angalia [Sifa za uzinduzi za MACF mahususi kwa sera](macos-macf-mandatory-access-control-framework.md#policy-specific-spawn-attributes-as-a-macf-input).

### <span class="translation-source-anchor" id="cve-2025-43253---overriding-the-built-in-constraints-at-spawn-time"></span>CVE-2025-43253 - Kubatilisha vizuizi vilivyojengewa ndani wakati wa uzinduzi

Vizuizi vya uzinduzi (vinavyoitwa rasmi **mahitaji mepesi ya msimbo**, *LWCR*) vinatekelezwa na **sera ya AMFI MAC**. `posix_spawn` humruhusu mwitaji kupitisha blob yoyote kwa sera ya MAC kupitia **`posix_spawnattr_setmacpolicyinfo_np()`**, na AMFI ilikubali kamusi ya LWCR iliyotolewa na mwitaji kupitia njia hiyo. Hitilafu ilikuwa kwamba **vizuizi vilivyotolewa na mshambulizi vilichukua nafasi ya vile vilivyojengewa ndani kwenye mfumo wa jozi** badala ya kukaguliwa pamoja navyo:

- Unda kamusi ya vizuizi vya uzinduzi iliyo ndogo kabisa (hata tupu).
- Weka **kategoria ya kizuizi kuwa `127`**, thamani ambayo AMFI inaruhusu katika sifa za uzinduzi lakini **hailazimishi** — huandika tu kumbukumbu ya `Launch Constraint Violation (not enforcing)` badala ya kuzuia utekelezaji.
- Ipitishe kupitia sifa za uzinduzi, na mchakato huanzishwa katika muktadha ambao vizuizi vyake halisi vya mchakato/mzazi vingeukataza.

Baada ya marekebisho, **vyote viwili** vizuizi vilivyojengewa ndani na vile vilivyotolewa hukaguliwa, kwa hiyo kamusi iliyotolewa haiwezi tena kulegeza kizuizi kilichojengewa ndani.<sup>[[2]](#references)</sup>

> [!TIP]
> Huu ndio muundo wa jumla wa kutafuta unapokagua utekelezaji wa vizuizi: API inayoruhusu ingizo lisiloaminika *kutoa* sera mara nyingi huvutia kuchunguzwa pale injini ya sera inapochukulia thamani iliyotolewa kuwa mbadala badala ya sharti la ziada.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Lengo kando ya Bahari #OBTS v6.0 Siku ya 2 (Matangazo ya Moja kwa Moja)](https://youtu.be/f1HA5QhLQ7Y?t=24146)
- [2] [CVE-2025-43253: Kukwepa Vizuizi vya Uzinduzi kwenye macOS (wts.dev)](https://wts.dev/posts/bypassing-launch-constraints/)
- [3] [Uchambuzi wa Kina wa Vizuizi vya Uzinduzi na Mazingira - theevilbit](https://theevilbit.github.io/posts/launch_constraints_deep_dive/)
- [4] [Kwa nini programu ya mfumo au zana ya amri haiendeshwi? Vizuizi vya uzinduzi na akiba za uaminifu - The Eclectic Light Company](https://eclecticlight.co/2023/06/13/why-wont-a-system-app-or-command-tool-run-launch-constraints-and-trust-caches/)
- [5] [Linda programu yako ya Mac kwa vizuizi vya mazingira - WWDC23](https://developer.apple.com/videos/play/wwdc2023/10266/)
- [6] [Maelezo ya Vizuizi vya Uzinduzi vilivyoletwa katika iOS 16 (gist ya LinusHenze)](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)
- [7] [Vizuizi vya Uzinduzi vya macOS Sonoma (14) (gist ya theevilbit)](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)
- [8] [Zaidi ya LaunchAgents za zamani - maelezo yake yako hapa](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)
{{#include ../../../banners/hacktricks-training.md}}
