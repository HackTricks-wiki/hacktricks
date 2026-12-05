# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Viendelezi vya Kernel na Kernelcaches za macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Viendelezi vya kernel (Kexts) ni **vifurushi** vyenye kiendelezi cha **`.kext`** ambavyo **hupakiwa moja kwa moja kwenye nafasi ya kernel ya macOS**, na kutoa utendaji wa ziada kwa mfumo mkuu wa uendeshaji.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Hali ya kuacha kutumia na DriverKit / Viendelezi vya Mfumo  
Kuanzia **macOS Catalina (10.15)** , Apple ilitangaza KPI nyingi za zamani kuwa *zimepitwa na wakati* na kuanzisha mifumo ya **System Extensions na DriverKit** inayoendeshwa katika **nafasi ya mtumiaji**. Kuanzia **macOS Big Sur (11)** , mfumo wa uendeshaji *utakataa kupakia* viendelezi vya kernel vya wahusika wengine vinavyotegemea KPI zilizopitwa na wakati, isipokuwa kompyuta iwashwe katika hali ya **Usalama Uliopunguzwa** . Kwenye Apple Silicon, kuwezesha viendelezi vya kernel kunahitaji pia mtumiaji:

1. Awashe upya kwenye **Urejeshaji** → *Huduma ya Usalama wa Kuanzisha*.
2. Achague **Usalama Uliopunguzwa** na ateue **“Ruhusu usimamizi wa viendelezi vya kernel na mtumiaji kutoka kwa wasanidi waliotambuliwa”**.
3. Awashe upya na aidhinishe kiendelezi cha kernel kupitia **Mipangilio ya Mfumo → Faragha na Usalama**.

Viendeshi vya upande wa mtumiaji vilivyoandikwa kwa DriverKit/System Extensions **hupunguza kwa kiasi kikubwa eneo la mashambulizi** , kwa sababu hitilafu au uharibifu wa kumbukumbu huzuiliwa kwenye mchakato uliowekewa sanduku la mchanga badala ya nafasi ya kernel.<sup>[[1]](#references)</sup>  

> 📝 Kuanzia macOS Sequoia (15), Apple imeondoa kabisa KPI kadhaa za zamani za mitandao na USB – suluhisho pekee linalooana na matoleo yajayo kwa wauzaji ni kuhamia kwenye System Extensions.

### <span class="translation-source-anchor" id="requirements"></span>Mahitaji

Ni dhahiri kwamba jambo hili lina nguvu kiasi kwamba **kupakia kiendelezi cha kernel ni jambo gumu**. Haya ndiyo **masharti** ambayo kiendelezi cha kernel lazima kitimize ili kipakiwe:

- Wakati wa **kuingia kwenye hali ya urejeshaji**, ni lazima **kuruhusu viendelezi vya kernel** vipakiwe:

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Kiendelezi cha kernel lazima **kisainiwe kwa cheti cha kusaini msimbo wa kernel**, ambacho kinaweza **kutolewa na Apple pekee**. Apple itakagua kwa kina kampuni na sababu za kuhitaji cheti hicho.
- Kiendelezi cha kernel lazima pia **kithibitishwe na Apple**, ili Apple iweze kukikagua kama kina programu hasidi.
- Kisha, ni mtumiaji wa **root** pekee anayeweza **kupakia kiendelezi cha kernel** , na faili zilizo ndani ya kifurushi lazima **zimilikiwe na root**.
- Wakati wa mchakato wa kupakia, kifurushi lazima kiandaliwe katika **eneo lililolindwa lisilo la root**: `/Library/StagedExtensions` (linahitaji ruhusa ya `com.apple.rootless.storage.KernelExtensionManagement`).
- Mwishowe, wakati wa kujaribu kukipakia, mtumiaji [**atapokea ombi la uthibitisho**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) na, akilikubali, kompyuta lazima **iwashwe upya** ili kipakiwe.

### <span class="translation-source-anchor" id="loading-process"></span>Mchakato wa kupakia

Katika Catalina, mchakato ulikuwa hivi: Jambo la kuvutia ni kwamba mchakato wa **uthibitishaji** hufanyika katika **nafasi ya mtumiaji**. Hata hivyo, ni programu zilizo na ruhusa ya **`com.apple.private.security.kext-management`** pekee zinazoweza **kuiomba kernel ipakie kiendelezi**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. Kiolesura cha mstari wa amri cha **`kextutil`** **huanzisha** mchakato wa **uthibitishaji** kwa ajili ya kupakia kiendelezi
   - Itazungumza na **`kextd`** kwa kutuma kupitia **huduma ya Mach**.
2. **`kextd`** itakagua mambo kadhaa, kama vile **sahihi**
   - Itazungumza na **`syspolicyd`** ili **kuangalia** ikiwa kiendelezi kinaweza **kupakiwa**.
3. **`syspolicyd`** **itamwomba** **mtumiaji** ikiwa kiendelezi hakijawahi kupakiwa hapo awali.
   - **`syspolicyd`** itaripoti matokeo kwa **`kextd`**
4. **`kextd`** hatimaye itaweza **kuiambia kernel ipakie** kiendelezi

Ikiwa **`kextd`** haipatikani, **`kextutil`** inaweza kufanya ukaguzi huohuo.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Uorodheshaji na usimamizi (kext zilizopakiwa)

`kextstat` ilikuwa zana ya zamani, lakini **haitumiki tena** katika matoleo ya hivi karibuni ya macOS. Kiolesura cha kisasa ni **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Sintaksia ya zamani bado inapatikana kwa marejeleo:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect` inaweza pia kutumiwa **kumwaga yaliyomo kwenye Mkusanyiko wa Kernel (KC)** au kuthibitisha kuwa kext hutatua vitegemezi vyote vya alama:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## Kernelcache

> [!CAUTION]
> Ingawa viendelezi vya kernel vinatarajiwa kuwa katika `/System/Library/Extensions/`, ukienda kwenye folda hii **hutapata faili yoyote ya binary**. Hii ni kwa sababu ya **kernelcache** , na ili kubadilisha uhandisi wa `.kext` moja, unahitaji kutafuta njia ya kuipata.

**kernelcache** ni **toleo la kernel ya XNU lililokusanywa na kuunganishwa mapema**, pamoja na **viendeshi** muhimu vya vifaa na **viendelezi vya kernel**. Huhifadhiwa katika umbizo **lililobanwa** na hubanuliwa hadi kwenye kumbukumbu wakati wa mchakato wa kuwasha. Kernelcache huwezesha **muda mfupi zaidi wa kuwasha** kwa kuwa na toleo la kernel na viendeshi muhimu lililo tayari kutumika, na hivyo kupunguza muda na rasilimali ambazo zingetumika kupakia na kuunganisha vipengele hivi kwa nguvu wakati wa kuwasha.

Faida kuu za kernelcache ni **kasi ya upakiaji** na kwamba moduli zote huunganishwa mapema (hakuna kikwazo cha muda wa upakiaji). Na mara moduli zote zinapounganishwa mapema, KXLD inaweza kuondolewa kwenye kumbukumbu ili **XNU isiweze kupakia KEXT mpya.**

> [!TIP]
> Zana ya [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) husimbua kontena za AEA za Apple (Apple Encrypted Archive / mali za AEA) — umbizo la kontena lililosimbwa ambalo Apple hutumia kwa mali za OTA na baadhi ya vipande vya IPSW — na inaweza kutoa kumbukumbu ya msingi ya .dmg/mali ambayo unaweza kisha kuitoa kwa kutumia zana za aastuff zilizotolewa.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Kernelcache ya ndani
  
Katika iOS iko katika **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** ; katika macOS unaweza kuipata kwa kutumia: **`find / -name "kernelcache" 2>/dev/null`** \
Katika hali yangu, niliipata katika macOS hapa:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Pata pia hapa [**kernelcache ya toleo la 14 yenye alama**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Imebanwa kwa IMG4 / BVX2 (LZFSE)

Umbizo la faili la IMG4 ni umbizo la kontena linalotumiwa na Apple katika vifaa vyake vya iOS na macOS kwa **kuhifadhi na kuthibitisha programu dhibiti** na vipengele vyake (kama vile **kernelcache**). Umbizo la IMG4 linajumuisha kichwa na lebo kadhaa zinazofungasha vipande tofauti vya data, ikiwemo data halisi (kama kernel au bootloader), sahihi ya kidijitali na seti ya sifa za manifest. Umbizo hili hutumia uthibitishaji wa kriptografia, na kuwezesha kifaa kuthibitisha uhalisi na ukamilifu wa sehemu ya firmware kabla ya kuiendesha.

Kwa kawaida huundwa na vipengele vifuatavyo:

- **Mzigo (IM4P)**:
  - Mara nyingi hubanwa (LZFSE4, LZSS, …)
  - Huweza kusimbwa kwa njia fiche kwa hiari
- **Manifesti (IM4M)**:
  - Ina Sahihi ya Kidijitali
  - Kamusi ya ziada ya Jozi za Ufunguo/Thamani
- **Maelezo ya Urejeshaji (IM4R)**:
  - Pia inajulikana kama APNonce
  - Huzuia kurudia baadhi ya masasisho
  - HIARI: Kwa kawaida haipatikani

Decompress faili ya Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Disarm hutambua alama za kernel

**`Disarm`** huwezesha kutambua alama za utendaji kwenye kernelcache kwa kutumia vilinganishi. Vilinganishi hivi ni sheria rahisi za ruwaza (mistari ya maandishi) zinazoielekeza disarm jinsi ya kutambua na kuweka kiotomatiki alama kwenye utendaji, hoja na mifuatano ya panic/log ndani ya faili ya binary.

Kwa hiyo, kimsingi unaonyesha mfuatano unaotumiwa na utendaji, na disarm itautafuta na **kuuwekea alama**.

Unaweza kupata baadhi ya `xnu.matchers` katika [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) kwenye sehemu ya **`Matchers`** . Unaweza pia kuunda vilinganishi vyako mwenyewe.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Pakua

**IPSW (Programu ya iPhone/iPad)** ni umbizo la kifurushi cha firmware la Apple linalotumika kurejesha vifaa, kusasisha na kusambaza vifurushi kamili vya firmware. Miongoni mwa mambo mengine, kina **kernelcache**.

- [**GitHub ya KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

Katika [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) unaweza kupata vifaa vyote vya utatuzi wa kernel. Unaweza kukipakua, kukipachika, kukifungua kwa kutumia zana ya [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), kufikia folda ya **`.kext`** na **kukitoa**.

Kikague ili kutafuta alama kwa kutumia:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Wakati fulani Apple hutoa **kernelcache** yenye **alama za utatuzi**. Unaweza kupakua baadhi ya firmware zenye alama za utatuzi kwa kufuata viungo vilivyo kwenye kurasa hizo. Firmware hizo zitakuwa na **kernelcache** pamoja na faili nyingine.

Ili **kutoa** akiba ya kernel unaweza kufanya hivi:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Chaguo jingine la **kutoa** faili ni kuanza kwa kubadilisha kiendelezi kutoka `.ipsw` hadi `.zip` kisha **kufungua** faili hiyo.

Baada ya kutoa firmware utapata faili kama hii: **`kernelcache.release.iphone14`**. Iko katika umbizo la **IMG4** ; unaweza kutoa maelezo muhimu kwa kutumia:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Kukagua kernelcache

Angalia kama kernelcache ina alama za utatuzi kwa kutumia

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Kwa hili sasa tunaweza **kutoa viendelezi vyote** au **kile unachokipenda:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Athari za kiusalama za hivi karibuni na mbinu za kuzitumia

| Mwaka | CVE | Muhtasari |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Hitilafu ya kimantiki katika **`storagekitd`** ilimwezesha mshambuliaji wa *root* kusajili kifurushi hasidi cha mfumo wa faili, ambacho hatimaye kilipakia **kext isiyosainiwa**, **kikakwepa Ulinzi wa Uadilifu wa Mfumo (SIP)** na kuwezesha rootkit kudumu kwenye mfumo. Ilizibwa katika macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Daemon ya usakinishaji yenye ruhusa `com.apple.rootless.install` inaweza kutumiwa vibaya kutekeleza hati zozote za baada ya usakinishaji, kuzima SIP na kupakia kext zozote. <sup>[[3]](#references)</sup> |

**Mambo muhimu kwa washiriki wa timu nyekundu**

1. **Tafuta daemon zilizopewa ruhusa (`codesign -dvv /path/bin | grep entitlements`) zinazoingiliana na Disk Arbitration, Installer au Kext Management.**  
2. **Kutumia vibaya njia za kukwepa SIP karibu kila mara hutoa uwezo wa kupakia kext → utekelezaji wa msimbo wa kernel**.

**Vidokezo vya kujilinda**

*Weka SIP ikiwa imewashwa*, fuatilia miito ya `kmutil load`/`kmutil create -n aux` kutoka kwa programu zisizo za Apple na utoe tahadhari panapoandikwa kwenye `/Library/Extensions`. Matukio ya Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` hutoa mwonekano wa karibu wa wakati halisi.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Utatuzi wa hitilafu za kernel na kext za macOS

Mtiririko wa kazi unaopendekezwa na Apple ni kuunda **Kernel Debug Kit (KDK)** inayolingana na build inayoendeshwa, kisha kuunganisha **LLDB** kupitia kipindi cha mtandao cha **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Utatuzi wa mara moja wa ndani wa hitilafu ya panic

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Utatuzi wa moja kwa moja wa mbali kutoka Mac nyingine

1. Pakua na usakinishe toleo halisi la **KDK** la mashine lengwa.
2. Unganisha Mac lengwa na Mac mwenyeji kwa kutumia **kebo ya USB-C au Thunderbolt**.
3. Kwenye **lengwa**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Kwenye **mwenyeji**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Kuunganisha LLDB kwenye kext mahususi iliyopakiwa

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP hutoa kiolesura cha **kusoma pekee** . Kwa ajili ya uwekaji wa zana za uchunguzi unaobadilika, utahitaji kurekebisha binary iliyo kwenye diski, kutumia **uunganishaji wa hook kwenye kitendakazi cha kernel** (kwa mfano, `mach_override`), au kuhamishia kiendeshi kwenye **hypervisor** ili kupata uwezo kamili wa kusoma/kuandika.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Usalama wa DriverKit kwa macOS - Mwongozo wa Usalama wa Jukwaa la Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Kuchanganua CVE-2024-44243, njia ya kukwepa Ulinzi wa Uadilifu wa Mfumo wa macOS kupitia viendelezi vya kernel - Blogu ya Usalama ya Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft yagundua athari mpya ya macOS, Shrootless, inayoweza kukwepa Ulinzi wa Uadilifu wa Mfumo - Blogu ya Usalama ya Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
