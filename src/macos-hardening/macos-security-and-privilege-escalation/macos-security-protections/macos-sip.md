# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="maelezo-ya-msingi"></span><span class="translation-source-anchor" id="basic-information"></span>**Taarifa za Msingi**

**System Integrity Protection (SIP)** katika macOS ni utaratibu ulioundwa kuzuia hata watumiaji wenye mamlaka ya juu zaidi kufanya mabadiliko yasiyoidhinishwa kwenye folda muhimu za mfumo. Kipengele hiki kina jukumu muhimu katika kudumisha uadilifu wa mfumo kwa kuzuia vitendo kama vile kuongeza, kurekebisha au kufuta faili katika maeneo yaliyolindwa. Folda kuu zinazolindwa na SIP ni pamoja na:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Sheria zinazoongoza tabia ya SIP zimefafanuliwa katika faili ya usanidi iliyoko kwenye **`/System/Library/Sandbox/rootless.conf`**. Ndani ya faili hii, njia zinazoanza na kinyota (\*) zimeainishwa kuwa vighairi vya vizuizi vikali vya SIP vinavyotumika kwa ujumla.

Fikiria mfano ulio hapa chini:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Kipande hiki kinaashiria kwamba ingawa SIP kwa ujumla hulinda saraka ya **`/usr`**, kuna saraka ndogo mahususi (`/usr/libexec/cups`, `/usr/local`, na `/usr/share/man`) ambamo marekebisho yanaruhusiwa, kama inavyoonyeshwa na kinyota (\*) kilicho kabla ya njia hizo.

Ili kuthibitisha kama saraka au faili inalindwa na SIP, unaweza kutumia amri ya **`ls -lOd`** kuangalia kama kuna alama ya **`restricted`** au **`sunlnk`**. Kwa mfano:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

Katika hali hii, bendera ya **`sunlnk`** inaashiria kuwa saraka ya `/usr/libexec/cups` yenyewe **haiwezi kufutwa**, ingawa faili ndani yake zinaweza kuundwa, kurekebishwa au kufutwa.

Kwa upande mwingine:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Hapa, alama ya **`restricted`** inaonyesha kuwa saraka ya `/usr/libexec` inalindwa na SIP. Katika saraka inayolindwa na SIP, faili haziwezi kuundwa, kurekebishwa au kufutwa.

Zaidi ya hayo, ikiwa faili ina **attribute** iliyopanuliwa ya **`com.apple.rootless`**, faili hiyo pia **italindwa na SIP**.

> [!TIP]
> Kumbuka kuwa hook ya **Sandbox** **`hook_vnode_check_setextattr`** huzuia jaribio lolote la kurekebisha attribute iliyopanuliwa **`com.apple.rootless`.**

**SIP pia huzuia vitendo vingine vya root** kama vile:

- Kupakia kernel extensions zisizoaminika
- Kupata task-ports za michakato iliyosainiwa na Apple
- Kurekebisha vigezo vya NVRAM
- Kuruhusu utatuzi wa kernel

Chaguo huhifadhiwa katika kigezo cha nvram kama bitflag (`csr-active-config` kwenye Intel na `lp-sip0` husomwa kutoka kwenye Device Tree iliyowashwa kwa ARM). Unaweza kupata flag hizo kwenye msimbo wa chanzo wa XNU katika `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Hali ya SIP

Unaweza kuangalia kama SIP imewashwa kwenye mfumo wako kwa kutumia amri ifuatayo:

```bash
csrutil status
```

Ikiwa unahitaji kuzima SIP, lazima uwashe upya kompyuta yako katika hali ya urejeshaji (kwa kubonyeza Command+R wakati wa kuwasha), kisha utekeleze amri ifuatayo:

```bash
csrutil disable
```

Ikiwa ungependa SIP iendelee kuwezeshwa lakini uondoe ulinzi wa utatuzi, unaweza kufanya hivyo kwa:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Vizuizi Vingine

- **Huzuia kupakia viendelezi vya kernel visivyosainiwa** (kexts), na kuhakikisha kuwa ni viendelezi vilivyothibitishwa pekee vinavyoingiliana na kernel ya mfumo.
- **Huzuia utatuzi wa hitilafu** katika michakato ya mfumo wa macOS, na kulinda vipengele vya msingi vya mfumo dhidi ya ufikiaji na marekebisho yasiyoidhinishwa.
- **Huzuia zana** kama vile dtrace kukagua michakato ya mfumo, na kulinda zaidi uadilifu wa utendakazi wa mfumo.

[**Pata maelezo zaidi kuhusu SIP katika hotuba hii**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)**.**<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Entitlements zinazohusiana na SIP**

- `com.apple.rootless.xpc.bootstrap`: Kudhibiti launchd
- `com.apple.rootless.install[.heritable]`: Kufikia mfumo wa faili
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Kusimamia UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: Uwezo wa kusanidi XPC
- `com.apple.rootless.xpc.effective-root`: Root kupitia launchd XPC
- `com.apple.rootless.restricted-block-devices`: Kufikia vifaa vya block ghafi
- `com.apple.rootless.internal.installer-equivalent`: Ufikiaji usio na vizuizi wa mfumo wa faili
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Ufikiaji kamili wa NVRAM
- `com.apple.rootless.storage.label`: Kurekebisha faili zilizozuiwa na xattr ya com.apple.rootless yenye lebo husika
- `com.apple.rootless.volume.VM.label`: Kudumisha ubadilishaji wa VM kwenye volume

## <span class="translation-source-anchor" id="sip-bypasses"></span>Mbinu za Kukwepa SIP

Kukwepa SIP humwezesha mshambulizi:

- **Kufikia Data ya Mtumiaji**: Kusoma data nyeti ya mtumiaji kama vile barua pepe, ujumbe na historia ya Safari kutoka akaunti zote za watumiaji.
- **Kukwepa TCC**: Kudhibiti moja kwa moja hifadhidata ya TCC (Transparency, Consent, and Control) ili kutoa ufikiaji usioidhinishwa kwa kamera ya wavuti, maikrofoni na rasilimali nyingine.
- **Kuweka Uendelevu**: Kuweka programu hasidi katika maeneo yanayolindwa na SIP, na kuifanya iwe sugu dhidi ya kuondolewa, hata kwa kutumia haki za root. Hii pia inajumuisha uwezekano wa kuchezea Malware Removal Tool (MRT).
- **Kupakia Viendelezi vya Kernel**: Ingawa kuna ulinzi wa ziada, kukwepa SIP hurahisisha mchakato wa kupakia viendelezi vya kernel visivyosainiwa.

### <span class="translation-source-anchor" id="installer-packages"></span>Vifurushi vya Kisakinishi

**Vifurushi vya kisakinishi vilivyosainiwa kwa cheti cha Apple** vinaweza kukwepa ulinzi wake. Hii inamaanisha kuwa hata vifurushi vilivyosainiwa na wasanidi programu wa kawaida vitazuiwa iwapo vitajaribu kurekebisha saraka zinazolindwa na SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Faili ya SIP isiyokuwepo

Mwanya mmoja unaowezekana ni kwamba ikiwa faili imeainishwa katika **`rootless.conf` lakini haipo kwa sasa**, inaweza kuundwa. Programu hasidi inaweza kutumia fursa hii **kuweka uendelevu** kwenye mfumo. Kwa mfano, programu hasidi inaweza kuunda faili ya .plist katika `/System/Library/LaunchDaemons` ikiwa imeorodheshwa katika `rootless.conf` lakini haipo.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Entitlement **`com.apple.rootless.install.heritable`** huruhusu kukwepa SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Iligunduliwa kuwa iliwezekana **kubadilisha kifurushi cha kisakinishi baada ya mfumo kuthibitisha sahihi yake ya msimbo**, kisha mfumo ungesakinisha kifurushi hasidi badala ya kile cha awali. Kwa kuwa vitendo hivi vilitekelezwa na **`system_installd`**, vingeruhusu kukwepa SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Ikiwa kifurushi kilisakinishwa kutoka kwenye picha iliyowekwa (mounted image) au hifadhi ya nje, **kisakinishi** kinge**endesha** programu ya binary kutoka kwenye **mfumo huo wa faili** (badala ya eneo linalolindwa na SIP), na hivyo kufanya **`system_installd`** iendeshe programu ya binary yoyote.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Watafiti wa chapisho hili la blogu**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) waligundua udhaifu katika utaratibu wa macOS wa System Integrity Protection (SIP), uliopewa jina la udhaifu wa ‘Shrootless’. Udhaifu huu unahusu daemon ya **`system_installd`**, ambayo ina entitlement, **`com.apple.rootless.install.heritable`**, inayoruhusu michakato yake yote ya watoto kukwepa vizuizi vya mfumo wa faili vya SIP.<sup>[[4]](#references)</sup>

Daemon ya **`system_installd`** husakinisha vifurushi vilivyosainiwa na **Apple**.

Watafiti waligundua kuwa wakati wa kusakinisha kifurushi kilichosainiwa na Apple (faili ya .pkg), **`system_installd`** **huendesha** hati zozote za **baada ya usakinishaji** zilizojumuishwa kwenye kifurushi. Hati hizi huendeshwa na shell chaguomsingi, **`zsh`**, ambayo **huendesha** kiotomatiki amri kutoka kwenye faili ya **`/etc/zshenv`**, ikiwa ipo, hata katika hali isiyoingiliana. Washambuliaji wangeweza kutumia tabia hii vibaya: kwa kuunda faili hasidi ya `/etc/zshenv` na kusubiri **`system_installd` iitishe `zsh`**, wangeweza kutekeleza shughuli zozote kwenye kifaa.<sup>[[4]](#references)</sup>

Zaidi ya hayo, iligunduliwa kuwa **`/etc/zshenv` inaweza kutumiwa kama mbinu ya jumla ya kushambulia**, si kwa kukwepa SIP pekee. Wasifu wa kila mtumiaji una faili ya `~/.zshenv`, ambayo hufanya kazi kwa njia sawa na `/etc/zshenv` lakini haihitaji ruhusa za root. Faili hii inaweza kutumiwa kama njia ya kudumisha uwepo, ikianzishwa kila mara `zsh` inapoanza, au kama njia ya kuongeza marupurupu. Ikiwa mtumiaji msimamizi ataongeza marupurupu hadi root kwa kutumia `sudo -s` au `sudo <command>`, faili ya `~/.zshenv` itaanzishwa, na hivyo kuongeza marupurupu hadi root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

Katika [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) iligunduliwa kuwa mchakato huo huo wa **`system_installd`** bado ungeweza kutumiwa vibaya kwa sababu ulikuwa ukiweka **hati ya baada ya usakinishaji ndani ya folda yenye jina nasibu, iliyolindwa na SIP, ndani ya `/tmp`**. Jambo ni kwamba **`/tmp` yenyewe hailindwi na SIP**, kwa hiyo iliwezekana **kuweka** **picha pepe** juu yake; kisha **kisakinishi** kingeweka humo **hati ya baada ya usakinishaji**, kinge**ondoa** picha pepe, kinge**unda upya** **folda** zote, na **kuongeza** hati ya **baada ya usakinishaji** iliyo na **payload** ya kutekelezwa.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[Zana ya fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Udhaifu uligunduliwa ambapo **`fsck_cs`** ilipotoshwa na kusababisha kuharibika kwa faili muhimu, kutokana na uwezo wake wa kufuata **viungo vya ishara**. Hasa, washambuliaji walitengeneza kiungo kutoka _`/dev/diskX`_ kwenda kwenye faili ya `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Kuendesha **`fsck_cs`** kwenye _`/dev/diskX`_ kulisababisha kuharibika kwa `Info.plist`. Uadilifu wa faili hii ni muhimu kwa SIP (System Integrity Protection) ya mfumo wa uendeshaji, ambayo hudhibiti upakiaji wa viendelezi vya kernel. Mara faili hiyo inapoharibika, uwezo wa SIP wa kusimamia vizuizi vya kernel hudhoofika.<sup>[[6]](#references)</sup>

Amri za kutumia vibaya udhaifu huu ni:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Unyonyaji wa udhaifu huu una madhara makubwa. Faili ya `Info.plist`, ambayo kwa kawaida husimamia ruhusa za viendelezi vya kernel, huwa haina athari tena. Hii inajumuisha kutoweza kuzuia viendelezi fulani, kama vile `AppleHWAccess.kext`. Kwa hiyo, mfumo wa udhibiti wa SIP unapokuwa haufanyi kazi, kiendelezi hiki kinaweza kupakiwa, na hivyo kutoa ufikiaji wa kusoma na kuandika RAM ya mfumo bila idhini.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-juu-ya-folda-zinazolindwa-na-sip"></span><span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Weka mfumo wa faili juu ya folda zinazolindwa na SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Iliwezekana kuweka mfumo mpya wa faili juu ya **folda zinazolindwa na SIP ili kukwepa ulinzi**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Kukwepa kisasishaji (2016)](https://objective-see.org/blog/blog_0x14.html)

Mfumo umewekwa kuwasha kutoka kwenye taswira ya diski ya kisakinishi iliyopachikwa ndani ya `Install macOS Sierra.app` ili kuboresha mfumo wa uendeshaji, kwa kutumia huduma ya `bless`. Amri iliyotumiwa ni kama ifuatavyo:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Usalama wa mchakato huu unaweza kuhatarishwa ikiwa mshambulizi atabadilisha picha ya uboreshaji (`InstallESD.dmg`) kabla ya kuwasha mfumo. Mbinu hii inahusisha kubadilisha kipakiaji chenye nguvu (dyld) na toleo hasidi (`libBaseIA.dylib`). Ubadilishaji huu husababisha msimbo wa mshambulizi kutekelezwa kisakinishi kinapoanzishwa.<sup>[[7]](#references)</sup>

Msimbo wa mshambulizi hupata udhibiti wakati wa mchakato wa uboreshaji, ukitumia vibaya imani ya mfumo kwa kisakinishi. Shambulio huendelea kwa kubadilisha picha ya `InstallESD.dmg` kupitia method swizzling, likilenga hasa method ya `extractBootBits`. Hii huruhusu msimbo hasidi kudungwa kabla picha ya diski haijatumiwa.<sup>[[7]](#references)</sup>

Zaidi ya hayo, ndani ya `InstallESD.dmg` kuna `BaseSystem.dmg`, ambayo hutumika kama mfumo wa faili wa msingi wa msimbo wa uboreshaji. Kuingiza maktaba yenye nguvu ndani yake huruhusu msimbo hasidi kufanya kazi ndani ya mchakato unaoweza kubadilisha faili za kiwango cha OS, na hivyo kuongeza kwa kiasi kikubwa uwezekano wa mfumo kuhujumiwa.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

Katika mazungumzo haya kutoka [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk), inaonyeshwa jinsi **`systemmigrationd`** (inayoweza kukwepa SIP) inavyotekeleza hati ya **bash** na hati ya **perl**, ambazo zinaweza kutumiwa vibaya kupitia vigezo vya mazingira **`BASH_ENV`** na **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Kama ilivyo [**fafanuliwa kwa kina katika chapisho hili la blogu**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), hati ya `postinstall` kutoka kwa vifurushi vya `InstallAssistant.pkg` iliruhusiwa kutekelezwa:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

na iliwezekana kuunda symlink katika `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` ambayo ingemwezesha mtumiaji **kuondoa vizuizi kwa faili yoyote, na kukwepa ulinzi wa SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Entitlement **`com.apple.rootless.install`** huruhusu kukwepa SIP

Entitlement `com.apple.rootless.install` inajulikana kwa kukwepa System Integrity Protection (SIP) kwenye macOS. Hili lilitajwa hasa kuhusiana na [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

Katika kisa hiki mahususi, huduma ya mfumo ya XPC iliyo katika `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` ina entitlement hii. Hii huwezesha mchakato unaohusiana kukwepa vizuizi vya SIP. Zaidi ya hayo, huduma hii ina mbinu inayoruhusu kuhamisha faili bila kutekeleza hatua zozote za usalama.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Picha za Mfumo Zilizofungwa

Picha za Mfumo Zilizofungwa ni kipengele kilichoanzishwa na Apple katika **macOS Big Sur (macOS 11)** kama sehemu ya utaratibu wake wa **System Integrity Protection (SIP)** ili kuongeza safu nyingine ya usalama na uthabiti wa mfumo. Kimsingi, ni matoleo ya sauti ya mfumo yaliyo ya kusomeka tu.

Huu hapa ni ufafanuzi wa kina zaidi:

1. **Mfumo Usio Badilika**: Picha za Mfumo Zilizofungwa hufanya sauti ya mfumo wa macOS kuwa “isiyobadilika”, kumaanisha kwamba haiwezi kurekebishwa. Hili huzuia mabadiliko yoyote yasiyoidhinishwa au ya bahati mbaya kwenye mfumo ambayo yanaweza kuhatarisha usalama au uthabiti wa mfumo.
2. **Masasisho ya Programu ya Mfumo**: Unaposakinisha masasisho au visasisho vya macOS, macOS huunda picha mpya ya mfumo. Sauti ya kuwashia ya macOS hutumia **APFS (Apple File System)** kisha kubadilisha hadi picha hii mpya. Mchakato mzima wa kutumia masasisho huwa salama zaidi na wa kutegemewa zaidi kwa sababu mfumo unaweza kurudi kwenye picha ya awali iwapo jambo fulani litakwenda vibaya wakati wa usasishaji.
3. **Utenganishaji wa Data**: Kwa kushirikiana na dhana ya kutenganisha sauti ya Data na sauti ya Mfumo iliyoanzishwa katika macOS Catalina, kipengele cha Picha ya Mfumo Iliyofungwa huhakikisha kwamba data na mipangilio yako yote huhifadhiwa kwenye sauti tofauti ya “**Data**”. Utenganishaji huu hufanya data yako iwe huru na mfumo, jambo linalorahisisha mchakato wa masasisho ya mfumo na kuimarisha usalama wa mfumo.

Kumbuka kwamba macOS hudhibiti picha hizi kiotomatiki na hazichukui nafasi ya ziada kwenye diski yako, kutokana na uwezo wa APFS wa kushiriki nafasi. Ni muhimu pia kutambua kwamba picha hizi ni tofauti na **picha za Time Machine**, ambazo ni nakala rudufu za mfumo mzima zinazoweza kufikiwa na mtumiaji.

### <span class="translation-source-anchor" id="kagua-snapshots"></span><span class="translation-source-anchor" id="check-snapshots"></span>Kukagua Picha

Amri **`diskutil apfs list`** huorodhesha **maelezo ya sauti za APFS** na mpangilio wake:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

Katika matokeo yaliyotangulia, inawezekana kuona kwamba **maeneo yanayoweza kufikiwa na mtumiaji** yamewekwa chini ya `/System/Volumes/Data`.

Zaidi ya hayo, **snapshot ya volume ya Mfumo ya macOS** imewekwa kwenye `/` na **imefungwa** (imesainiwa kwa njia ya kriptografia na OS). Kwa hiyo, SIP ikikwepwa na snapshot hiyo ikabadilishwa, **OS haitawasha tena**.

Pia inawezekana **kuthibitisha kwamba seal imewashwa** kwa kutekeleza:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Zaidi ya hayo, diski ya snapshot pia imewekwa katika hali ya **kusoma tu**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [SyScan360 - Stefan Esser - OS X El Capitan ikizamisha S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blogu ya Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: Hitilafu tatu za mantiki za "Unauthd" ftw! - Blogu ya Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft yagundua udhaifu mpya wa macOS, Shrootless, ambao unaweza kukwepa System Integrity Protection](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Uchambuzi wa Kiufundi: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Usalama wa rootless wa Apple usio na matunda umevunjwa na msimbo unaotoshea kwenye tweet - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Kukwepa System Integrity Protection ya Apple - Blogu ya Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Kupata Kipandauso - Njia ya kipekee ya kukwepa SIP kwenye MacOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple inapunguza athari za kiusalama katika hati za usakinishaji - Blogu ya Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: POC ya kukwepa SIP inaweza hata kutoshea kwenye tweet](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
