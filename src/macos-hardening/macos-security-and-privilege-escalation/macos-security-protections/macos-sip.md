# macOS SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Maelezo ya Msingi**

**Ulinzi wa Uadilifu wa Mfumo (SIP)** katika macOS ni utaratibu ulioundwa kuzuia hata watumiaji wenye haki za juu zaidi kufanya mabadiliko yasiyoidhinishwa kwenye folda muhimu za mfumo. Kipengele hiki kina jukumu muhimu katika kudumisha uadilifu wa mfumo kwa kuzuia vitendo kama vile kuongeza, kurekebisha au kufuta faili katika maeneo yaliyolindwa. Folda kuu zinazolindwa na SIP ni pamoja na:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Sheria zinazoongoza tabia ya SIP zimefafanuliwa katika faili ya usanidi iliyoko **`/System/Library/Sandbox/rootless.conf`**. Ndani ya faili hii, njia zinazoanza kwa kinyota (\*) hutajwa kuwa vighairi vya vizuizi vikali vya SIP.

Fikiria mfano ulio hapa chini:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Kipande hiki kinaonyesha kwamba ingawa SIP kwa ujumla hulinda saraka ya **`/usr`** , kuna saraka ndogo maalum (`/usr/libexec/cups`, `/usr/local`, na `/usr/share/man`) ambamo mabadiliko yanaruhusiwa, kama inavyoonyeshwa na kinyota (\*) kilicho kabla ya njia zake.

Ili kuthibitisha ikiwa saraka au faili inalindwa na SIP, unaweza kutumia amri ya **`ls -lOd`** kuangalia kama kuna alama ya **`restricted`** au **`sunlnk`** . Kwa mfano:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

Katika hali hii, alama ya **`sunlnk`** inaashiria kuwa saraka ya `/usr/libexec/cups` yenyewe **haiwezi kufutwa**, ingawa faili zilizomo zinaweza kuundwa, kurekebishwa au kufutwa.

Kwa upande mwingine:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Hapa, alama ya **`restricted`** inaonyesha kuwa saraka ya `/usr/libexec` inalindwa na SIP. Katika saraka iliyolindwa na SIP, faili haziwezi kuundwa, kurekebishwa au kufutwa.

Zaidi ya hayo, ikiwa faili ina **`com.apple.rootless`** kama **sifa** iliyopanuliwa, faili hiyo pia **italindwa na SIP**.

> [!TIP]
> Kumbuka kwamba kichochezi cha **Sandbox** **`hook_vnode_check_setextattr`** huzuia jaribio lolote la kurekebisha sifa iliyopanuliwa ya **`com.apple.rootless`.**

**SIP pia huzuia vitendo vingine vya root** kama vile:

- Kupakia viendelezi vya kernel visivyoaminika
- Kupata milango ya kazi (task-ports) ya michakato iliyotiwa saini na Apple
- Kurekebisha vigezo vya NVRAM
- Kuruhusu utatuzi wa kernel

Chaguo huhifadhiwa katika kigezo cha nvram kama bitflag (`csr-active-config` kwenye Intel, na `lp-sip0` husomwa kutoka kwenye Device Tree iliyoanzishwa kwa ARM). Unaweza kupata alama hizo katika msimbo chanzo wa XNU kwenye `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Hali ya SIP

Unaweza kuangalia kama SIP imewezeshwa kwenye mfumo wako kwa kutumia amri ifuatayo:

```bash
csrutil status
```

Ikiwa unahitaji kuzima SIP, lazima uwashe upya kompyuta yako katika hali ya urejeshaji (kwa kubonyeza Command+R wakati wa kuwasha), kisha utekeleze amri ifuatayo:

```bash
csrutil disable
```

Ikiwa ungependa kuacha SIP ikiwa imewezeshwa lakini uondoe ulinzi wa utatuzi, unaweza kufanya hivyo kwa:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Vizuizi Vingine

- **Huzuia kupakia viendelezi vya kernel ambavyo havijasainiwa** (kexts), na kuhakikisha kuwa viendelezi vilivyothibitishwa pekee ndivyo vinavyoingiliana na kernel ya mfumo.
- **Huzuia utatuzi** wa michakato ya mfumo wa macOS, na kulinda vipengele muhimu vya mfumo dhidi ya ufikiaji na marekebisho yasiyoidhinishwa.
- **Huzuia zana** kama dtrace kukagua michakato ya mfumo, na hivyo kulinda zaidi uadilifu wa utendaji wa mfumo.

[**Pata maelezo zaidi kuhusu SIP katika mazungumzo haya**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Haki za SIP zinazohusiana**

- `com.apple.rootless.xpc.bootstrap`: Kudhibiti launchd
- `com.apple.rootless.install[.heritable]`: Ufikiaji wa mfumo wa faili
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: Kudhibiti UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: Uwezo wa usanidi wa XPC
- `com.apple.rootless.xpc.effective-root`: Ufikiaji wa root kupitia launchd XPC
- `com.apple.rootless.restricted-block-devices`: Ufikiaji wa vifaa ghafi vya block
- `com.apple.rootless.internal.installer-equivalent`: Ufikiaji usio na vizuizi wa mfumo wa faili
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Ufikiaji kamili wa NVRAM
- `com.apple.rootless.storage.label`: Kurekebisha faili zilizozuiwa na xattr ya com.apple.rootless zenye lebo inayolingana
- `com.apple.rootless.volume.VM.label`: Kudumisha swap ya VM kwenye volume

## <span class="translation-source-anchor" id="sip-bypasses"></span>Njia za kukwepa SIP

Kukwepa SIP humwezesha mshambulizi:

- **Kufikia data ya mtumiaji**: Kusoma data nyeti ya mtumiaji kama vile barua pepe, ujumbe na historia ya Safari kutoka kwa akaunti zote za watumiaji.
- **Kukwepa TCC**: Kudhibiti moja kwa moja hifadhidata ya TCC (Uwazi, Ridhaa na Udhibiti) ili kutoa ufikiaji usioidhinishwa wa kamera ya wavuti, maikrofoni na rasilimali nyingine.
- **Kuweka mwendelezo**: Kuweka programu hasidi katika maeneo yanayolindwa na SIP, na kuifanya iwe vigumu kuiondoa, hata kwa haki za root. Hii pia inajumuisha uwezekano wa kuchezea Zana ya Kuondoa Programu Hasidi (MRT).
- **Pakia Viendelezi vya Kernel**: Ingawa kuna ulinzi wa ziada, kukwepa SIP hurahisisha mchakato wa kupakia viendelezi vya kernel visivyosainiwa.

### <span class="translation-source-anchor" id="installer-packages"></span>Vifurushi vya Kisakinishi

**Vifurushi vya kisakinishi vilivyosainiwa kwa cheti cha Apple** vinaweza kukwepa ulinzi wake. Hii inamaanisha kuwa hata vifurushi vilivyosainiwa na wasanidi wa kawaida vitazuiwa vikijaribu kurekebisha saraka zinazolindwa na SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Faili ya SIP isiyokuwepo

Mwanya mmoja unaowezekana ni kwamba faili ikitajwa katika **`rootless.conf` lakini haipo kwa sasa**, inaweza kuundwa. Programu hasidi inaweza kutumia mwanya huu **kuweka mfumo katika hali ya kudumu** . Kwa mfano, programu hasidi inaweza kuunda faili ya .plist katika `/System/Library/LaunchDaemons` ikiwa imeorodheshwa katika `rootless.conf` lakini haipo.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Haki ya **`com.apple.rootless.install.heritable`** huruhusu kukwepa SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Iligunduliwa kuwa iliwezekana **kubadilisha kifurushi cha kisakinishi baada ya mfumo kuthibitisha sahihi yake ya msimbo** , na kisha mfumo ungeweka kifurushi hasidi badala ya kile cha awali. Kwa kuwa vitendo hivi vilifanywa na **`system_installd`**, vingeruhusu kukwepa SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Ikiwa kifurushi kiliwekwa kutoka kwenye picha iliyopachikwa au hifadhi ya nje, **kisakinishi** kinge**tekeleza** faili ya jozi kutoka kwenye **mfumo huo wa faili** (badala ya eneo linalolindwa na SIP), na kusababisha **`system_installd`** kutekeleza faili ya jozi ya kiholela.<sup>[[3]](#references)</sup>

#### CVE-2021-30892 - Shrootless

[**Watafiti kutoka chapisho hili la blogu**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) waligundua udhaifu katika utaratibu wa System Integrity Protection (SIP) wa macOS, uliopewa jina la udhaifu wa 'Shrootless'. Udhaifu huu unahusu daemon ya **`system_installd`** , ambayo ina haki, **`com.apple.rootless.install.heritable`**, inayoruhusu michakato yake yote tanzu kukwepa vizuizi vya mfumo wa faili vya SIP.<sup>[[4]](#references)</sup>

Daemon ya **`system_installd`** husakinisha vifurushi vilivyosainiwa na **Apple**.

Watafiti waligundua kuwa wakati wa kusakinisha kifurushi kilichotiwa saini na Apple (faili la .pkg), **`system_installd`** **huendesha** hati zozote za **baada ya usakinishaji** zilizojumuishwa kwenye kifurushi. Hati hizi hutekelezwa na ganda chaguomsingi, **`zsh`**, ambalo **huendesha** kiotomatiki amri kutoka kwenye faili ya **`/etc/zshenv`** , ikiwa ipo, hata katika hali isiyoingiliana. Washambuliaji wangeweza kutumia tabia hii: kwa kuunda faili hasidi ya `/etc/zshenv` na kusubiri **`system_installd` iwashe `zsh`**, wangeweza kutekeleza shughuli zozote kwenye kifaa.<sup>[[4]](#references)</sup>

Zaidi ya hayo, iligunduliwa kuwa **`/etc/zshenv` inaweza kutumiwa kama mbinu ya jumla ya kushambulia**, si kwa ajili ya kukwepa SIP pekee. Kila wasifu wa mtumiaji una faili ya `~/.zshenv`, ambayo hufanya kazi sawa na `/etc/zshenv` lakini haihitaji ruhusa za root. Faili hii inaweza kutumiwa kama mbinu ya kudumisha uwepo, ikiwashwa kila mara `zsh` inapoanza, au kama mbinu ya kuongeza mamlaka. Mtumiaji msimamizi akipandisha mamlaka hadi root kwa kutumia `sudo -s` au `sudo <command>`, faili ya `~/.zshenv` ingewashwa, na hivyo kumpandisha hadi root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

Katika [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) iligunduliwa kuwa mchakato uleule wa **`system_installd`** bado ungeweza kutumiwa vibaya kwa sababu ulikuwa unaweka **hati ya baada ya usakinishaji ndani ya folda yenye jina la nasibu inayolindwa na SIP ndani ya `/tmp`**. Jambo ni kwamba **`/tmp` yenyewe hailindwi na SIP**, kwa hiyo iliwezekana **kuweka** **picha pepe ya diski juu yake**, kisha **kisakinishi** kingeweka humo **hati ya baada ya usakinishaji**, **kushusha** picha pepe ya diski, **kuunda upya** **folda** zote na **kuongeza** hati ya **baada ya usakinishaji** yenye **mzigo hatari** wa kutekelezwa.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[zana ya fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Udhaifu uligunduliwa ambapo **`fsck_cs`** ilipotoshwa na kusababisha uharibifu wa faili muhimu, kutokana na uwezo wake wa kufuata **viungo vya mfano**. Hasa, washambuliaji walitengeneza kiungo kutoka _`/dev/diskX`_ hadi faili `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Kuendesha **`fsck_cs`** kwenye _`/dev/diskX`_ kulisababisha kuharibika kwa `Info.plist`. Uadilifu wa faili hii ni muhimu kwa SIP (Ulinzi wa Uadilifu wa Mfumo) wa mfumo wa uendeshaji, ambao hudhibiti upakiaji wa viendelezi vya kernel. Mara inapoharibika, uwezo wa SIP wa kudhibiti vizuizi vya kernel huhatarishwa.<sup>[[6]](#references)</sup>

Amri za kutumia udhaifu huu ni:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Kutumia udhaifu huu kuna madhara makubwa. Faili ya `Info.plist`, ambayo kwa kawaida huwajibika kudhibiti ruhusa za viendelezi vya kernel, hushindwa kufanya kazi. Hii inajumuisha kutoweza kuzuia baadhi ya viendelezi, kama vile `AppleHWAccess.kext`. Kwa hiyo, mfumo wa udhibiti wa SIP unapoharibika, kiendelezi hiki kinaweza kupakiwa, na kutoa ufikiaji wa kusoma na kuandika bila idhini kwenye RAM ya mfumo.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Kuweka mfumo wa faili juu ya folda zinazolindwa na SIP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Iliwezekana kuweka mfumo mpya wa faili juu ya **folda zinazolindwa na SIP ili kukwepa ulinzi**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Kukwepa ulinzi wa Upgrader (2016)](https://objective-see.org/blog/blog_0x14.html)

Mfumo umewekwa kuwasha kutoka kwenye picha ya diski ya kisakinishi iliyopachikwa ndani ya `Install macOS Sierra.app` ili kuboresha mfumo wa uendeshaji, kwa kutumia zana ya `bless`. Amri inayotumika ni kama ifuatavyo:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Usalama wa mchakato huu unaweza kuhatarishwa ikiwa mshambuliaji atabadilisha picha ya uboreshaji (`InstallESD.dmg`) kabla ya kuwasha. Mbinu hiyo inahusisha kubadilisha kipakiaji cha programu zinazobadilika (dyld) na toleo hasidi (`libBaseIA.dylib`). Ubadilishaji huu husababisha msimbo wa mshambuliaji kutekelezwa kisakinishi kinapoanzishwa.<sup>[[7]](#references)</sup>

Msimbo wa mshambulizi hupata udhibiti wakati wa mchakato wa uboreshaji, kwa kutumia vibaya imani ya mfumo kwa kisakinishi. Shambulio huendelea kwa kubadilisha taswira ya `InstallESD.dmg` kupitia mbinu ya swizzling ya mbinu, hasa likilenga mbinu ya `extractBootBits`. Hili huruhusu kudunga msimbo hasidi kabla ya taswira ya diski kutumiwa.<sup>[[7]](#references)</sup>

Zaidi ya hayo, ndani ya `InstallESD.dmg`, kuna `BaseSystem.dmg`, ambayo hutumika kama mfumo wa faili wa msingi wa msimbo wa uboreshaji. Kudunga maktaba inayobadilika ndani yake huruhusu msimbo hasidi kufanya kazi ndani ya mchakato unaoweza kubadilisha faili za kiwango cha OS, na kuongeza kwa kiasi kikubwa uwezekano wa mfumo kuathiriwa.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

Katika mazungumzo haya ya [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk), inaonyeshwa jinsi **`systemmigrationd`** (ambayo inaweza kukwepa SIP) hutekeleza hati ya **bash** na ya **perl** , ambazo zinaweza kutumiwa vibaya kupitia vigeu vya mazingira **`BASH_ENV`** na **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Kama [**ilivyoelezwa kwa kina kwenye chapisho hili la blogu**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), hati ya `postinstall` kutoka kwenye vifurushi vya `InstallAssistant.pkg` iliruhusiwa kutekelezwa:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

na iliwezekana kuunda kiungo cha ishara katika `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` ambacho kingemruhusu mtumiaji **kuondoa vizuizi vya faili yoyote, na kukwepa ulinzi wa SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Haki ya **`com.apple.rootless.install`** huruhusu kukwepa SIP

Haki ya `com.apple.rootless.install` inajulikana kwa kukwepa Ulinzi wa Uadilifu wa Mfumo (SIP) kwenye macOS. Hili lilitajwa hasa kuhusiana na [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

Katika hali hii mahususi, huduma ya XPC ya mfumo iliyopo katika `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` ina haki hii. Hili huruhusu mchakato husika kukwepa vizuizi vya SIP. Zaidi ya hayo, huduma hii ina mbinu inayoruhusu kuhamisha faili bila kutekeleza hatua zozote za usalama.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Picha za Mfumo Zilizofungwa

Picha za Mfumo Zilizofungwa ni kipengele kilichoanzishwa na Apple katika **macOS Big Sur (macOS 11)** kama sehemu ya utaratibu wake wa **Ulinzi wa Uadilifu wa Mfumo (SIP)** ili kutoa safu ya ziada ya usalama na uthabiti wa mfumo. Kimsingi, ni matoleo ya sauti ya mfumo yanayoweza kusomwa tu.

Huu hapa ufafanuzi wa kina zaidi:

1. **Mfumo Usio Badilika**: Picha za Mfumo Zilizofungwa hufanya sauti ya mfumo wa macOS isiweze kubadilishwa. Hii huzuia mabadiliko yoyote yasiyoidhinishwa au ya bahati mbaya kwenye mfumo ambayo yanaweza kuhatarisha usalama au uthabiti wa mfumo.
2. **Masasisho ya Programu ya Mfumo**: Unaposakinisha masasisho au uboreshaji wa macOS, macOS huunda picha mpya ya mfumo. Kisha sauti ya kuanzisha macOS hutumia **APFS (Apple File System)** kubadilisha hadi picha hii mpya. Mchakato mzima wa kutumia masasisho huwa salama na wa kuaminika zaidi kwa kuwa mfumo unaweza kurejea kwenye picha iliyotangulia kila wakati jambo likiharibika wakati wa usasishaji.
3. **Utenganisho wa Data**: Sambamba na dhana ya kutenganisha ujazo wa Data na Mfumo iliyoanzishwa katika macOS Catalina, kipengele cha Picha ya Mfumo Iliyofungwa huhakikisha kuwa data na mipangilio yako yote huhifadhiwa kwenye ujazo tofauti wa "**Data**". Utenganisho huu hufanya data yako iwe huru na mfumo, jambo linalorahisisha mchakato wa kusasisha mfumo na kuimarisha usalama wa mfumo.

Kumbuka kuwa macOS hudhibiti picha hizi kiotomatiki na hazitumii nafasi ya ziada kwenye diski yako, kutokana na uwezo wa APFS wa kushiriki nafasi. Ni muhimu pia kutambua kuwa picha hizi ni tofauti na **picha za Time Machine**, ambazo ni nakala rudufu za mfumo mzima zinazoweza kufikiwa na mtumiaji.

### <span class="translation-source-anchor" id="check-snapshots"></span>Kagua Picha

Amri ya **`diskutil apfs list`** huorodhesha **maelezo ya ujazo wa APFS** na mpangilio wake:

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

Katika matokeo yaliyotangulia, inawezekana kuona kuwa **maeneo yanayoweza kufikiwa na mtumiaji** yamewekwa chini ya `/System/Volumes/Data`.

Zaidi ya hayo, **picha ya ujazo wa Mfumo wa macOS** imewekwa kwenye `/` na **imefungwa** (imesainiwa kwa njia fiche na Mfumo wa Uendeshaji). Kwa hivyo, SIP ikiepukwa na kuibadilisha, **Mfumo wa Uendeshaji hautawasha tena**.

Inawezekana pia **kuthibitisha kuwa muhuri umewashwa** kwa kutekeleza:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Zaidi ya hayo, diski ya picha pia imewekwa kama **ya kusoma tu**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [SyScan360 - Stefan Esser - OS X El Capitan ikizamisha S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 - Blogu ya Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: "Unauthd" (three) logic bugs ftw! - Blogu ya Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft yagundua udhaifu mpya wa macOS, Shrootless, unaoweza kukwepa Ulinzi wa Uadilifu wa Mfumo](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Uchambuzi wa Kiufundi: CVE-2022-22583 - Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Usalama wa Apple wa rootless usio na matokeo wavunjwa na msimbo unaotoshea kwenye tweet - The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Kukwepa Ulinzi wa Uadilifu wa Mfumo wa Apple - Blogu ya Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 - Kupata Kipandauso - Njia ya Kipekee ya Kukwepa SIP kwenye MacOS - Or, Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple Yazuia Udhaifu katika Hati za Kisakinishi - Blogu ya Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: POC ya Kukwepa SIP Inaweza Hata Kutoshea Kwenye Tweet](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
