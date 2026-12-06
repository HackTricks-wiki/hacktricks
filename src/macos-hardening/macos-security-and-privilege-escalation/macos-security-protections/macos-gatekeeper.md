# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / Karantini / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** ni kipengele cha usalama kilichoundwa kwa ajili ya mifumo ya uendeshaji ya Mac, kinacholenga kuhakikisha kuwa watumiaji **wanaendesha programu zinazoaminika pekee** kwenye mifumo yao. Hufanya kazi kwa **kuthibitisha programu** ambayo mtumiaji amepakua na anajaribu kufungua kutoka **vyanzo vilivyo nje ya App Store**, kama vile programu, programu-jalizi au kifurushi cha kisakinishi.

Utaratibu mkuu wa Gatekeeper ni mchakato wake wa **uthibitishaji** . Hukagua ikiwa programu iliyopakuliwa **imesainiwa na msanidi programu anayetambulika**, ili kuhakikisha uhalisi wake. Zaidi ya hayo, huthibitisha ikiwa programu **imeidhinishwa na Apple**, na kuhakikisha kuwa haina maudhui hasidi yanayojulikana na haijabadilishwa baada ya kuidhinishwa.

Aidha, Gatekeeper huimarisha udhibiti na usalama wa mtumiaji kwa **kuwaomba watumiaji waidhinishe kufungua** programu iliyopakuliwa mara ya kwanza. Kinga hii husaidia kuzuia watumiaji kuendesha kimakosa msimbo unaoweza kuwa hatari, ambao huenda waliudhani kuwa ni faili ya data isiyo na madhara.

### <span class="translation-source-anchor" id="application-signatures"></span>Sahihi za Programu

Sahihi za programu, zinazojulikana pia kama sahihi za msimbo, ni sehemu muhimu ya miundombinu ya usalama ya Apple. Hutumika **kuthibitisha utambulisho wa mwandishi wa programu** (msanidi programu) na kuhakikisha kuwa msimbo haujabadilishwa tangu uliposainiwa mara ya mwisho.

Hivi ndivyo inavyofanya kazi:

1. **Kusaini Programu:** Msanidi programu anapokuwa tayari kusambaza programu yake, **huisaini programu hiyo kwa kutumia ufunguo wa faragha**. Ufunguo huu wa faragha unahusishwa na **cheti ambacho Apple humpa msanidi programu** anapojiandikisha katika Apple Developer Program. Mchakato wa kusaini huhusisha kuunda heshi ya kriptografia ya sehemu zote za programu na kusimba heshi hiyo kwa kutumia ufunguo wa faragha wa msanidi programu.
2. **Kusambaza Programu:** Kisha programu iliyosainiwa husambazwa kwa watumiaji pamoja na cheti cha msanidi programu, ambacho kina ufunguo wa umma unaolingana.
3. **Kuthibitisha Programu:** Mtumiaji anapopakua programu na kujaribu kuiendesha, mfumo wa uendeshaji wa Mac hutumia ufunguo wa umma kutoka kwenye cheti cha msanidi programu kusimbua heshi. Kisha hukokotoa upya heshi kulingana na hali ya sasa ya programu na kuilinganisha na heshi iliyosimbuliwa. Zikilingana, inamaanisha kuwa **programu haijabadilishwa** tangu msanidi programu alipoiweka sahihi, na mfumo huruhusu programu hiyo kufanya kazi.

Sahihi za programu ni sehemu muhimu ya teknolojia ya Gatekeeper ya Apple. Mtumiaji anapojaribu **kufungua programu iliyopakuliwa kutoka kwenye intaneti**, Gatekeeper huthibitisha sahihi ya programu hiyo. Ikiwa imesainiwa kwa cheti kilichotolewa na Apple kwa msanidi programu anayejulikana na msimbo haujabadilishwa, Gatekeeper huruhusu programu hiyo kufanya kazi. La sivyo, huizuia programu na kumtahadharisha mtumiaji.

Kuanzia macOS Catalina, **Gatekeeper pia hukagua ikiwa programu imeidhinishwa** na Apple, na hivyo kuongeza safu nyingine ya usalama. Mchakato wa uidhinishaji hukagua programu ili kubaini matatizo ya usalama yanayojulikana na msimbo hasidi; ikiwa programu itafaulu ukaguzi huu, Apple huongeza tiketi kwenye programu ambayo Gatekeeper inaweza kuthibitisha.

#### <span class="translation-source-anchor" id="check-signatures"></span>Kagua Sahihi

Unapokagua **sampuli ya programu hasidi** , unapaswa kila mara **kukagua saini** ya faili jozi, kwa kuwa **msanidi** aliyeisaini huenda tayari **anahusishwa** na **programu hasidi.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Uthibitishaji wa Notari

Mchakato wa Apple wa uthibitishaji wa notari hutumika kama kinga ya ziada ili kuwalinda watumiaji dhidi ya programu zinazoweza kuwa hatari. Huhusisha **msanidi kuwasilisha programu yake ichunguzwe** na **Huduma ya Notari ya Apple**, ambayo haipaswi kuchanganywa na Ukaguzi wa Programu. Huduma hii ni **mfumo wa kiotomatiki** unaochunguza programu iliyowasilishwa ili kubaini kuwepo kwa **maudhui hasidi** na matatizo yoyote yanayoweza kuhusiana na kutia sahihi msimbo.

Ikiwa programu **itafaulu** ukaguzi huu bila kuibua wasiwasi wowote, Huduma ya Notari hutengeneza tiketi ya uthibitishaji wa notari. Kisha msanidi anatakiwa **kuambatisha tiketi hii kwenye programu yake**, mchakato unaojulikana kama 'stapling' (kuibandika). Zaidi ya hayo, tiketi ya uthibitishaji wa notari pia huchapishwa mtandaoni ili Gatekeeper, teknolojia ya usalama ya Apple, iweze kuifikia.

Mara ya kwanza mtumiaji anaposakinisha au kuendesha programu, kuwepo kwa tiketi ya uthibitishaji wa notari—iwe imebandikwa kwenye faili inayotekelezeka au inapatikana mtandaoni—**huijulisha Gatekeeper kwamba programu imepitia uthibitishaji wa notari wa Apple**. Kwa hivyo, Gatekeeper huonyesha ujumbe wenye maelezo katika kidirisha cha uzinduzi wa kwanza, unaoonyesha kwamba Apple imekagua programu ili kubaini maudhui hasidi. Hivyo basi, mchakato huu huongeza imani ya watumiaji katika usalama wa programu wanazosakinisha au kuendesha kwenye mifumo yao.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl na syspolicyd

> [!CAUTION]
> Kumbuka kuwa kuanzia toleo la Sequoia, **`spctl`** hairuhusu tena kubadilisha usanidi wa Gatekeeper.

**`spctl`** ni zana ya CLI ya kuorodhesha na kuwasiliana na Gatekeeper (pamoja na daemon ya `syspolicyd` kupitia ujumbe wa XPC). Kwa mfano, inawezekana kuona **hali** ya GateKeeper kwa kutumia:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Kumbuka kuwa ukaguzi wa sahihi wa GateKeeper hufanywa kwa **faili zilizo na sifa ya Quarantine** pekee, si kwa kila faili.

GateKeeper hukagua ikiwa, kulingana na **mapendeleo na sahihi** , faili jozi inaweza kutekelezwa:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** ndiyo daemon kuu inayohusika na kutekeleza sera za Gatekeeper. Hudumisha hifadhidata iliyo katika `/var/db/SystemPolicy` na msimbo unaosaidia [hifadhidata unapatikana hapa](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) na [kiolezo cha SQL kinapatikana hapa](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Kumbuka kuwa SIP haiizuii hifadhidata hii, na mtumiaji root anaweza kuiandikia. Hifadhidata `/var/db/.SystemPolicy-default` hutumika kama nakala asili ya akiba endapo hifadhidata nyingine itaharibika.

Zaidi ya hayo, vifurushi **`/var/db/gke.bundle`** na **`/var/db/gkopaque.bundle`** vina faili zenye sheria ambazo huingizwa kwenye hifadhidata. Unaweza kuangalia hifadhidata hii ukiwa root kwa kutumia:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** pia hutoa seva ya XPC yenye shughuli mbalimbali kama vile `assess`, `update`, `record` na `cancel`, ambazo pia zinaweza kufikiwa kupitia API za **`Security.framework`'s `SecAssessment*`** na **`spctl`** huwasiliana na **`syspolicyd`** kupitia XPC.

Angalia jinsi kanuni ya kwanza inavyoishia kwa "**Duka la App**" na ya pili kwa "**Kitambulisho cha Msanidi Programu**" na kwamba katika picha iliyotangulia ilikuwa **imewezeshwa kutekeleza programu kutoka Duka la App na za wasanidi waliotambuliwa**.\
Ukibadilisha **marekebisho** mpangilio huo kuwa Duka la App, kanuni za "**Kitambulisho cha Msanidi Programu Kilichothibitishwa na Notarization" zitatoweka**.

Pia kuna maelfu ya kanuni za **aina ya GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Hizi ni heshi zinazotoka:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Au unaweza kuorodhesha maelezo yaliyotangulia kwa:

```bash
sudo spctl --list
```

Chaguo za **`--master-disable`** na **`--global-disable`** za **`spctl`** zitazima kabisa **ukaguzi** huu wa sahihi:

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Zikiwezeshwa kikamilifu, chaguo jipya litaonekana:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Inawezekana **kuangalia kama programu itaruhusiwa na GateKeeper** kwa kutumia:

```bash
spctl --assess -v /Applications/App.app
```

Kwenye macOS 14 na matoleo ya baadaye, **`syspolicy_check`** ni ukaguzi muhimu wa kiwango cha juu kabla ya kusambaza kifurushi cha programu. Hutoa uchunguzi unaosaidia zaidi kuchukua hatua kuhusu utekelezaji unaoaminika kuliko matokeo ya kawaida ya `spctl`, ingawa Apple bado inapendekeza kujaribu mchakato halisi wa kupakua/kufungua faili/kuanzisha programu kwa mara ya kwanza kwa sababu hilo pia hupima uenezaji wa alama ya karantini.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Inawezekana kuongeza kanuni mpya katika GateKeeper ili kuruhusu utekelezaji wa programu fulani kwa kutumia:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Kuhusu **viendelezi vya kernel**, folda ya `/var/db/SystemPolicyConfiguration` ina faili zenye orodha za viendelezi vya kernel vinavyoruhusiwa kupakiwa. Zaidi ya hayo, `spctl` ina haki ya `com.apple.private.iokit.nvram-csr` kwa sababu inaweza kuongeza viendelezi vipya vya kernel vilivyoidhinishwa awali, ambavyo pia vinahitaji kuhifadhiwa kwenye NVRAM katika ufunguo wa `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Kudhibiti Gatekeeper kwenye macOS 15 (Sequoia) na matoleo ya baadaye

- Njia ya zamani ya kupita kizuizi kupitia Finder ya **Ctrl+Open / Bofya kulia → Fungua** imeondolewa; watumiaji lazima waruhusu waziwazi programu iliyozuiwa kupitia **Mipangilio ya Mfumo → Faragha na Usalama → Fungua Hata Hivyo** baada ya kidirisha cha kwanza cha kuzuia kuonekana.<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable` hazikubaliwi tena kama mabadiliko ya sera yasiyosimamiwa. Operesheni zinazorekebisha hifadhidata ya kanuni au hali ya tathmini ya kimataifa zimeacha kutumika, kwa hiyo tumia `spctl` kwa tathmini na usanidi utekelezaji kupitia kiolesura cha mtumiaji au MDM.

Kuanzia macOS 15 Sequoia, watumiaji wa mwisho hawawezi tena kubadilisha sera ya Gatekeeper kupitia `spctl`. Usimamizi hufanywa kupitia Mipangilio ya Mfumo au kwa kusambaza wasifu wa usanidi wa MDM wenye mzigo wa `com.apple.systempolicy.control`. Mfano wa sehemu ya wasifu inayoruhusu Duka la App na wasanidi waliotambuliwa (lakini si "Popote"):

<details>
<summary>Wasifu wa MDM unaoruhusu Duka la App na wasanidi waliotambuliwa</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Faili za Karantini

Wakati wa **kupakua** programu au faili, **programu** mahususi za macOS kama vile vivinjari vya wavuti au programu za barua pepe **huambatisha sifa ya faili iliyopanuliwa**, inayojulikana kwa kawaida kama "**alama ya karantini**," kwenye faili iliyopakuliwa. Sifa hii hutumika kama hatua ya usalama ya **kuweka alama kwenye faili** kuwa imetoka kwenye chanzo kisichoaminika (mtandao), na huenda ikawa na hatari. Hata hivyo, si programu zote huambatisha sifa hii; kwa mfano, programu za kawaida za BitTorrent kwa kawaida hupita hatua hii.

**Kuwepo kwa alama ya karantini huashiria kipengele cha usalama cha Gatekeeper cha macOS mtumiaji anapojaribu kutekeleza faili**.

Katika hali ambapo **alama ya karantini haipo** (kama ilivyo kwa faili zilizopakuliwa kupitia baadhi ya programu za BitTorrent), **ukaguzi wa Gatekeeper huenda usifanyike**. Kwa hiyo, watumiaji wanapaswa kuwa waangalifu wanapofungua faili zilizopakuliwa kutoka kwenye vyanzo visivyo salama sana au visivyojulikana.

> [!NOTE] > **Kukagua** **uhalali** wa saini za msimbo ni mchakato **unaotumia rasilimali nyingi** , unaojumuisha kuunda **hashi** za kriptografia za msimbo na rasilimali zake zote zilizojumuishwa. Zaidi ya hayo, kukagua uhalali wa cheti kunahusisha kufanya **ukaguzi wa mtandaoni** kwenye seva za Apple ili kuona kama cheti kimebatilishwa tangu kilipotolewa. Kwa sababu hizi, ukaguzi kamili wa saini ya msimbo na notarization **hauwezi kufanywa kila mara programu inapozinduliwa**.
>
> Kwa hiyo, ukaguzi huu **hufanywa tu wakati wa kutekeleza programu zenye sifa ya karantini.**

> [!WARNING]
> Sifa hii lazima **iwe imewekwa na programu inayounda/kupakua** faili.
>
> Hata hivyo, faili zilizowekwa kwenye sandbox huwa na sifa hii kwenye kila faili wanayounda. Na programu zisizo kwenye sandbox zinaweza kuiweka zenyewe, au kutaja ufunguo wa [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) ndani ya **Info.plist** , jambo linalofanya mfumo uweke sifa iliyopanuliwa ya `com.apple.quarantine` kwenye faili zilizoundwa,

Zaidi ya hayo, faili zote zinazoundwa na mchakato unaoita **`qtn_proc_apply_to_self`** huwekwa karantini. Au API ya **`qtn_file_apply_to_path`** huongeza sifa ya karantini kwenye njia maalum ya faili.

Inawezekana **kuangalia hali yake na kuiwasha/kuzima** (unahitaji root) kwa kutumia:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Unaweza pia **kubaini kama faili ina sifa iliyopanuliwa ya karantini** kwa kutumia:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Kagua **thamani** ya **sifa** **zilizopanuliwa** na ujue programu iliyoandika sifa ya karantini kwa kutumia:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Kwa kweli, mchakato "unaweza kuweka alama za karantini kwenye faili unazounda" (nilijaribu tayari kutumia alama ya USER_APPROVED kwenye faili iliyoundwa lakini haikuwezekana):

<details>

<summary>Msimbo Chanzo hutumia alama za karantini</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Na **uondoe** sifa hiyo kwa kutumia:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Na upate faili zote zilizowekwa karantini kwa kutumia:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Taarifa za karantini pia huhifadhiwa kwenye hifadhidata kuu inayosimamiwa na LaunchServices katika **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , ambayo huwezesha kiolesura cha GUI kupata data kuhusu asili ya faili. Zaidi ya hayo, programu zinazoweza kutaka kuficha asili yake zinaweza kubatilisha hili. Zaidi ya hayo, hili linaweza kufanywa kutoka kwa API za LaunchServices.

#### **libquarantine.dylib**

Maktaba hii hutoa nje vitendaji kadhaa vinavyowezesha kudhibiti sehemu za sifa zilizopanuliwa.

API za `qtn_file_*` hushughulikia sera za kuweka faili karantini, huku API za `qtn_proc_*` zikitumika kwa michakato (faili zilizoundwa na mchakato). Vitendaji visivyosafirishwa nje vya `__qtn_syscall_quarantine*` ndivyo vinavyotumia sera hizo kwa kuita `mac_syscall` huku "Quarantine" ikiwa hoja ya kwanza; hatua hii hutuma maombi kwa `Quarantine.kext`.

#### **Quarantine.kext**

Kiendelezi cha kernel kinapatikana tu kupitia **akiba ya kernel kwenye mfumo**; hata hivyo, _unaweza_ kupakua **Kernel Debug Kit kutoka** [**https://developer.apple.com/**](https://developer.apple.com/), ambayo ina toleo la kiendelezi lenye alama za alama za utatuzi.

Kext hii hutumia MACF kunasa miito kadhaa ili kunasa matukio yote ya mzunguko wa maisha wa faili: kuunda, kufungua, kubadilisha jina, kuunda kiungo kigumu... hata `setxattr` ili kuzuia kuweka sifa iliyopanuliwa ya `com.apple.quarantine`.

Pia hutumia MIB kadhaa:

- `security.mac.qtn.sandbox_enforce`: Tekeleza karantini pamoja na Sandbox
- `security.mac.qtn.user_approved_exec`: Michakato iliyo karantini inaweza kutekeleza faili zilizoidhinishwa pekee

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Sifa iliyopanuliwa ya asili (Ventura na matoleo ya baadaye)

macOS 13 Ventura ilianzisha utaratibu tofauti wa kufuatilia asili, ambao hujazwa mara ya kwanza programu iliyo karantini inaporuhusiwa kuendeshwa.<sup>[[2]](#references)</sup> Huundwa vitu viwili:

- Sifa iliyopanuliwa ya `com.apple.provenance` kwenye saraka ya kifurushi cha `.app` (thamani ya jozi yenye ukubwa usiobadilika inayojumuisha ufunguo msingi na alama).
- Safu katika jedwali la `provenance_tracking` ndani ya hifadhidata ya ExecPolicy katika `/var/db/SystemPolicyConfiguration/ExecPolicy/`, inayohifadhi cdhash ya programu na metadata yake.

Matumizi kwa vitendo:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect ni kipengele cha **kupambana na programu hasidi** kilichojengewa ndani ya macOS. XProtect **hukagua kila programu inapoanzishwa kwa mara ya kwanza au kurekebishwa, na kuilinganisha na hifadhidata yake** ya programu hasidi zinazojulikana na aina za faili zisizo salama. Unapopakua faili kupitia programu fulani, kama vile Safari, Mail au Messages, XProtect huchanganua faili hiyo kiotomatiki. Ikiwa faili inalingana na programu hasidi yoyote inayojulikana katika hifadhidata yake, XProtect **itazuia faili hiyo kufanya kazi** na kukuarifu kuhusu tishio hilo.

Apple **husasisha hifadhidata ya XProtect mara kwa mara** kwa ufafanuzi mpya wa programu hasidi, na masasisho haya hupakuliwa na kusakinishwa kiotomatiki kwenye Mac yako. Hii huhakikisha kwamba XProtect husasishwa kila mara kwa taarifa za hivi punde kuhusu matishio yanayojulikana.

Hata hivyo, ni muhimu kutambua kwamba **XProtect si suluhisho kamili la kingavirusi**. Hukagua tu orodha maalum ya matishio yanayojulikana na haichanganui faili zinapofikiwa kama programu nyingi za kingavirusi.

Unaweza kupata taarifa kuhusu sasisho la hivi punde la XProtect kwa kutekeleza:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect iko katika eneo lililolindwa na SIP kwenye **/Library/Apple/System/Library/CoreServices/XProtect.bundle** , na ndani ya kifurushi hicho unaweza kupata taarifa zinazotumiwa na XProtect:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Huruhusu msimbo wenye cdhash hizo kutumia haki za zamani.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Orodha ya programu-jalizi na viendelezi ambavyo haviruhusiwi kupakiwa, vilivyobainishwa kwa BundleID na TeamID, au kinachoonyesha toleo la chini kabisa.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Sheria za Yara za kugundua programu hasidi.
- **`XProtect.bundle/Contents/Resources/gk.db`**: hifadhidata ya SQLite3 yenye heshi za programu zilizozuiwa na TeamID.

Kumbuka kwamba kuna Programu nyingine inayohusiana na XProtect kwenye **`/Library/Apple/System/Library/CoreServices/XProtect.app`** ambayo haihusiki na mchakato wa Gatekeeper.

> XProtect Remediator: Kwenye matoleo ya kisasa ya macOS, Apple husambaza vichanganuzi vinavyoendeshwa unapohitajika (XProtect Remediator) ambavyo huendeshwa mara kwa mara kupitia launchd ili kugundua na kuondoa familia za programu hasidi. Unaweza kuona uchanganuzi huu kwenye kumbukumbu zilizounganishwa:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Si Gatekeeper

> [!CAUTION]
> Kumbuka kuwa Gatekeeper **haiendeshwi kila mara** unapoendesha programu; _**AppleMobileFileIntegrity**_ (AMFI) pekee ndiyo **inayothibitisha sahihi za msimbo unaotekelezeka** unapoendesha programu ambayo tayari imeendeshwa na kuthibitishwa na Gatekeeper.

Kwa hivyo, hapo awali iliwezekana kuendesha programu ili kuihifadhi kwenye akiba ya Gatekeeper, kisha **kubadilisha faili zisizotekelezeka za programu** (kama vile faili za Electron asar au NIB) na, ikiwa hakukuwa na ulinzi mwingine, programu **iliendeshwa** pamoja na nyongeza **hasidi** .

Hata hivyo, sasa hili haliwezekani kwa sababu macOS **huzuia kubadilisha faili** ndani ya vifurushi vya programu. Kwa hiyo, ukijaribu shambulio la [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), utaona kwamba haliwezekani tena kulitumia vibaya kwa sababu baada ya kuendesha programu ili kuihifadhi kwenye akiba ya Gatekeeper, hutaweza kubadilisha kifurushi. Na ukibadilisha, kwa mfano, jina la saraka ya Contents liwe NotCon (kama ilivyoonyeshwa kwenye unyonyaji), kisha uendeshe mfumo mkuu wa programu ili kuihifadhi kwenye akiba ya Gatekeeper, hitilafu itatokea na programu haitatekelezwa.

Kwa jaribio la utekaji wa dylib katika programu iliyopakuliwa ambalo linategemea kuhifadhi njia za nje za kulinganisha, tazama [tekelezaji inayounganishwa kwa symlink na App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Njia za kukwepa Gatekeeper

Njia yoyote ya kukwepa Gatekeeper (kumfanya mtumiaji apakue kitu na kukiendesha wakati Gatekeeper inapaswa kukizuia) huchukuliwa kuwa udhaifu katika macOS. Hizi ni baadhi ya CVE zilizotolewa kwa mbinu zilizowezesha kukwepa Gatekeeper hapo awali:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Ilibainika kuwa ukitumia **Archive Utility** kutoa faili, faili zenye **njia zinazozidi herufi 886** hazipati sifa iliyopanuliwa ya com.apple.quarantine. Hali hii huruhusu faili hizo bila kukusudia **kukwepa** ukaguzi wa usalama wa Gatekeeper.<sup>[[5]](#references)</sup>

Tazama [**ripoti asili**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) kwa maelezo zaidi.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Programu inapoundwa kwa kutumia **Automator**, maelezo kuhusu kile inachohitaji kutekeleza huwa ndani ya `application.app/Contents/document.wflow`, si kwenye faili inayotekelezwa. Faili inayotekelezwa ni jozi ya jumla tu ya Automator inayoitwa **Automator Application Stub**.

Kwa hivyo, unaweza kufanya `application.app/Contents/MacOS/Automator\ Application\ Stub` **ielekeze kwa kiungo cha ishara kwenda kwenye Automator Application Stub nyingine ndani ya mfumo** na itatekeleza kilicho ndani ya `document.wflow` (hati yako) **bila kuanzisha Gatekeeper** kwa sababu faili halisi inayotekelezwa haina sifa ya xattr ya karantini.<sup>[[6]](#references)</sup>

Mfano wa eneo linalotarajiwa os: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Tazama [**ripoti asili**](https://ronmasas.com/posts/bypass-macos-gatekeeper) kwa maelezo zaidi.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Katika njia hii ya kukwepa, faili ya zip iliundwa kwa kuanza kubana kuanzia `application.app/Contents` badala ya `application.app`. Kwa hivyo, **sifa ya quarantine** ilitumika kwa **faili zote kutoka `application.app/Contents`** lakini **haikutumika kwa `application.app`**, ambayo ndiyo iliyokuwa ikikaguliwa na Gatekeeper, kwa hiyo Gatekeeper ilikwepwa kwa sababu `application.app` ilipoanzishwa **haikuwa na sifa ya quarantine.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Angalia [**ripoti asili**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/) kwa maelezo zaidi.<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Hata kama vipengele ni tofauti, unyonyaji wa udhaifu huu unafanana sana na ule uliotangulia. Katika hali hii tutaunda Apple Archive kutoka **`application.app/Contents`** ili **`application.app` isipate sifa ya karantini** itakapofunguliwa na **Archive Utility**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Angalia [**ripoti asili**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/) kwa maelezo zaidi.<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

ACL ya **`writeextattr`** inaweza kutumiwa kumzuia mtu yeyote kuandika sifa katika faili:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Kwa utaratibu wa `com.apple.acl.text`/AppleDouble na uigaji kamili wa faili saidizi, tazama [Uigaji wa kukwepa karantini ya ACL ya AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Kibadala cha ZIP cha programu ya Gatekeeper hutumia mfuatano ufuatao:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Angalia [**ripoti asili**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/) kwa maelezo zaidi.<sup>[[9]](#references)</sup>

Kumbuka kwamba hili pia lingeweza kunyonywa kwa kutumia AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Iligunduliwa kuwa **Google Chrome haikuwa ikiweka sifa ya karantini** kwa faili zilizopakuliwa kwa sababu ya matatizo ya ndani ya macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble huhifadhi sifa za faili katika faili tofauti ambalo jina lake huanza na `._`; hii husaidia kunakili sifa za faili **kati ya mashine za macOS**. Hata hivyo, baada ya kufungua faili ya AppleDouble iliyobanwa, faili inayoanza na `._` **haikupewa sifa ya karantini**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Kuweza kuunda faili ambayo haitapewa sifa ya karantini, iliwezekana **kukwepa Gatekeeper.** Mbinu hiyo ilikuwa **kuunda programu ya faili ya DMG** kwa kutumia kanuni ya majina ya AppleDouble (kuianza na `._`) na kuunda **faili inayoonekana kama kiungo cha mfano cha faili hii iliyofichwa** isiyo na sifa ya karantini.\
Faili ya **dmg inapotekelezwa**, kwa kuwa haina sifa ya karantini, **itakwepa Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple ilirekebisha hitilafu ya mantiki ya LaunchServices katika macOS Sonoma 14.0 kwa kuboresha ukaguzi. Tangazo la umma linasema tu kwamba programu inaweza kukwepa Gatekeeper, kwa hiyo usihitimishe muundo mahususi wa kifurushi au mlolongo wa unyonyaji kwa kutegemea tu ingizo la CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Kukwepa Gatekeeper katika macOS 14.4 (iliyotolewa Machi 2024), kulikosababishwa na jinsi `libarchive` ilivyoshughulikia faili hasidi za ZIP, kuliruhusu programu kukwepa ukaguzi. Sasisha hadi 14.4 au toleo la baadaye, ambako Apple ilirekebisha tatizo hilo.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

**Mtiririko wa kazi wa Quick Action wa Automator** uliopachikwa katika programu iliyopakuliwa ungeweza kuanzishwa bila ukaguzi wa Gatekeeper, kwa sababu mitiririko ya kazi ilichukuliwa kama data na kutekelezwa na programu saidizi ya Automator nje ya njia ya kawaida ya kidokezo cha notarization. Kwa hiyo, `.app` iliyoundwa kwa makusudi na iliyojumuisha Quick Action inayoendesha hati ya shell (kwa mfano, ndani ya `Contents/PlugIns/*.workflow/Contents/document.wflow`) ingeweza kutekelezwa mara moja wakati wa uzinduzi. Apple iliongeza kidirisha cha ziada cha idhini na kurekebisha njia ya tathmini katika Ventura **13.7**, Sonoma **14.7**, na Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Hitilafu za uenezaji wa karantini wakati wa uchimbaji na mipaka ya kunakili

Utafiti wa 2024 uligundua mapengo ya uenezaji katika matoleo yaliyofanyiwa majaribio ya iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z), na 7z Utility (DMG/ZIP/7Z); pia ulibaini sifa hiyo ikipotea wakati wa kunakili kutoka mwenyeji kwenda kwa mgeni kwa kutumia VMware Tools. Wauzaji kadhaa baadaye walitangaza marekebisho, kwa hiyo zichukulie majina haya kama vidokezo vya **kujaribu tena kulingana na toleo**, wala si orodha ya kudumu ya programu zilizo hatarini. Tatizo hilohilo la mipaka ya uaminifu linahusu pia mtiririko wa kazi asilia wa Unix: `curl`/`scp` haziweki karantini, na `tar`/`unzip` za mstari wa amri hazirithi karantini kiotomatiki kutoka kwenye jalada la kubeba.<sup>[[15]](#references)</sup>

Kwa majaribio ya usalama yanayolenga mashambulizi, linganisha jalada la kubeba na programu ya mwisho baada ya **kila** mabadiliko ya kivinjari, kiteja cha barua pepe, jalada, picha ya diski, usawazishaji wa wingu, folda iliyoshirikiwa, na kunakili kwa VM. Kukataliwa waziwazi na `spctl` hakurekebishi xattr inayokosekana: bila karantini, huenda njia ya kawaida ya Gatekeeper ya kufungua kwa mara ya kwanza isiombe tathmini kamwe.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (kutoka kwenye [hotuba](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf) hii)

- Unda saraka iliyo na programu.
- Ongeza uchg kwenye programu.
- Finya programu iwe faili ya tar.gz.
- Mtumie mwathiriwa faili ya tar.gz.
- Mwathiriwa afungue faili ya tar.gz na aendeshe programu.
- Gatekeeper haiikagui programu.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Zuia sifa ya xattr ya Karantini

Katika kifurushi cha ".app", ikiwa xattr ya karantini haitaongezwa kwake, wakati wa kukiendesha **Gatekeeper haitawashwa**.

Tazama [Ujanja wa Mfumo wa Faili wa macOS](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) kwa mbinu za msingi wa mfumo wa faili, alama, ACL na AppleDouble zinazoweza kuzuia au kutupa sifa zilizopanuliwa.





## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Usalama wa Mfumo wa Apple: Kuhusu maudhui ya usalama ya macOS Sonoma 14.4 (inajumuisha CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Jinsi macOS sasa inavyofuatilia asili ya programu](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: Kuhusu maudhui ya usalama ya macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia yaondoa njia ya kukwepa Gatekeeper kwa kubofya “Fungua” huku Control ikiwa imeshikiliwa](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [Maabara za WithSecure: Ugunduzi wa CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990, Kukwepa Gatekeeper ya macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs yagundua udhaifu wa Safari unaoruhusu kukwepa Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs yatambua udhaifu katika macOS Archive Utility unaoruhusu kukwepa Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Kisigino cha Achilles cha Gatekeeper: Kugundua udhaifu wa macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: Ugunduzi wa njia ya kukwepa Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Kugundua na kuripoti shambulio la kukwepa Gatekeeper kwa msaada wa Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: Kukwepa taratibu za usalama na faragha za macOS — kutoka Gatekeeper hadi System Integrity Protection (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: Kuhusu maudhui ya usalama ya macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Mijadala ya Wasanidi Programu wa Apple: Kujaribu bidhaa iliyothibitishwa kwa notarization](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: Kukwepa Gatekeeper — Kufichua udhaifu katika utaratibu wa usalama wa macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
