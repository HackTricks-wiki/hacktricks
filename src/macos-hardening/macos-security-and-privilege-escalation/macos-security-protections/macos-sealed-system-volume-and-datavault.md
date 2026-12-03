# <span class="translation-source-anchor" id="macos-sealed-system-volume--datavault"></span>macOS: Kiasi cha Mfumo Kilichofungwa na DataVault

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sealed-system-volume-ssv"></span>Kiasi cha Mfumo Kilichofungwa (SSV)

### <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

Kuanzia **macOS Big Sur (11.0)**, kiasi cha mfumo hufungwa kwa njia ya kriptografia kwa kutumia **mti wa heshi wa picha ya APFS**. Hiki huitwa **Kiasi cha Mfumo Kilichofungwa (SSV)**. Sehemu ya mfumo huwekwa **ya kusomeka tu** , na marekebisho yoyote huvunja kifungo hicho, ambacho huthibitishwa wakati wa kuwasha mfumo.<sup>[[11]](#references)</sup>

SSV hutoa:
- **Utambuzi wa kuchezewa** — marekebisho yoyote ya faili za mfumo au mifumo ya uundaji programu hubadilisha mzizi wa mti wa Merkle na kubatilisha kifungo kilichotiwa saini na Apple
- **Uthibitishaji wakati wa kuwasha** — mnyororo wa kuwasha huthibitisha picha ya mfumo iliyochaguliwa kabla haijawa mfumo wa faili wa mzizi
- **Ustahimilivu dhidi ya rootkit** — hata mtumiaji wa root hawezi kubadilisha faili kwa kudumu katika picha ya mfumo iliyothibitishwa bila kuzima uthibitishaji wa root au kuhatarisha njia ya sasisho iliyoidhinishwa

SSV hulinda kiasi cha **System** , si kiasi cha **Data** kinachoweza kuandikwa kilichooanishwa nacho. Firmlink huunganisha kiasi vyote viwili kwenye nafasi ya majina inayoonekana katika `/`; kwa hiyo, njia inayoonekana kuwa inaweza kuandikwa haithibitishi kwamba kifaa kilicho chini yake ni sehemu ya picha iliyofungwa. FileVault na Data Protection hulinda usiri wa data iliyohifadhiwa; ni tofauti na uadilifu wa SSV.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="checking-ssv-status"></span>Kukagua Hali ya SSV

```bash
# Check if authenticated root is enabled (SSV seal verification)
csrutil authenticated-root status

# List APFS snapshots (the sealed snapshot is the boot volume)
diskutil apfs listSnapshots disk3s1

# Check mount status (should show read-only)
mount | grep " / " 

# Show the volume group and the current Sealed field
diskutil apfs listVolumeGroups
diskutil apfs list | grep -B 8 -A 8 'Sealed:'
```

### <span class="translation-source-anchor" id="effective-system-view-ssv--cryptex-grafts"></span>Mwonekano halisi wa mfumo: SSV + viunganishi vya Cryptex

Katika matoleo ya hivi karibuni ya macOS, si lazima kila programu inayoweza kutekelezwa inayoonekana chini ya `/System` itokane na picha ya SSV iliyowashwa. **Cryptexes** ni picha za diski za APFS zinazothibitishwa kando, ambazo maudhui yake huunganishwa juu ya saraka zilizochaguliwa; Kwa hiyo, Majibu ya Haraka ya Usalama yanaweza kubadilisha vipengele nyeti kwa usalama bila kujenga upya SSV ya msingi. Unapochunguza uendelevu wa programu hasidi au kulinganisha tofauti za msimbo wa mfumo, orodhesha vipandikizo vilivyo hai na hifadhi ya Cryptex ya Preboot badala ya kukokotoa heshi za picha ya msingi pekee:

```bash
mount | grep -Ei 'cryptex|graft'
find /System/Volumes/Preboot/Cryptexes -maxdepth 4 -type d 2>/dev/null
```

Maelezo ya mnyororo wa kuwasha na Majibu ya Haraka ya Usalama yanapatikana katika [Usanifu wa macOS — Cryptexes](../mac-os-architecture/README.md#cryptexes-and-rapid-security-responses); sehemu hii inalenga mpaka wa SSV wenyewe.

### <span class="translation-source-anchor" id="ssv-writer-entitlements"></span>Haki za Kuandika za SSV

Baadhi ya programu za mfumo za Apple zina haki zinazoziruhusu kurekebisha au kudhibiti kiasi cha mfumo kilichofungwa:

| Haki ya matumizi | Madhumuni |
|---|---|
| `com.apple.private.apfs.revert-to-snapshot` | Rejesha kiasi cha mfumo kwenye picha ya awali |
| `com.apple.private.apfs.create-sealed-snapshot` | Unda picha mpya iliyofungwa baada ya masasisho ya mfumo |
| `com.apple.rootless.install.heritable` | Andika kwenye njia zinazolindwa na SIP (zinazorithiwa na michakato mtoto) |
| `com.apple.rootless.install` | Kuandika kwenye njia zinazolindwa na SIP |

### <span class="translation-source-anchor" id="finding-ssv-writers"></span>Kutafuta Waandishi wa SSV

```bash
# Search for binaries with SSV-related entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "apfs.revert-to-snapshot\|apfs.create-sealed-snapshot\|rootless.install" && echo "{}"
' \; 2>/dev/null

# Using the scanner database
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'ssv_writer';"
```

### <span class="translation-source-anchor" id="attack-scenarios"></span>Matukio ya Mashambulizi

#### <span class="translation-source-anchor" id="snapshot-rollback-attack"></span>Shambulio la Kurejesha Picha ya Mfumo

Mshambulizi akidhibiti programu jozi yenye `com.apple.private.apfs.revert-to-snapshot`, anaweza **kurejesha ujazo wa mfumo katika hali iliyokuwapo kabla ya sasisho**, na hivyo kurudisha udhaifu unaojulikana:

```bash
# Conceptual — the snapshot revert operation would:
# 1. List available snapshots
diskutil apfs listSnapshots disk3s1

# 2. Revert to an older snapshot (requires the entitlement)
# This restores the system to a state with known, patched vulnerabilities
```

> [!WARNING]
> Kurejesha picha ya mfumo kwa hakika **hutengua masasisho ya usalama**, na kurudisha udhaifu wa kernel na mfumo ambao ulikuwa umerekebishwa hapo awali. Hili ni mojawapo ya operesheni hatari zaidi zinazowezekana kwenye macOS za kisasa.

#### <span class="translation-source-anchor" id="system-binary-replacement"></span>Kubadilisha Programu Jozi ya Mfumo

Kwa kukwepa SIP na kuwa na uwezo wa kuandika kwenye SSV, mshambulizi anaweza:

1. Kuweka ujazo wa mfumo katika hali ya kusomeka na kuandikika
2. Kubadilisha daemon ya mfumo au maktaba ya mfumo kwa toleo lenye programu hasidi
3. Kufunga upya picha ya mfumo (au kukubali muhuri ulioharibika ikiwa SIP tayari imeathirika)
4. Rootkit huendelea kuwepo baada ya kuwasha upya na haionekani kwa zana za ugunduzi za userland

### <span class="translation-source-anchor" id="real-world-cves"></span>CVE za Ulimwengu Halisi

| CVE | Maelezo |
|---|---|
| CVE-2021-30892 | **Shrootless** — kukwepa SIP kwa kutumia vibaya haki ya `com.apple.rootless.install.heritable` ya `system_installd` ili kuendesha hati za baada ya usakinishaji kiholela ([Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/))<sup>[[1]](#references)</sup> |
| CVE-2022-22583 | Kukwepa SIP: `system_installd` iliweka hati ya baada ya usakinishaji kwenye folda inayolindwa na SIP iliyo ndani ya `/tmp`, lakini `/tmp` yenyewe hailindwi na SIP, kwa hiyo folda hiyo ingeweza kubadilishwa kwa kuweka picha ya diski juu yake ([Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html))<sup>[[2]](#references)</sup> |
| CVE-2022-46689 | **MacDirtyCow** — hitilafu ya mbio ya copy-on-write katika XNU inayowezesha kuandika kwenye faili za root ambazo zinaruhusu kusomwa tu ([Worth Doing Badly](https://worthdoingbadly.com/macdirtycow/))<sup>[[3]](#references)</sup> |

---

## DataVault

### <span class="translation-source-anchor" id="basic-information-1"></span>Taarifa za Msingi

**DataVault** ni ulinzi wa mfumo wa faili unaotegemea haki maalum za ufikiaji kwa faili na saraka nyeti. Alama ya BSD `UF_DATAVAULT` (`0x00000080`) huashiria kuwa kitu kinahitaji haki maalum ya ufikiaji kwa ajili ya kusoma na kuandika; tofauti na DAC ya kawaida, kuwa tu **root** au kupata Ufikiaji Kamili wa Diski hakutoshelezi ukaguzi huo wakati ulinzi unatekelezwa.<sup>[[4]](#references)[[13]](#references)</sup>

Usitumie “DataVault” kama kisawe cha kila hifadhidata iliyolindwa. Hifadhidata za TCC husimamiwa na sera mahususi za TCC/FDA na SIP (tazama [macOS TCC](macos-tcc/README.md)), ilhali ufikiaji wa vipengee vya keychain pia hutegemea ACL za Keychain na ulinzi wa kriptografia (tazama [macOS Keychain](../../macos-red-teaming/macos-keychain.md)). Mifano halisi ya DataVault kwa kawaida huonekana katika hifadhi zinazomilikiwa na huduma chini ya `/private/var/folders/.../0/`, kama vile hifadhi ya Muda wa Skrini; alama huonekana kama `datavault` kwenye alama za faili za BSD ikiwa saraka kuu inaweza kufanyiwa stat.

### <span class="translation-source-anchor" id="datavault-controller-entitlements"></span>Haki za Ufikiaji za Vidhibiti vya DataVault

| Haki ya matumizi | Mipaka |
|---|---|
| `com.apple.rootless.datavault.controller` | Fikia/simamia vitu vya `UF_DATAVAULT`<sup>[[13]](#references)</sup> |
| `com.apple.private.tcc.manager` | Simamia maamuzi ya TCC; huu ni mpaka wa faragha unaohusiana lakini tofauti |
| `com.apple.private.tcc.allow` | Kwepa huduma mahususi za TCC zilizotajwa kwenye thamani ya haki maalum ya ufikiaji |
| `com.apple.rootless.storage.TCC` | Andika kwenye hifadhi ya TCC inayolindwa na SIP |

Mchakato unaochanganya haki maalum ya kidhibiti cha DataVault na utendaji wa FDA, chelezo, uorodheshaji au IPC unavutia hasa: tafuta mbinu ya wakala aliyechanganyikiwa inayohamisha nakala ya kitu kilicholindwa hadi kwenye njia ya kawaida, badala ya kujaribu kufungua vault moja kwa moja.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="finding-datavault-controllers"></span>Kutafuta Vidhibiti vya DataVault

```bash
# BSD flags: a protected object is printed with the `datavault` keyword
ls -ldeO@ /private/var/folders/*/*/0/com.apple.ScreenTimeAgent 2>/dev/null
sudo find /private/var/folders -flags +datavault -print 2>/dev/null

# Find Apple binaries carrying DataVault/TCC controller entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "datavault.controller\|private.tcc\|rootless.storage.TCC" && echo "{}"
' \; 2>/dev/null

# Using the scanner
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'datavault_controller';"
```

### <span class="translation-source-anchor" id="attack-scenarios-1"></span>Matukio ya Mashambulizi

#### <span class="translation-source-anchor" id="direct-tcc-database-modification-separate-tcc-boundary"></span>Urekebishaji wa Moja kwa Moja wa Hifadhidata ya TCC (mpaka tofauti wa TCC)

Mshambulizi akihatarisha mchakato wa msimamizi wa TCC (kwa mfano, kwa kuingiza msimbo kwenye mchakato wenye `com.apple.private.tcc.manager`), anaweza **kurekebisha hifadhidata ya TCC moja kwa moja** ili kuipa programu yoyote ruhusa yoyote ya TCC:<sup>[[12]](#references)</sup>

```sql
-- Grant Full Disk Access to a malicious binary (conceptual)
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.attacker.malware', 0, 2, 4, 1);

-- Grant camera access without a prompt
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceCamera', 'com.attacker.malware', 0, 2, 4, 1);
```

> [!CAUTION]
> Kurekebisha hifadhidata ya TCC ndiyo **njia ya mwisho ya kukwepa ulinzi wa faragha** — kunatoa ruhusa yoyote kimyakimya, bila kidokezo chochote kwa mtumiaji wala kiashirio kinachoonekana. Kihistoria, misururu kadhaa ya kupandisha mamlaka kwenye macOS imeishia kwa kuandika kwenye hifadhidata ya TCC kama hatua ya mwisho ya shambulizi.

#### <span class="translation-source-anchor" id="keychain-database-access"></span>Ufikiaji wa Hifadhidata ya Keychain

Ufikiaji ghafi wa hifadhidata ya msingi ya keychain si sawa na ufikiaji wa siri katika maandishi wazi. Ikiwa mpaka mwingine wa mamlaka unamwezesha mshambulizi kunakili hifadhidata, bado atalazimika kushambulia nyenzo za ufunguo na ACL za vipengee; tazama ukurasa maalum wa [macOS Keychain](../../macos-red-teaming/macos-keychain.md) badala ya kudhani kuwa haki maalum ya kidhibiti cha DataVault inatosha.

#### <span class="translation-source-anchor" id="backup-copy-boundary-time-machine"></span>Mpaka wa nakala rudufu: Time Machine

Uchambuzi wa mwaka 2026 ulionyesha muundo wa jumla wenye manufaa: `backupd` hubeba `com.apple.rootless.datavault.controller` na Ruhusa Kamili ya Kufikia Diski ili iweze kunakili hifadhi zilizolindwa. Katika usanidi uliojaribiwa, `/private/var/folders` ilijumuishwa katika Time Machine, na nakala rudufu iliyopachikwa haikutekeleza mpaka wa DataVault wa mfumo unaotumika. Mtafiti alitumia njia hii kupata hifadhi ya SQLite ya Muda wa Skrini na kusoma PIN yake ya vizuizi katika maandishi wazi bila kufungua vault inayotumika. Ichukulie hii kama **shambulio la mpaka wa nakala**: kagua wawakilishi wa chelezo, uhamishaji, uhamisho wa mfumo, uorodheshaji na uchunguzi wa hitilafu ambao wanaweza kuunda data ya vault chini ya mfumo wa kupachika au njia yenye vizuizi hafifu zaidi.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
# Confirm the deputy's privileges and whether the source tree is included
codesign -d --entitlements - /System/Library/CoreServices/TimeMachine/backupd 2>&1
tmutil isexcluded /private/var/folders

# Inspect the newest mounted backup; paths vary per host
backup="$(tmutil latestbackup)"
db="$(find "$backup/Data/private/var/folders" -path '*/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite' -print -quit 2>/dev/null)"
sqlite3 "$db" 'SELECT ZPASSCODE1 FROM ZCOREORGANIZATIONSETTINGS WHERE ZPASSCODE1 IS NOT NULL LIMIT 1;'
```

Tabia hii hutegemea toleo na mpangilio wa nakala rudufu. Ijaribu kwenye toleo lengwa, na kumbuka kuwa hifadhi lengwa ya Time Machine iliyosimbwa kwa njia fiche hulinda nakala tu ikiwa imefungwa; ikishapachikwa, vidhibiti vyake vya ufikiaji huwa sehemu ya eneo la mashambulizi.

### <span class="translation-source-anchor" id="real-world-cves-involving-datavaulttcc-bypass"></span>CVE halisi zinazohusisha ukwepaji wa DataVault/TCC

| CVE | Maelezo |
|---|---|
| CVE-2024-44131 | Mashindano ya kiungo cha ishara ya FileProvider yanayomwezesha msaidizi mwenye mapendeleo kufikia data iliyolindwa na TCC ([Jamf](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/))<sup>[[5]](#references)</sup> |
| CVE-2023-40424 | Kama root, **unda mtumiaji mpya ambaye `NFSHomeDirectory` yake inaelekeza kwenye `TCC.db` inayodhibitiwa na mshambuliaji**; mtumiaji anapoingia, `tccd` huitumia na ruhusa za ufikiaji huanza kutumika, hivyo data ya watumiaji wengine hufikiwa ([Kandji](https://blog.kandji.io/malware-bypass-tcc))<sup>[[6]](#references)</sup> |
| CVE-2021-30970 | "powerdir": kubadilisha saraka ya nyumbani ya mtumiaji ili kupandikiza TCC.db inayodhibitiwa na mshambuliaji ([Microsoft](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/))<sup>[[7]](#references)</sup> |
| CVE-2021-30713 | Dosari ya hitimisho la kifurushi inayoruhusu programu **kurithi ruhusa za TCC za kifurushi kilichotoa ruhusa** bila kuuliza; **XCSSET** iliitumia porini kupiga picha ya skrini ya eneo-kazi ([Jamf](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/))<sup>[[8]](#references)</sup> |
| CVE-2020-9934 | `tccd` iliunda njia ya hifadhidata kutoka kwa `$HOME`, kwa hiyo `launchctl setenv HOME` ilielekeza upya njia hiyo kwenye `TCC.db` inayodhibitiwa na mshambuliaji ([Matt Shockley](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8))<sup>[[9]](#references)</sup> |
| CVE-2020-29621 | `coreaudiod` ilikuwa na `com.apple.private.tcc.manager` **na** ilikuwa imezima uthibitishaji wa maktaba, kwa hiyo programu-jalizi ya HAL iliyowekwa kwenye `/Library/Audio/Plug-Ins/HAL` ingeweza kutoa haki zozote za TCC ([Wojciech Reguła](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/))<sup>[[10]](#references)</sup> |



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Microsoft yagundua udhaifu mpya wa macOS, Shrootless, unaoweza kukwepa Ulinzi wa Uadilifu wa Mfumo](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [2] [Uchambuzi wa Kiufundi: CVE-2022-22583 - Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)
- [3] [MacDirtyCow - Inafaa Kufanywa Vibaya](https://worthdoingbadly.com/macdirtycow/)
- [4] [Usalama wa Mfumo wa Apple — Ulinzi wa Data](https://support.apple.com/guide/security/data-protection-overview-sece3bee0835/web)
- [5] [Jamf Threat Labs - CVE-2024-44131: Njia ya kukwepa TCC inaiba data kutoka iCloud](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)
- [6] [Kandji - Kufichua programu hasidi za macOS: Kukwepa TCC](https://blog.kandji.io/malware-bypass-tcc)
- [7] [Udhaifu mpya wa macOS, "powerdir," unaweza kusababisha ufikiaji usioidhinishwa wa data ya mtumiaji](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)
- [8] [Njia ya kukwepa TCC ya siku sifuri yagunduliwa katika programu hasidi ya XCSSET](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)
- [9] [CVE-2020–9934: Kukwepa Mfumo wa Uwazi, Idhini na Udhibiti (TCC) wa macOS](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)
- [10] [Cheza muziki na ukwepe TCC, yaani CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [11] [Janga la Masasisho ya OTA ya Apple (Picha za APFS)](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [12] [Objective-See — Unyonyaji wa TCC](https://objective-see.org/blog/blog_0x4C.html)
- [13] [XNU `stat.h` — `UF_DATAVAULT`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h)
- [14] [Jinsi ya kukwepa msimbo wako wa siri wa Screen Time — uchanganuzi wa chanzo na Time Machine/DataVault](https://tangled.org/dunkirk.sh/zera/commit/e6b6236c395e5c9ec1a27ad2a76217d8cc2b4312)
{{#include ../../../banners/hacktricks-training.md}}
