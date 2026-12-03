# <span class="translation-source-anchor" id="macos-sealed-system-volume--datavault"></span>macOS zapečaćeni sistemski volumen i DataVault

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sealed-system-volume-ssv"></span>Zapečaćeni sistemski volumen (SSV)

### <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Počev od **macOS Big Sur (11.0)**, sistemski volumen je kriptografski zapečaćen pomoću **stabla heševa APFS snimka**. Ovo se naziva **zapečaćeni sistemski volumen (SSV)**. Sistemska particija se montira kao **samo za čitanje** , a svaka izmena narušava pečat, koji se proverava tokom pokretanja.<sup>[[11]](#references)</sup>

SSV pruža:
- **Otkrivanje neovlašćenih izmena** — svaka izmena sistemskih binarnih datoteka ili okvira menja koren Merkleovog stabla i poništava pečat koji je potpisao Apple
- **Proveru autentičnosti pri pokretanju** — lanac pokretanja proverava izabrani sistemski snimak pre nego što on postane korenski sistem datoteka
- **Otpornost na rootkite** — čak ni root korisnik ne može trajno da zameni datoteke u autentifikovanom sistemskom snimku, osim ako ne onemogući autentifikovani root ili ne ugrozi odobreni put ažuriranja

SSV štiti volumen **System** , a ne pridruženi upisivi volumen **Data** . Firmlinks spajaju oba volumena u imenski prostor vidljiv na putanji `/`, tako da putanja koja izgleda upisivo ne dokazuje da osnovni objekat pripada zapečaćenom snimku. FileVault i Data Protection štite poverljivost podataka u mirovanju; oni su odvojeni od integriteta koji obezbeđuje SSV.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="checking-ssv-status"></span>Provera statusa SSV-a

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

### <span class="translation-source-anchor" id="effective-system-view-ssv--cryptex-grafts"></span>Efektivni prikaz sistema: SSV + Cryptex graftovi

U novijim izdanjima macOS-a, nije nužno da svaki izvršni fajl vidljiv ispod putanje `/System` potiče iz SSV snimka iz kog je sistem pokrenut. **Cryptexi** su zasebno autentifikovane APFS slike diska čiji se sadržaj graftuje preko izabranih direktorijuma; Zato Rapid Security Responses mogu da zamene komponente osetljive na bezbednost bez ponovne izgradnje osnovnog SSV-a. Prilikom analize postojanosti ili poređenja sistemskog koda, popišite aktivne montirane sisteme datoteka i Preboot Cryptex skladište, umesto da izračunavate heš samo osnovnog snimka:

```bash
mount | grep -Ei 'cryptex|graft'
find /System/Volumes/Preboot/Cryptexes -maxdepth 4 -type d 2>/dev/null
```

Pojedinosti o lancu pokretanja i Rapid Security Response funkciji obrađene su u odeljku [Arhitektura macOS-a — Cryptexi](../mac-os-architecture/README.md#cryptexes-and-rapid-security-responses); ovaj odeljak se usredsređuje na samu granicu SSV-a.

### <span class="translation-source-anchor" id="ssv-writer-entitlements"></span>Ovlašćenja za pisanje u SSV

Određene Apple sistemske binarne datoteke imaju ovlašćenja koja im omogućavaju da menjaju zapečaćeni sistemski volumen ili upravljaju njime:

| Ovlašćenje | Svrha |
|---|---|
| `com.apple.private.apfs.revert-to-snapshot` | Vratite sistemski volumen na prethodni snimak |
| `com.apple.private.apfs.create-sealed-snapshot` | Napravite novi zapečaćeni snimak nakon ažuriranja sistema |
| `com.apple.rootless.install.heritable` | Upisivanje u putanje zaštićene SIP-om (nasleđuju ih podređeni procesi) |
| `com.apple.rootless.install` | Pisanje u putanje zaštićene SIP-om |

### <span class="translation-source-anchor" id="finding-ssv-writers"></span>Pronalaženje SSV pisaca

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

### <span class="translation-source-anchor" id="attack-scenarios"></span>Scenariji napada

#### <span class="translation-source-anchor" id="snapshot-rollback-attack"></span>Napad vraćanjem snimka stanja

Ako napadač kompromituje binarnu datoteku sa ovlašćenjem `com.apple.private.apfs.revert-to-snapshot`, može da **vrati sistemski volumen u stanje pre ažuriranja**, čime se ponovo aktiviraju poznate ranjivosti:

```bash
# Conceptual — the snapshot revert operation would:
# 1. List available snapshots
diskutil apfs listSnapshots disk3s1

# 2. Revert to an older snapshot (requires the entitlement)
# This restores the system to a state with known, patched vulnerabilities
```

> [!WARNING]
> Vraćanjem snimka stanja efektivno se **poništavaju bezbednosna ažuriranja** i ponovo aktiviraju ranjivosti jezgra i sistema koje su prethodno bile zakrpljene. Ovo je jedna od najopasnijih operacija koje su moguće na savremenom macOS-u.

#### <span class="translation-source-anchor" id="system-binary-replacement"></span>Zamena sistemskih binarnih datoteka

Uz zaobilaženje SIP-a i mogućnost upisivanja u SSV, napadač može da:

1. Montira sistemski volumen sa dozvolom za čitanje i upisivanje
2. Zameni sistemski demon ili biblioteku okvira trojanizovanom verzijom
3. Ponovo zapečati snimak stanja (ili prihvati nevažeći pečat ako je SIP već oslabljen)
4. Rukit opstaje nakon ponovnog pokretanja i nevidljiv je alatima za otkrivanje u korisničkom prostoru

### <span class="translation-source-anchor" id="real-world-cves"></span>Stvarne CVE ranjivosti

| CVE | Opis |
|---|---|
| CVE-2021-30892 | **Shrootless** — zaobilaženje SIP-a zloupotrebom ovlašćenja procesa `system_installd` `com.apple.rootless.install.heritable` radi pokretanja proizvoljnih skripti nakon instalacije ([Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/))<sup>[[1]](#references)</sup> |
| CVE-2022-22583 | Zaobilaženje SIP-a: `system_installd` je smestio skriptu koja se pokreće nakon instalacije u fasciklu zaštićenu SIP-om unutar `/tmp`, ali sam `/tmp` nije zaštićen SIP-om, pa je fascikla mogla biti zamenjena montiranjem slike preko nje ([Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html))<sup>[[2]](#references)</sup> |
| CVE-2022-46689 | **MacDirtyCow** — trka usled kopiranja pri upisu u XNU-u koja omogućava upisivanje u datoteke u vlasništvu korisnika root koje su samo za čitanje ([Worth Doing Badly](https://worthdoingbadly.com/macdirtycow/))<sup>[[3]](#references)</sup> |

---

## DataVault

### <span class="translation-source-anchor" id="basic-information-1"></span>Osnovne informacije

**DataVault** је заштита система датотека осетљивих датотека и директоријума којој се приступ одобрава на основу овлашћења. BSD заставица `UF_DATAVAULT` (`0x00000080`) означава објекат за који је потребно овлашћење и за читање и за писање; за разлику од уобичајеног DAC-а, само стицање привилегија корисника **root** или добијање пуног приступа диску не задовољава ту проверу док је заштита на снази.<sup>[[4]](#references)[[13]](#references)</sup>

Не користите „DataVault“ као синоним за сваку заштићену базу података. TCC базама података управљају правила специфична за TCC/FDA и SIP (погледајте [macOS TCC](macos-tcc/README.md)), док приступ ставкама привеска за кључеве зависи и од ACL-ова привеска за кључеве и криптографске заштите (погледајте [macOS Keychain](../../macos-red-teaming/macos-keychain.md)). Стварни примери DataVault-а обично се појављују као складишта у власништву сервиса испод `/private/var/folders/.../0/`, као што је складиште Screen Time-а; заставица је видљива као `datavault` у BSD заставицама датотеке када је могуће извршити stat над надређеним директоријумом.

### <span class="translation-source-anchor" id="datavault-controller-entitlements"></span>Овлашћења контролера DataVault-а

| Ovlašćenje | Граница |
|---|---|
| `com.apple.rootless.datavault.controller` | Приступ објектима `UF_DATAVAULT` и управљање њима<sup>[[13]](#references)</sup> |
| `com.apple.private.tcc.manager` | Управљање TCC одлукама; ово је сродна, али одвојена граница приватности |
| `com.apple.private.tcc.allow` | Заобилажење изабраних TCC сервиса наведених у вредности овлашћења |
| `com.apple.rootless.storage.TCC` | Писање у TCC складиште заштићено SIP-ом |

Процес који комбинује овлашћење контролера DataVault-а са функционалношћу FDA, резервног копирања, индексирања или IPC-а посебно је занимљив: потражите примитив „збуњеног посредника“ који копира заштићени објекат на обичну путању, уместо да покушава директно да отвори трезор.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="finding-datavault-controllers"></span>Проналажење контролера DataVault-а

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

### <span class="translation-source-anchor" id="attack-scenarios-1"></span>Сценарији напада

#### <span class="translation-source-anchor" id="direct-tcc-database-modification-separate-tcc-boundary"></span>Директна измена TCC базе података (одвојена TCC граница)

Ако нападач компромитује процес менаџера TCC-а (нпр. убризгавањем кода у процес који има `com.apple.private.tcc.manager`), може **директно да измени TCC базу података** и додели било којој апликацији било коју TCC дозволу:<sup>[[12]](#references)</sup>

```sql
-- Grant Full Disk Access to a malicious binary (conceptual)
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.attacker.malware', 0, 2, 4, 1);

-- Grant camera access without a prompt
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceCamera', 'com.attacker.malware', 0, 2, 4, 1);
```

> [!CAUTION]
> Измена TCC базе података је **крајње заобилажење заштите приватности** — нечујно додељује било коју дозволу, без икаквог упита кориснику или видљивог показатеља. Историјски гледано, више ланаца ескалације привилегија у macOS-у завршило се уписом у TCC базу података као завршним кораком.

#### <span class="translation-source-anchor" id="keychain-database-access"></span>Приступ бази података привеска за кључеве

Сиров приступ позадинској бази података привеска за кључеве није исто што и приступ тајнама у отвореном тексту. Ако друга граница привилегија омогући нападачу да копира базу података, и даље је потребно напасти кључни материјал и ACL-ове ставки; погледајте наменску страницу [macOS Keychain](../../macos-red-teaming/macos-keychain.md) уместо да претпоставите да је овлашћење контролера DataVault-а довољно.

#### <span class="translation-source-anchor" id="backup-copy-boundary-time-machine"></span>Granica rezervne kopije: Time Machine

Analiza iz 2026. godine pokazala je koristan opšti obrazac: `backupd` ima i `com.apple.rootless.datavault.controller` i puni pristup disku kako bi mogao da kopira zaštićena skladišta. U testiranoj konfiguraciji, `/private/var/folders` je bio obuhvaćen uslugom Time Machine, a montirana rezervna kopija nije primenjivala aktivnu granicu DataVault-a. Istraživač je to iskoristio da pronađe SQLite skladište funkcije Vreme ispred ekrana i pročita njegov PIN za ograničenja u običnom tekstu, bez otvaranja aktivnog trezora. Posmatrajte ovo kao **napad na granicu kopije**: popišite posrednike za pravljenje rezervnih kopija, izvoz, migraciju, indeksiranje i dijagnostiku koji mogu da materijalizuju podatke iz trezora na montiranom sistemu datoteka ili putanji sa slabijom zaštitom.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
# Confirm the deputy's privileges and whether the source tree is included
codesign -d --entitlements - /System/Library/CoreServices/TimeMachine/backupd 2>&1
tmutil isexcluded /private/var/folders

# Inspect the newest mounted backup; paths vary per host
backup="$(tmutil latestbackup)"
db="$(find "$backup/Data/private/var/folders" -path '*/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite' -print -quit 2>/dev/null)"
sqlite3 "$db" 'SELECT ZPASSCODE1 FROM ZCOREORGANIZATIONSETTINGS WHERE ZPASSCODE1 IS NOT NULL LIMIT 1;'
```

Ovo ponašanje zavisi od verzije i rasporeda rezervne kopije. Proverite ga na ciljnoj verziji sistema i imajte na umu da šifrovano odredište usluge Time Machine štiti kopiju samo dok je zaključana; kada se montira, njene kontrole pristupa postaju deo površine napada.

### <span class="translation-source-anchor" id="real-world-cves-involving-datavaulttcc-bypass"></span>Stvarni CVE-ovi koji uključuju zaobilaženje zaštite DataVault/TCC

| CVE | Opis |
|---|---|
| CVE-2024-44131 | Uslov trke sa simboličkom vezom u FileProvider-u omogućava privilegovanom pomoćnom programu da pristupi podacima zaštićenim TCC-om ([Jamf](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/))<sup>[[5]](#references)</sup> |
| CVE-2023-40424 | Kao root, **napravite novog korisnika čiji `NFSHomeDirectory` pokazuje na `TCC.db` kojim upravlja napadač**; pri prijavljivanju ga `tccd` učitava i primenjuju se dozvole, čime se pristupa podacima drugih korisnika ([Kandji](https://blog.kandji.io/malware-bypass-tcc))<sup>[[6]](#references)</sup> |
| CVE-2021-30970 | „powerdir“: promena korisnikovog početnog direktorijuma radi podmetanja TCC.db datoteke kojom upravlja napadač ([Microsoft](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/))<sup>[[7]](#references)</sup> |
| CVE-2021-30713 | Propust u zaključivanju o paketu omogućava aplikaciji da **nasledi TCC dozvole paketa-donora** bez upita; ranjivost je u praksi iskoristio **XCSSET** za snimanje ekrana radne površine ([Jamf](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/))<sup>[[8]](#references)</sup> |
| CVE-2020-9934 | `tccd` je pravio putanju do baze podataka na osnovu promenljive `$HOME`, pa ju je `launchctl setenv HOME` preusmeravao na `TCC.db` datoteku kojom upravlja napadač ([Matt Shockley](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8))<sup>[[9]](#references)</sup> |
| CVE-2020-29621 | `coreaudiod` je imao `com.apple.private.tcc.manager` **i** isključenu proveru biblioteka, pa je HAL dodatak postavljen u `/Library/Audio/Plug-Ins/HAL` mogao da dodeli proizvoljna TCC prava ([Wojciech Reguła](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/))<sup>[[10]](#references)</sup> |



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Microsoft otkriva novu ranjivost u macOS-u, Shrootless, koja može da zaobiđe zaštitu integriteta sistema](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [2] [Tehnička analiza: CVE-2022-22583 - Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)
- [3] [MacDirtyCow - Vredi raditi loše](https://worthdoingbadly.com/macdirtycow/)
- [4] [Apple безбедност платформе — заштита података](https://support.apple.com/guide/security/data-protection-overview-sece3bee0835/web)
- [5] [Jamf Threat Labs — CVE-2024-44131: заобилажење TCC-а краде податке са iCloud-а](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)
- [6] [Kandji — откривање macOS злонамерног софтвера: заобилажење TCC-а](https://blog.kandji.io/malware-bypass-tcc)
- [7] [Нова рањивост у macOS-у, „powerdir“, може да омогући неовлашћен приступ корисничким подацима](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)
- [8] [У злонамерном софтверу XCSSET откривено заобилажење TCC-а нултог дана](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)
- [9] [CVE-2020–9934: заобилажење оквира macOS Transparency, Consent, and Control (TCC)](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)
- [10] [Пустите музику и заобиђите TCC, односно CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [11] [Ноћна мора Apple OTA ажурирања (APFS снимци)](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [12] [Objective-See — експлоатација TCC-а](https://objective-see.org/blog/blog_0x4C.html)
- [13] [XNU `stat.h` — `UF_DATAVAULT`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h)
- [14] [Како заобићи сопствену шифру за Screen Time — анализа изворног кода и Time Machine-а/DataVault-а](https://tangled.org/dunkirk.sh/zera/commit/e6b6236c395e5c9ec1a27ad2a76217d8cc2b4312)
{{#include ../../../banners/hacktricks-training.md}}
