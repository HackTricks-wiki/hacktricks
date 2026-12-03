# macOS-NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

**NVRAM** (nie-vlugtige ewekansige-toeganggeheue) stoor fermware- en vroeë selflaaitoestand buite die gewone macOS-lêerstelsel. Die sekuriteitsimpak daarvan hang af van sowel die veranderlike as die selflaaiargitektuur:

| Veranderlike | Doel / sekuriteitsrelevansie |
|---|---|
| `boot-args` | Argumente wat aan die kern aangebied word. Ontfoutings- of sekuriteitsverswakkende argumente word gefiltreer, tensy die selflaaibeleid dit toelaat. |
| `csr-active-config` | SIP-bitmasker op Intel-Macs. Op Apple-silikon word die ekwivalente beleid in die per-volume-`LocalPolicy` gedra, en word dit nie direk op grond van hierdie veranderlike vertrou nie. |
| `efi-boot-device` / `efi-boot-device-data` | Intel EFI-selflaaiteiken. |
| `boot-volume` | Apple-silikon se status vir selflaaivolumekeuse. |
| `SystemAudioVolume`, `prev-lang:kbd` | Voorbeelde van gewone aanhoudende instellings. |

Die belangrike onderskeid is tussen **data wat in NVRAM gestoor word** en ’n **sekuriteitsbeleid wat deur die selflaaiketting aanvaar word**. Op Apple-silikon onderteken die Secure Enclave ’n `LocalPolicy` per selflaaivolumegroep; ’n nonce wat in die Secure Storage Component gehou word, bied beskerming teen herhalingsaanvalle. Gevolglik herskryf die verandering van ’n NVRAM-eienskap met ’n soortgelyke naam nie vanself die aanvaarde selflaaibeleid nie.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>NVRAM-toegang vanuit gebruikersruimte

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Lees en insameling van basislyndata

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Moenie elke onbekende sleutel as kwaadwillig klassifiseer nie. Hardeware, recoveryOS, opdaterings, Find My en selflaaifoute skep almal veranderlikes wat van model en weergawe afhang. Vergelyk ’n vaslegging met ’n vroeëre basislyn van dieselfde **Mac**, en beskou onverwagte binêre blokke, veranderde selflaaikeuse of sekuriteitsverswakkende argumente as leidrade eerder as bewys van ’n kompromittering.

### <span class="translation-source-anchor" id="writing-nvram"></span>Skryf na NVRAM

Root kan baie gewone veranderlikes skep of verander, maar beskermde veranderlikes is ook afhanklik van die veranderlikenaamruimte, SIP, kernreëls per veranderlike en beperkte Apple-regte. Daarom bewys die feit dat `sudo` slaag vir ’n onskadelike pasgemaakte sleutel **nie** dat die proses `boot-args`, SIP of stelselstreekveranderlikes kan wysig nie.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Vermy `nvram -c` tydens toetsing: dit versoek die verwydering van alle veranderlikes wat verwyder kan word en kan selflaai-/herstelgedrag verander. Sommige veranderlikes is slegs vir die kern, word deur regte beskerm, is versteek wanneer dit gelees word, of kan slegs tydens ’n NVRAM-terugstelling verwyder word.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM-regte en `CS_NVRAM_UNRESTRICTED`

Tydens exec karteer XNU `com.apple.rootless.restricted-nvram-variables.heritable` na die prosesvlag **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Dit is nie gelykstaande aan die gewone effektiewe UID 0-kontrole nie. Daar is ook nouer private regte vir spesifieke veranderlikes of bewerkings.

Ondersoek die regte eerder as om op die generiese vlae-reël te vertrou wat deur `codesign` vertoon word:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Wanneer jy ’n bevoorregte helper oudit, spoor die **werklike kliëntidentiteit en versoekpad** na. ’n Verwarring-van-verantwoordelikhede-fout in ’n diens met regte kan nuttiger wees as om `nvram` direk aan te roep, maar XNU kan steeds die bereikbare veranderlike/handeling beperk.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Intel-SIP-toestand teenoor Apple Silicon se `LocalPolicy`

### Intel: `csr-active-config`

Op Intel kodeer `csr-active-config` die `CSR_ALLOW_*`-uitsonderings. Die bitposisies wat gewoonlik ter sake is, is:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Lees die effektiewe instelling met `csrutil status`; rou `nvram`-afvoer kan persentasiegekodeerde little-endian-grepe gebruik. Sien [macOS SIP](../macos-security-protections/macos-sip.md) vir die implikasies vir beskerming en omseiling.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: inspekteer die aanvaarde selflaaibeleid

Op Apple silicon bevat `sip0` in die Secure Enclave-ondertekende `LocalPolicy` die SIP-beleidsbisse wat voorheen in NVRAM gestoor is. Die ander tersaaklike beleidsvelde is `sip1` (laat ’n SSV-wortelhash-verifikasiefout toe), `sip2` (moenie kerngeheue met CTRR sluit nie), en `sip3` (deaktiveer iBoot se `boot-args`-toelatingslys). Hierdie velde kan slegs vanuit ’n gepaarde One True recoveryOS (1TR) verander word; om `sip3` te aktiveer, vereis ook ’n afgradering na Permissive Security.<sup>[[4]](#references)</sup>

Gebruik tydens enumerasie slegs die vertoonbewerkings:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> Moenie `bputil`-opsies wat die beleid verander tydens ’n oudit gebruik nie. ’n Gewone macOS-inbraak behoort nie die bogenoemde velde ongemerk te kan aanskakel nie: die afgraderingspad vereis doelbewus fisiese toegang tot gepaarde 1TR en eienaarverifikasie.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Sekuriteitsimplikasies

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` as ’n versterker ná ’n inbraak

Argumente soos kernontfoutingsopsies, `kcsuffix=development` of `amfi_get_out_of_my_way=1` kan latere selflaaifases verswak, maar slegs wanneer die platform dit aanvaar. Op Apple silicon in Full of Reduced Security filtreer iBoot argumente wat sekuriteit verminder; onbeperkte argumente vereis die `sip3`-beleidsafgradering wat hierbo beskryf word. Op Intel verhoed SIP se NVRAM-beperking eweneens dat ’n worteldop outomaties as beheer oor `boot-args` beskou word.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Sien eerder [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) en [kernontfouting](macos-kernel-extensions.md) as om aan te neem dat ’n historiese argument op elke macOS-vrystelling dieselfde werk.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>NVRAM-gesteunde uitvoering van `rc.trampoline`

Onlangse navorsing het ’n konkrete verbruiker van NVRAM-data gedokumenteer: die Apple-platformbinêre `/System/Library/CoreServices/rc.trampoline`. Wanneer launchd die `rc.trampoline=1`-selflaaiargument sien, lees hierdie selflaaitaak die `apple-trusted-trampoline`-eienskap uit `IODeviceTree:/options`, skryf dit na ’n tydelike uitvoerbare lêer, begin dit opgeskort, kontroleer die kodeondertekeningstatus daarvan, ontkoppel dit en hervat dit dan. Die selflaaitaak blokkeer launchd totdat die kindproses eindig.<sup>[[5]](#references)</sup>

Dit is ’n **volhardingsprimitief ná ’n afgradering, nie ’n SIP-omseiling nie**. Die gedemonstreerde pad het vereis dat SIP gedeaktiveer is sodat die selflaaitaak kon loop en `boot-args` ingestel kon word. Die navorsing het ook ’n geraamde maksimum waardegrootte van 390 KB waargeneem. Die waarde daarvan is dat uitvoerbare grepe buite die gewone lêerstelsel kan wees en tydens selflaai gematerialiseer kan word nadat ’n aanvaller reeds die vereiste sekuriteitsafgradering verkry het.<sup>[[5]](#references)</sup>

Soek na albei vereiste artefakte en die launchd-gebeurtenis:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Arbitrêre pasgemaakte NVRAM-veranderlikes is andersins slegs **berging**: hulle voer niks uit nie tensy firmware, ’n Apple-selflaaikomponent of ’n afsonderlike volhardingsmeganisme hulle gebruik. Hierdie onderskeid voorkom dat ’n merker soos `nvram attacker-config=...` verkeerdelik as kode-uitvoering deur firmware beskryf word.

## <span class="translation-source-anchor" id="enumeration-script"></span>Enumereerskrip

<details>
<summary>Oudit van NVRAM en selflaaibeleid op Apple silicon</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Apple Platform Security Guide — Selflaaiproses](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple Security Updates — CVE’s wat met NVRAM verband hou](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2-sekuriteit](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple Platform Security — Inhoud van ’n LocalPolicy-lêer vir ’n Mac met Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Verder as die goeie ou LaunchAgents — Volhard deur NVRAM met apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
