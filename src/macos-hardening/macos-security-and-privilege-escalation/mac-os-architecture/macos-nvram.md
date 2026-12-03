# macOS NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

**NVRAM** (неиспарљива меморија са случајним приступом) чува фирмвер и стање раног покретања изван уобичајеног macOS система датотека. Њен безбедносни значај зависи и од променљиве и од архитектуре покретања:

| Променљива | Намена / значај за безбедност |
|---|---|
| `boot-args` | Аргументи прослеђени језгру. Аргументи за отклањање грешака или они који смањују безбедност филтрирају се осим ако их политика покретања дозвољава. |
| `csr-active-config` | Битмаска SIP-а на Intel Mac рачунарима. На Apple silicon рачунарима, еквивалентна политика се чува у `LocalPolicy` за сваки волумен и не верује се директно вредности ове променљиве. |
| `efi-boot-device` / `efi-boot-device-data` | Циљ EFI покретања на Intel рачунарима. |
| `boot-volume` | Стање избора волумена за покретање на Apple silicon рачунарима. |
| `SystemAudioVolume`, `prev-lang:kbd` | Примери уобичајених трајних подешавања. |

Важна је разлика између **података ускладиштених у NVRAM-у** и **безбедносне политике коју прихвата ланац покретања**. На Apple silicon рачунарима, Secure Enclave потписује `LocalPolicy` за сваку групу волумена за покретање; nonce који се чува у Secure Storage Component-у спречава поновно репродуковање. Због тога, промена својства NVRAM-а са сличним именом сама по себи не преписује прихваћену политику покретања.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Приступ NVRAM-у из корисничког простора

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Читање и прикупљање основних података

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

Не означавајте сваки непознати кључ као злонамеран. Хардвер, recoveryOS, ажурирања, Find My и неуспела покретања стварају променљиве које зависе од модела и верзије. Упоредите снимак са претходним основним стањем са **истог Mac рачунара**, а неочекиване бинарне блокове, промењени избор покретања или аргументе који смањују безбедност третирајте као трагове, а не као доказ компромитовања.

### <span class="translation-source-anchor" id="writing-nvram"></span>Уписивање у NVRAM

Root може да креира или измени многе уобичајене променљиве, али заштићене променљиве додатно зависе од простора имена променљиве, SIP-а, правила језгра за појединачне променљиве и ограничених Apple овлашћења. Стога, ако `sudo` успе за безопасан прилагођени кључ, то **не** доказује да процес може да измени `boot-args`, SIP или променљиве системских области.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Током тестирања избегавајте `nvram -c`: ова команда захтева брисање свих променљивих које могу да се избришу и може да промени понашање покретања/опоравка. Неке променљиве може да мења само језгро, заштићене су овлашћењима, скривене су при читању или се могу избрисати само при ресетовању NVRAM-а.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM овлашћења и `CS_NVRAM_UNRESTRICTED`

У тренутку извршавања, XNU мапира `com.apple.rootless.restricted-nvram-variables.heritable` у процесну заставицу **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Ово није исто што и уобичајена провера ефективног UID-а 0. Постоје и ужа приватна овлашћења за одређене променљиве или операције.

Прегледајте овлашћења уместо да се ослањате на ред са општим заставицама који исписује `codesign`:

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

При провери привилегованог помоћног програма, пратите **стварни идентитет клијента и путању захтева**. Грешка типа „збуњени заменик“ у сервису са овлашћењима може бити кориснија од директног позивања `nvram`, али XNU и даље може да ограничава доступну променљиву или операцију.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Стање Intel SIP-а и Apple Silicon `LocalPolicy`

### Intel: `csr-active-config`

На Intel-у, `csr-active-config` кодира изузетке `CSR_ALLOW_*`. Битске позиције које су најчешће релевантне су:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Ефективну поставку прочитајте помоћу команде `csrutil status`; необрађени излаз команде `nvram` може да садржи бајтове у little-endian формату, кодиране процентима. Погледајте [macOS SIP](../macos-security-protections/macos-sip.md) за информације о заштити и последицама њеног заобилажења.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: проверите прихваћену политику покретања

На Apple Silicon-у, `sip0` у потписаном Secure Enclave-ом `LocalPolicy` садржи битове SIP политике који су се раније чували у NVRAM-у. Остала релевантна поља политике су `sip1` (дозволи неуспех провере коренског хеша SSV-а), `sip2` (не закључавај меморију језгра помоћу CTRR-а) и `sip3` (онемогући iBoot-ову листу дозвољених вредности за `boot-args`). Ова поља се могу мењати само из упареног One True recoveryOS-а (1TR); за омогућавање `sip3` потребно је и спуштање на ниво Permissive Security.<sup>[[4]](#references)</sup>

Током пописивања користите само операције за приказ:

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
> Током провере не користите опције команде `bputil` које мењају политику. Уобичајено компромитовање macOS-а не би требало да омогући тихо укључивање горенаведених поља: поступак спуштања нивоа намерно захтева физички приступ упареном 1TR-у и потврду идентитета власника.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Безбедносне последице

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` као појачивач након компромитовања

Аргументи као што су опције за отклањање грешака у језгру, `kcsuffix=development` или `amfi_get_out_of_my_way=1` могу да ослабе касније фазе покретања, али само ако их платформа прихвата. На Apple Silicon-у у режиму Full или Reduced Security, iBoot филтрира аргументе који смањују безбедност; аргументи без ограничења захтевају претходно описано спуштање нивоа политике `sip3`. На Intel-у, SIP-ово ограничење NVRAM-а такође спречава да се претпостави како приступ root љусци аутоматски омогућава контролу над `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Погледајте [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) и [отклањање грешака у језгру](macos-kernel-extensions.md), уместо да претпоставите да се некадашњи аргумент исто понаша у сваком издању macOS-а.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Извршавање `rc.trampoline` уз податке из NVRAM-а

Недавна истраживања документују конкретан програм који користи податке из NVRAM-а: Apple-ов платформски бинарни фајл `/System/Library/CoreServices/rc.trampoline`. Када launchd уочи аргумент покретања `rc.trampoline=1`, овај задатак при покретању чита својство `apple-trusted-trampoline` из `IODeviceTree:/options`, уписује га у привремену извршну датотеку, покреће је суспендовану, проверава њено стање потписа кода, уклања јој везу, а затим је наставља. Задатак при покретању блокира launchd док се подређени процес не заврши.<sup>[[5]](#references)</sup>

Ово је **механизам за постојаност након спуштања нивоа, а не заобилажење SIP-а**. За приказани поступак било је потребно онемогућити SIP како би се задатак при покретању извршио и како би могло да се постави `boot-args`. Истраживање је такође утврдило да је горња граница величине вредности приближно 390 KB. Његова вредност је у томе што извршни бајтови могу да се налазе изван уобичајеног система датотека и да се материјализују током покретања, након што нападач већ стекне потребно снижење нивоа безбедности.<sup>[[5]](#references)</sup>

Потражите оба неопходна артефакта и догађај launchd-а:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Произвољне прилагођене NVRAM променљиве су иначе само **складиште**: не извршавају ништа осим ако их не користе фирмвер, Apple-ова компонента за покретање или посебан механизам за постојаност. Ова разлика спречава претеривање када се маркер као што је `nvram attacker-config=...` представља као извршавање кода фирмвера.

## <span class="translation-source-anchor" id="enumeration-script"></span>Скрипта за набрајање

<details>
<summary>Провера NVRAM-а и смерница за покретање на Apple silicon уређајима</summary>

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



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Apple-ов водич за безбедност платформе — Процес покретања](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple-ова безбедносна ажурирања — CVE-ови повезани са NVRAM-ом](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Безбедност Apple T2 чипа](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple-ова безбедност платформе — Садржај датотеке LocalPolicy за Mac са Apple silicon чипом](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Више од добрих старих LaunchAgents — Одржавање постојаности кроз NVRAM помоћу apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
