# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM ya macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

**NVRAM** (Kumbukumbu Isiyofutika ya Ufikiaji wa Nasibu) huhifadhi hali ya programu dhibiti na ya kuwasha mapema nje ya mfumo wa kawaida wa faili wa macOS. Athari yake kwa usalama hutegemea kigezo na usanifu wa kuwasha:

| Kigezo | Madhumuni / umuhimu wa usalama |
|---|---|
| `boot-args` | Hoja zinazotolewa kwa kernel. Hoja za utatuzi au zinazopunguza usalama huchujwa isipokuwa sera ya kuwasha ziruhusu. |
| `csr-active-config` | Kipimo-bit cha SIP kwenye Mac za Intel. Kwenye Apple silicon, sera inayolingana huhifadhiwa kwenye `LocalPolicy` ya kila ujazo, na haitegemei kigezo hiki moja kwa moja. |
| `efi-boot-device` / `efi-boot-device-data` | Lengo la kuwasha EFI la Intel. |
| `boot-volume` | Hali ya uteuzi wa ujazo wa kuwasha ya Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Mifano ya mipangilio ya kawaida inayodumu. |

Tofauti muhimu ni kati ya **data iliyohifadhiwa kwenye NVRAM** na **sera ya usalama inayokubaliwa na mnyororo wa kuwasha**. Kwenye Apple silicon, Secure Enclave hutia saini `LocalPolicy` ya kila kundi la ujazo wa kuwasha; nonce iliyohifadhiwa katika Secure Storage Component hutoa kinga dhidi ya mashambulizi ya kurudia. Kwa hiyo, kubadilisha sifa ya NVRAM yenye jina linalofanana hakubadilishi sera ya kuwasha iliyokubaliwa.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Ufikiaji wa NVRAM kutoka Nafasi ya Mtumiaji

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Kusoma na Kukusanya Msingi Linganishi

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

Usiainishe kila ufunguo usiofahamika kuwa hasidi. Vifaa, recoveryOS, masasisho, Find My na hitilafu za kuwasha vyote huunda vigezo vinavyotegemea modeli na toleo. Linganisha nakala na msingi linganishi wa awali kutoka kwenye **Mac iyo hiyo**, na uchukulie blobu za jozi zisizotarajiwa, mabadiliko ya uteuzi wa kuwasha au hoja zinazopunguza usalama kuwa vidokezo vya kufuatilia, si uthibitisho wa kuingiliwa.

### <span class="translation-source-anchor" id="writing-nvram"></span>Kuandika NVRAM

Root inaweza kuunda au kubadilisha vigezo vingi vya kawaida, lakini vigezo vilivyolindwa pia hutegemea nafasi ya majina ya kigezo, SIP, kanuni za kernel kwa kila kigezo na haki maalum za Apple zilizowekewa vizuizi. Kwa hivyo, `sudo` kufanikiwa kwa ufunguo maalum usio na madhara **hakuthibitishi** kwamba mchakato unaweza kurekebisha `boot-args`, SIP au vigezo vya eneo la mfumo.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Epuka `nvram -c` wakati wa majaribio: huomba kufutwa kwa vigezo vyote vinavyoweza kufutwa na inaweza kubadilisha tabia ya kuwasha/urejeshaji. Baadhi ya vigezo vinaweza kubadilishwa na kernel pekee, vinalindwa na haki maalum, hufichwa vinaposomwa, au vinaweza kufutwa tu wakati wa kuweka upya NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Haki Maalum za NVRAM na `CS_NVRAM_UNRESTRICTED`

Wakati wa exec, XNU huweka `com.apple.rootless.restricted-nvram-variables.heritable` kwenye ramani ya bendera ya mchakato **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Hii si sawa na ukaguzi wa kawaida wa effective UID 0. Pia kuna haki maalum za faragha zenye wigo finyu zaidi kwa vigezo au shughuli mahususi.

Kagua haki maalum badala ya kutegemea mstari wa jumla wa bendera unaochapishwa na `codesign`:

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

Unapokagua msaidizi mwenye mapendeleo ya juu, fuatilia **utambulisho halisi wa mteja na njia ya ombi**. Hitilafu ya “deputy aliyechanganyikiwa” katika huduma yenye haki inaweza kuwa na manufaa zaidi kuliko kuita `nvram` moja kwa moja, lakini kigezo/operesheni inayoweza kufikiwa bado inaweza kuzuiwa na XNU.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Hali ya SIP kwenye Intel dhidi ya `LocalPolicy` ya Apple Silicon

### Intel: `csr-active-config`

Kwenye Intel, `csr-active-config` husimba misamaha ya `CSR_ALLOW_*`. Nafasi za biti zinazohusika kwa kawaida ni:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Soma mpangilio unaotumika kwa `csrutil status`; matokeo ghafi ya `nvram` yanaweza kutumia baiti za little-endian zilizosimbwa kwa asilimia. Tazama [SIP ya macOS](../macos-security-protections/macos-sip.md) kwa maelezo kuhusu ulinzi na athari za kuupita.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: kagua sera ya uanzishaji iliyokubaliwa

Kwenye Apple silicon, `sip0` katika `LocalPolicy` iliyotiwa saini na Secure Enclave huhifadhi biti za sera ya SIP ambazo hapo awali zilihifadhiwa katika NVRAM. Sehemu nyingine za sera zinazohusika ni `sip1` (ruhusu kushindwa kwa uthibitishaji wa root-hash ya SSV), `sip2` (usifunge kumbukumbu ya kernel kwa CTRR), na `sip3` (zima orodha ya ruhusa ya `boot-args` ya iBoot). Sehemu hizi zinaweza kubadilishwa tu kutoka kwa paired One True recoveryOS (1TR); kuwasha `sip3` pia kunahitaji kushusha kiwango hadi Usalama Huria.<sup>[[4]](#references)</sup>

Tumia shughuli za kuonyesha tu wakati wa kuorodhesha:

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
> Usitumie chaguo za `bputil` zinazobadilisha sera wakati wa ukaguzi. Uvunjaji wa kawaida wa usalama wa macOS haupaswi kuweza kuwasha sehemu zilizo hapo juu kimyakimya: njia ya kushusha kiwango inahitaji kimakusudi kuingia kwenye paired 1TR kimwili na uthibitishaji wa mmiliki.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Athari za Usalama

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` kama Kikuza Athari Baada ya Kuvamiwa

Hoja kama chaguo za utatuzi wa kernel, `kcsuffix=development`, au `amfi_get_out_of_my_way=1` zinaweza kudhoofisha hatua za baadaye za uanzishaji, lakini tu ikiwa mfumo unazikubali. Kwenye Apple silicon yenye Usalama Kamili au Usalama Uliopunguzwa, iBoot huchuja hoja zinazopunguza usalama; hoja zisizozuiliwa zinahitaji kushusha kiwango cha sera ya `sip3` kulikofafanuliwa hapo juu. Kwenye Intel, kizuizi cha NVRAM cha SIP vilevile huzuia kuchukulia ganda la root kuwa na udhibiti wa moja kwa moja wa `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Tazama [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) na [utatuzi wa kernel](macos-kernel-extensions.md) badala ya kudhani kuwa hoja ya zamani hufanya kazi vivyo hivyo katika kila toleo la macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Utekelezaji wa `rc.trampoline` unaotegemea NVRAM

Utafiti wa hivi karibuni uliandika mtumiaji mahususi wa data ya NVRAM: programu ya mfumo ya Apple `/System/Library/CoreServices/rc.trampoline`. launchd inapoona hoja ya uanzishaji `rc.trampoline=1`, kazi hii ya uanzishaji husoma kipengele cha `apple-trusted-trampoline` kutoka `IODeviceTree:/options`, hukihifadhi kwenye faili ya muda inayotekelezeka, huianzisha ikiwa imesimamishwa, hukagua hali yake ya kutia saini msimbo, huondoa kiungo chake kisha huiendeleza. Kazi hii ya uanzishaji huzuia launchd hadi mchakato-toto ukamilike.<sup>[[5]](#references)</sup>

Hii ni **mbinu ya kudumisha uwepo baada ya kushusha kiwango, si njia ya kupita SIP**. Njia iliyoonyeshwa ilihitaji SIP izimwe ili kazi ya uanzishaji iendeshwe na `boot-args` iweze kuwekwa. Utafiti pia ulibaini kikomo cha takriban KB 390 kwa ukubwa wa thamani. Thamani yake ni kwamba baiti zinazoweza kutekelezwa zinaweza kuwekwa nje ya mfumo wa kawaida wa faili na kutengenezwa wakati wa kuwasha baada ya mshambulizi tayari kupata uwezo wa kushusha kiwango cha usalama unaohitajika.<sup>[[5]](#references)</sup>

Tafuta vizalia vyote viwili vinavyohitajika pamoja na tukio la launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Vigezo maalum vya NVRAM vya hiari ni **hifadhi** tu; havitekelezi chochote isipokuwa firmware, kipengele cha kuwasha cha Apple, au utaratibu tofauti wa kudumisha uwepo uvichukue. Tofauti hii huzuia kuzidisha madai kwamba alama kama `nvram attacker-config=...` husababisha utekelezaji wa msimbo wa firmware.

## <span class="translation-source-anchor" id="enumeration-script"></span>Hati ya Uorodheshaji

<details>
<summary>Ukaguzi wa NVRAM na sera ya kuwasha ya Apple silicon</summary>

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



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa Usalama wa Mfumo wa Apple — Mchakato wa kuwasha](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Masasisho ya Usalama ya Apple — CVE zinazohusiana na NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Usalama wa Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Usalama wa Mfumo wa Apple — Yaliyomo kwenye faili ya LocalPolicy ya Mac yenye Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Zaidi ya LaunchAgents za zamani — Kudumisha uwepo kupitia NVRAM kwa kutumia apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
