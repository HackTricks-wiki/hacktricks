# macOS-NVRAM

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

**NVRAM** (nichtflüchtiger Direktzugriffsspeicher) speichert Firmware- und Frühstartzustände außerhalb des normalen macOS-Dateisystems. Die Sicherheitsauswirkungen hängen sowohl von der Variablen als auch von der Startarchitektur ab:

| Variable | Zweck / Sicherheitsrelevanz |
|---|---|
| `boot-args` | An das Kernel übergebene Argumente. Debugging- oder sicherheitsmindernde Argumente werden gefiltert, sofern die Startrichtlinie sie nicht zulässt. |
| `csr-active-config` | SIP-Bitmaske auf Intel-Macs. Auf Apple-Silicon-Geräten wird die entsprechende Richtlinie in der volume-spezifischen `LocalPolicy` gespeichert und nicht direkt anhand dieser Variablen als vertrauenswürdig eingestuft. |
| `efi-boot-device` / `efi-boot-device-data` | Intel-EFI-Startziel. |
| `boot-volume` | Status der Auswahl des Startvolumes auf Apple Silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Beispiele für gewöhnliche persistente Einstellungen. |

Wichtig ist die Unterscheidung zwischen **in NVRAM gespeicherten Daten** und einer **von der Startkette akzeptierten Sicherheitsrichtlinie**. Auf Apple Silicon signiert die Secure Enclave eine `LocalPolicy` für jede Startvolumegruppe; ein im Secure Storage Component gespeicherter Nonce-Wert bietet Schutz vor Replay-Angriffen. Daher schreibt die Änderung einer ähnlich benannten NVRAM-Eigenschaft nicht von selbst die akzeptierte Startrichtlinie um.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>NVRAM-Zugriff aus dem Userspace

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Auslesen und Erfassung einer Baseline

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

Ordne nicht jeden unbekannten Schlüssel als bösartig ein. Hardware, recoveryOS, Updates, „Mein iPhone suchen“ und Startfehler führen sämtlich zu modell- und versionsabhängigen Variablen. Vergleiche eine Erfassung mit einer früheren Baseline desselben **Mac** und betrachte unerwartete Binärblobs, eine geänderte Startauswahl oder sicherheitsmindernde Argumente als Hinweise und nicht als Beweis für eine Kompromittierung.

### <span class="translation-source-anchor" id="writing-nvram"></span>NVRAM schreiben

Root kann viele gewöhnliche Variablen erstellen oder ändern. Geschützte Variablen hängen jedoch zusätzlich vom Variablen-Namespace, SIP, kernelspezifischen Regeln und eingeschränkten Apple-Berechtigungen ab. Wenn `sudo` bei einem harmlosen benutzerdefinierten Schlüssel erfolgreich ist, beweist das daher **nicht** , dass der Prozess `boot-args`, SIP oder Systembereichsvariablen ändern kann.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Verwende während Tests nicht `nvram -c`: Der Befehl fordert die Löschung aller löschbaren Variablen an und kann das Start- und Wiederherstellungsverhalten ändern. Manche Variablen sind nur für den Kernel zugänglich, durch Berechtigungen geschützt, beim Auslesen verborgen oder nur bei einem NVRAM-Reset löschbar.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>NVRAM-Berechtigungen und `CS_NVRAM_UNRESTRICTED`

Zum Zeitpunkt von exec ordnet XNU `com.apple.rootless.restricted-nvram-variables.heritable` dem Prozess-Flag **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`) zu. Dies entspricht nicht der gewöhnlichen Prüfung auf eine effektive UID von 0. Außerdem gibt es engere private Berechtigungen für bestimmte Variablen oder Vorgänge.

Prüfe die Berechtigungen, statt dich auf die allgemeine Flags-Zeile zu verlassen, die `codesign` ausgibt:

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

Bei der Prüfung eines privilegierten Hilfsprogramms sollten Sie die **tatsächliche Client-Identität und den Anfragepfad** nachverfolgen. Ein Confused-Deputy-Fehler in einem berechtigten Dienst kann nützlicher sein als der direkte Aufruf von `nvram`, doch die erreichbare Variable oder Operation kann durch XNU weiterhin eingeschränkt sein.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Intel-SIP-Status vs. Apple-Silicon-`LocalPolicy`

### Intel: `csr-active-config`

Bei Intel codiert `csr-active-config` die Ausnahmen `CSR_ALLOW_*`. Die häufig relevanten Bitpositionen sind:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Lesen Sie die wirksame Einstellung mit `csrutil status` aus; die rohe `nvram`-Ausgabe kann prozentkodierte Little-Endian-Bytes verwenden. Informationen zu Schutzwirkung und Umgehungsmöglichkeiten finden Sie unter [macOS SIP](../macos-security-protections/macos-sip.md).

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: die akzeptierte Boot-Richtlinie prüfen

Auf Apple Silicon enthält `sip0` in der von der Secure Enclave signierten `LocalPolicy` die SIP-Richtlinienbits, die früher im NVRAM gespeichert wurden. Die weiteren relevanten Richtlinienfelder sind `sip1` (einen Fehler bei der SSV-Root-Hash-Prüfung zulassen), `sip2` (den Kernel-Speicher nicht mit CTRR sperren) und `sip3` (die Zulassungsliste für `boot-args` von iBoot deaktivieren). Diese Felder lassen sich nur über ein gekoppeltes One True recoveryOS (1TR) ändern; zum Aktivieren von `sip3` ist außerdem ein Downgrade auf Permissive Security erforderlich.<sup>[[4]](#references)</sup>

Verwenden Sie bei der Auflistung ausschließlich die Anzeigeoperationen:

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
> Verwenden Sie bei einer Prüfung keine richtlinienändernden Optionen von `bputil`. Eine normale Kompromittierung von macOS sollte die oben genannten Felder nicht unbemerkt aktivieren können: Der Downgrade-Pfad erfordert ausdrücklich den physischen Zugriff auf das gekoppelte 1TR und eine Authentifizierung durch den Eigentümer.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Sicherheitsauswirkungen

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` als Verstärker nach einer Kompromittierung

Argumente wie Kernel-Debugging-Optionen, `kcsuffix=development` oder `amfi_get_out_of_my_way=1` können spätere Boot-Phasen schwächen, aber nur, wenn die Plattform sie akzeptiert. Unter Apple Silicon filtert iBoot in Full oder Reduced Security Argumente heraus, die die Sicherheit verringern; uneingeschränkt verwendbare Argumente erfordern das oben beschriebene Downgrade der `sip3`-Richtlinie. Auf Intel verhindert die NVRAM-Beschränkung von SIP gleichermaßen, dass eine Root-Shell automatisch als Kontrolle über `boot-args` betrachtet werden kann.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Lesen Sie stattdessen die Informationen zu [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) und [Kernel-Debugging](macos-kernel-extensions.md), anstatt anzunehmen, dass sich ein historisches Argument in jeder macOS-Version gleich verhält.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Ausführung von NVRAM-gestütztem `rc.trampoline`

Neuere Forschungsarbeiten dokumentierten einen konkreten Verbraucher von NVRAM-Daten: die Apple-Plattformdatei `/System/Library/CoreServices/rc.trampoline`. Wenn launchd das Boot-Argument `rc.trampoline=1` erkennt, liest diese Boot-Aufgabe die Eigenschaft `apple-trusted-trampoline` aus `IODeviceTree:/options`, schreibt sie in eine temporäre ausführbare Datei, startet diese angehalten, überprüft ihren Codesignaturstatus, entfernt ihre Verknüpfung und setzt sie anschließend fort. Die Boot-Aufgabe blockiert launchd, bis der Kindprozess beendet ist.<sup>[[5]](#references)</sup>

Dies ist ein **Persistenzmechanismus nach einem Downgrade, keine SIP-Umgehung**. Der nachgewiesene Pfad erforderte, dass SIP deaktiviert war, damit die Boot-Aufgabe ausgeführt und `boot-args` gesetzt werden konnte. Die Forschungsarbeiten stellten außerdem eine ungefähre Obergrenze von 390 KB für die Wertgröße fest. Der Wert liegt darin, dass ausführbare Bytes außerhalb des normalen Dateisystems gespeichert und während des Bootvorgangs materialisiert werden können, nachdem ein Angreifer bereits die erforderliche Sicherheitsherabstufung erreicht hat.<sup>[[5]](#references)</sup>

Suchen Sie nach beiden erforderlichen Artefakten und dem launchd-Ereignis:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Beliebige benutzerdefinierte NVRAM-Variablen sind ansonsten lediglich **Speicher**: Sie führen nichts aus, solange sie nicht von der Firmware, einer Apple-Bootkomponente oder einem separaten Persistenzmechanismus verwendet werden. Diese Unterscheidung verhindert, dass ein Marker wie `nvram attacker-config=...` fälschlich als Codeausführung durch die Firmware dargestellt wird.

## <span class="translation-source-anchor" id="enumeration-script"></span>Enumerationsskript

<details>
<summary>NVRAM- und Boot-Policy-Prüfung für Apple Silicon</summary>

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



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple Platform Security Guide — Bootvorgang](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Apple-Sicherheitsupdates — NVRAM-bezogene CVEs](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Apple T2-Sicherheit](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Apple Platform Security — Inhalt einer LocalPolicy-Datei für einen Mac mit Apple Silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Über die guten alten LaunchAgents hinaus — Persistenz über NVRAM mit apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
