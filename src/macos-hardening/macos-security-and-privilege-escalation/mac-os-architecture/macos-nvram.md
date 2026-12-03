# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM di macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

**NVRAM** (memoria ad accesso casuale non volatile) memorizza firmware e stato di avvio iniziale al di fuori del normale file system di macOS. Il suo impatto sulla sicurezza dipende sia dalla variabile sia dall’architettura di avvio:

| Variabile | Scopo / rilevanza per la sicurezza |
|---|---|
| `boot-args` | Argomenti passati al kernel. Gli argomenti di debug o che riducono la sicurezza vengono filtrati, a meno che la policy di avvio non li consenta. |
| `csr-active-config` | Maschera di bit SIP sui Mac Intel. Sui Mac con Apple silicon, la policy equivalente è contenuta in `LocalPolicy` per volume e non viene considerata attendibile direttamente da questa variabile. |
| `efi-boot-device` / `efi-boot-device-data` | Destinazione di avvio EFI Intel. |
| `boot-volume` | Stato di selezione del volume di avvio Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Esempi di impostazioni persistenti ordinarie. |

La distinzione importante è tra **dati memorizzati nella NVRAM** e una **policy di sicurezza accettata dalla catena di avvio**. Sui Mac con Apple silicon, il Secure Enclave firma una `LocalPolicy` specifica per il gruppo di volumi di avvio; un nonce conservato nel Secure Storage Component fornisce protezione dai replay. Di conseguenza, modificare una proprietà NVRAM con un nome simile non riscrive di per sé la policy di avvio accettata.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Accesso alla NVRAM dallo spazio utente

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Lettura e raccolta di dati di riferimento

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

Non classificare come dannosa ogni chiave sconosciuta. Hardware, recoveryOS, aggiornamenti, Dov’è e gli errori di avvio generano tutti variabili che dipendono dal modello e dalla versione. Confronta una rilevazione con una baseline precedente dello **stesso Mac** e considera blob binari inattesi, cambiamenti nella selezione di avvio o argomenti che riducono la sicurezza come indizi, non come prova di compromissione.

### <span class="translation-source-anchor" id="writing-nvram"></span>Scrittura nella NVRAM

L’utente root può creare o modificare molte variabili ordinarie, ma le variabili protette dipendono anche dallo spazio dei nomi della variabile, da SIP, dalle regole del kernel per la singola variabile e da entitlement Apple con restrizioni. Pertanto, il fatto che `sudo` abbia esito positivo per una chiave personalizzata innocua **non** dimostra che il processo possa modificare `boot-args`, SIP o le variabili della regione di sistema.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Evita `nvram -c` durante i test: richiede l’eliminazione di tutte le variabili eliminabili e può modificare il comportamento di avvio e recupero. Alcune variabili sono accessibili solo dal kernel, protette da entitlement, nascoste in lettura o eliminabili solo durante un ripristino della NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Entitlement NVRAM e `CS_NVRAM_UNRESTRICTED`

Al momento di exec, XNU associa `com.apple.rootless.restricted-nvram-variables.heritable` al flag di processo **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Non equivale al normale controllo dell’UID effettivo 0. Esistono anche entitlement privati più circoscritti per determinate variabili o operazioni.

Esamina gli entitlement invece di fare affidamento sulla riga generica dei flag stampata da `codesign`:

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

Quando si verifica un helper con privilegi, traccia **l’identità effettiva del client e il percorso della richiesta**. Un bug di confused deputy in un servizio con entitlement può essere più utile dell’invocazione diretta di `nvram`, ma XNU potrebbe comunque limitare la variabile o l’operazione raggiungibile.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Stato SIP su Intel e `LocalPolicy` su Apple Silicon

### Intel: `csr-active-config`

Su Intel, `csr-active-config` codifica le eccezioni `CSR_ALLOW_*`. Le posizioni dei bit comunemente rilevanti sono:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Leggi l’impostazione effettiva con `csrutil status`; l’output grezzo di `nvram` può usare byte little-endian codificati in percentuale. Vedi [SIP di macOS](../macos-security-protections/macos-sip.md) per le implicazioni relative alla protezione e all’elusione.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: esaminare la policy di avvio accettata

Su Apple Silicon, `sip0` nella `LocalPolicy` firmata dal Secure Enclave contiene i bit della policy SIP precedentemente memorizzati in NVRAM. Gli altri campi della policy rilevanti sono `sip1` (consente un errore di verifica dell’hash radice SSV), `sip2` (non blocca la memoria del kernel con CTRR) e `sip3` (disabilita la allowlist di `boot-args` di iBoot). Questi campi sono modificabili solo da One True recoveryOS (1TR) abbinato; per abilitare `sip3` è inoltre necessario effettuare il downgrade a Permissive Security.<sup>[[4]](#references)</sup>

Durante l’enumerazione, usa solo le operazioni di visualizzazione:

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
> Non usare le opzioni di `bputil` che modificano la policy durante un audit. Una normale compromissione di macOS non dovrebbe poter attivare silenziosamente i campi sopra indicati: il percorso di downgrade richiede deliberatamente l’accesso fisico a 1TR abbinato e l’autenticazione del proprietario.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Implicazioni per la sicurezza

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` come amplificatore post-compromissione

Argomenti come le opzioni di debug del kernel, `kcsuffix=development` o `amfi_get_out_of_my_way=1` possono indebolire le fasi successive dell’avvio, ma solo se la piattaforma li accetta. Su Apple Silicon con Full o Reduced Security, iBoot filtra gli argomenti che riducono la sicurezza; per usare argomenti senza restrizioni è necessario il downgrade della policy `sip3` descritto sopra. Su Intel, la restrizione NVRAM di SIP impedisce analogamente di considerare una shell root come un controllo automatico di `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Consulta [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) e [debug del kernel](macos-kernel-extensions.md) invece di presumere che un argomento storico si comporti allo stesso modo in ogni versione di macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Esecuzione di `rc.trampoline` basata su NVRAM

Ricerche recenti hanno documentato un utilizzatore concreto di dati NVRAM: il binario della piattaforma Apple `/System/Library/CoreServices/rc.trampoline`. Quando launchd rileva l’argomento di avvio `rc.trampoline=1`, questa attività di avvio legge la proprietà `apple-trusted-trampoline` da `IODeviceTree:/options`, la scrive in un eseguibile temporaneo, lo avvia in stato sospeso, ne verifica lo stato di firma del codice, lo scollega e poi lo riprende. L’attività di avvio blocca launchd finché il processo figlio non termina.<sup>[[5]](#references)</sup>

Si tratta di una **primitiva di persistenza successiva al downgrade, non di un’elusione di SIP**. Il percorso dimostrato richiedeva che SIP fosse disabilitato, così che l’attività di avvio venisse eseguita e fosse possibile impostare `boot-args`. La ricerca ha inoltre rilevato un limite approssimativo di 390 KB per la dimensione del valore. Il suo valore consiste nel fatto che i byte eseguibili possono risiedere al di fuori del normale filesystem ed essere materializzati durante l’avvio, dopo che un attaccante ha già ottenuto il necessario downgrade della sicurezza.<sup>[[5]](#references)</sup>

Cercare entrambi gli artefatti necessari e l’evento launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Le variabili NVRAM personalizzate arbitrarie sono altrimenti solo **memorizzazione**: non eseguono nulla a meno che non vengano utilizzate dal firmware, da un componente di avvio Apple o da un meccanismo di persistenza separato. Questa distinzione evita di sopravvalutare un indicatore come `nvram attacker-config=...` presentandolo come esecuzione di codice del firmware.

## <span class="translation-source-anchor" id="enumeration-script"></span>Script di enumerazione

<details>
<summary>Verifica della NVRAM e dei criteri di avvio di Apple silicon</summary>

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



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida alla sicurezza delle piattaforme Apple — Processo di avvio](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Aggiornamenti di sicurezza Apple — CVE relative alla NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Sicurezza di Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Sicurezza delle piattaforme Apple — Contenuto di un file LocalPolicy per un Mac con Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Oltre i classici LaunchAgent — Persistenza tramite NVRAM con apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
