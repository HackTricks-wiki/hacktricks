# <span class="translation-source-anchor" id="macos-sealed-system-volume--datavault"></span>macOS: volume di sistema sigillato e DataVault

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sealed-system-volume-ssv"></span>Volume di sistema sigillato (SSV)

### <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

A partire da **macOS Big Sur (11.0)**, il volume di sistema viene sigillato crittograficamente usando un **albero hash di snapshot APFS**. Questo è il **Volume di sistema sigillato (SSV)**. La partizione di sistema viene montata in **sola lettura** e qualsiasi modifica rompe il sigillo, che viene verificato durante l'avvio.<sup>[[11]](#references)</sup>

L'SSV offre:
- **Rilevamento delle manomissioni** — qualsiasi modifica ai binari o ai framework di sistema cambia la radice dell'albero di Merkle e invalida il sigillo firmato da Apple
- **Autenticazione all'avvio** — la catena di avvio verifica lo snapshot di sistema selezionato prima che diventi il file system radice
- **Resistenza ai rootkit** — neanche l'utente root può sostituire in modo persistente i file nello snapshot di sistema autenticato senza disabilitare la protezione root autenticata o compromettere un percorso di aggiornamento autorizzato

L'SSV protegge il volume **System** , non il volume scrivibile **Data** a esso abbinato. I firmlink uniscono entrambi i volumi nello spazio dei nomi visibile in `/`, quindi un percorso che sembra scrivibile non dimostra che l'oggetto sottostante appartenga allo snapshot sigillato. FileVault e Data Protection proteggono la riservatezza dei dati archiviati; sono distinti dall'integrità SSV.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="checking-ssv-status"></span>Verifica dello stato SSV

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

### <span class="translation-source-anchor" id="effective-system-view-ssv--cryptex-grafts"></span>Vista effettiva del sistema: SSV + graft Cryptex

Nelle versioni recenti di macOS, non tutti gli eseguibili visibili sotto `/System` provengono necessariamente dallo snapshot SSV avviato. **I Cryptex** sono immagini disco APFS autenticate separatamente, il cui contenuto viene innestato su directory selezionate; Le Risposte rapide di sicurezza possono quindi sostituire componenti sensibili alla sicurezza senza ricostruire l'SSV di base. Quando si analizza la persistenza o si confronta il codice di sistema, fare l'inventario dei mount attivi e dell'archivio Cryptex di Preboot, invece di calcolare l'hash del solo snapshot di base:

```bash
mount | grep -Ei 'cryptex|graft'
find /System/Volumes/Preboot/Cryptexes -maxdepth 4 -type d 2>/dev/null
```

I dettagli sulla catena di avvio e sulle Risposte rapide di sicurezza sono trattati in [Architettura di macOS — Cryptex](../mac-os-architecture/README.md#cryptexes-and-rapid-security-responses); questa sezione si concentra sul confine dell'SSV.

### <span class="translation-source-anchor" id="ssv-writer-entitlements"></span>Diritti di scrittura SSV

Alcuni binari di sistema Apple dispongono di diritti che consentono loro di modificare o gestire il volume di sistema sigillato:

| Diritto | Scopo |
|---|---|
| `com.apple.private.apfs.revert-to-snapshot` | Ripristinare il volume di sistema a uno snapshot precedente |
| `com.apple.private.apfs.create-sealed-snapshot` | Creare un nuovo snapshot sigillato dopo gli aggiornamenti di sistema |
| `com.apple.rootless.install.heritable` | Scrittura nei percorsi protetti da SIP (ereditata dai processi figli) |
| `com.apple.rootless.install` | Scrittura nei percorsi protetti da SIP |

### <span class="translation-source-anchor" id="finding-ssv-writers"></span>Individuazione degli scrittori SSV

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

### <span class="translation-source-anchor" id="attack-scenarios"></span>Scenari di attacco

#### <span class="translation-source-anchor" id="snapshot-rollback-attack"></span>Attacco tramite ripristino di uno snapshot

Se un attaccante compromette un binario con `com.apple.private.apfs.revert-to-snapshot`, può **riportare il volume di sistema a uno stato precedente all’aggiornamento**, ripristinando vulnerabilità note:

```bash
# Conceptual — the snapshot revert operation would:
# 1. List available snapshots
diskutil apfs listSnapshots disk3s1

# 2. Revert to an older snapshot (requires the entitlement)
# This restores the system to a state with known, patched vulnerabilities
```

> [!WARNING]
> Il ripristino di uno snapshot, di fatto, **annulla gli aggiornamenti di sicurezza**, ripristinando vulnerabilità del kernel e del sistema già corrette. È una delle operazioni più pericolose possibili nelle versioni moderne di macOS.

#### <span class="translation-source-anchor" id="system-binary-replacement"></span>Sostituzione dei binari di sistema

Con l’elusione di SIP e la possibilità di scrivere su SSV, un attaccante può:

1. Montare il volume di sistema in lettura e scrittura
2. Sostituire un demone di sistema o una libreria di framework con una versione infetta da un trojan
3. Sigillare nuovamente lo snapshot (oppure accettare che il sigillo sia compromesso se SIP è già degradato)
4. Il rootkit persiste dopo i riavvii ed è invisibile agli strumenti di rilevamento in userland

### <span class="translation-source-anchor" id="real-world-cves"></span>CVE del mondo reale

| CVE | Descrizione |
|---|---|
| CVE-2021-30892 | **Shrootless** — elusione di SIP che sfrutta l’entitlement `system_installd` di `com.apple.rootless.install.heritable` per eseguire script post-installazione arbitrari ([Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/))<sup>[[1]](#references)</sup> |
| CVE-2022-22583 | Elusione di SIP: `system_installd` collocava lo script post-installazione in una cartella protetta da SIP all’interno di `/tmp`, ma `/tmp` non è protetta da SIP, quindi era possibile sostituire la cartella montandovi sopra un’immagine ([Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html))<sup>[[2]](#references)</sup> |
| CVE-2022-46689 | **MacDirtyCow** — race condition copy-on-write in XNU che consente di scrivere su file di proprietà di root e di sola lettura ([Worth Doing Badly](https://worthdoingbadly.com/macdirtycow/))<sup>[[3]](#references)</sup> |

---

## DataVault

### <span class="translation-source-anchor" id="basic-information-1"></span>Informazioni di base

**DataVault** è una protezione del filesystem basata su entitlement per file e directory sensibili. Il flag BSD `UF_DATAVAULT` (`0x00000080`) contrassegna un oggetto come soggetto a un entitlement sia per la lettura che per la scrittura; a differenza del normale DAC, il semplice fatto di diventare **root** o di ottenere l’accesso completo al disco non soddisfa tale requisito mentre la protezione è attiva.<sup>[[4]](#references)[[13]](#references)</sup>

Non usare «DataVault» come sinonimo di qualsiasi database protetto. I database TCC sono regolati da criteri specifici di TCC/FDA e SIP (vedi [macOS TCC](macos-tcc/README.md)), mentre l’accesso agli elementi del portachiavi dipende anche dagli ACL del portachiavi e dalla protezione crittografica (vedi [Portachiavi di macOS](../../macos-red-teaming/macos-keychain.md)). Gli esempi concreti di DataVault si trovano comunemente in archivi gestiti da servizi, sotto `/private/var/folders/.../0/`, come l’archivio di Tempo di utilizzo; il flag è visibile come `datavault` nei flag dei file BSD quando è possibile eseguire stat sulla directory padre.

### <span class="translation-source-anchor" id="datavault-controller-entitlements"></span>Entitlement dei controller DataVault

| Autorizzazione | Ambito |
|---|---|
| `com.apple.rootless.datavault.controller` | Accedere e gestire oggetti `UF_DATAVAULT`<sup>[[13]](#references)</sup> |
| `com.apple.private.tcc.manager` | Gestire le decisioni TCC; si tratta di un ambito della privacy correlato, ma distinto |
| `com.apple.private.tcc.allow` | Ignorare determinati servizi TCC indicati nel valore dell’entitlement |
| `com.apple.rootless.storage.TCC` | Scrivere nell’archivio TCC protetto da SIP |

Un processo che combina un entitlement di controller DataVault con funzionalità FDA, di backup, indicizzazione o IPC è particolarmente interessante: cerca un primitivo di confused deputy che copi un oggetto protetto in un percorso ordinario, invece di tentare di aprire direttamente il vault.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="finding-datavault-controllers"></span>Individuare i controller DataVault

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

### <span class="translation-source-anchor" id="attack-scenarios-1"></span>Scenari di attacco

#### <span class="translation-source-anchor" id="direct-tcc-database-modification-separate-tcc-boundary"></span>Modifica diretta del database TCC (ambito TCC distinto)

Se un aggressore compromette un processo gestore di TCC (ad esempio, tramite iniezione di codice in un processo che dispone di `com.apple.private.tcc.manager`), può **modificare direttamente il database TCC** per concedere a qualsiasi applicazione qualsiasi autorizzazione TCC:<sup>[[12]](#references)</sup>

```sql
-- Grant Full Disk Access to a malicious binary (conceptual)
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.attacker.malware', 0, 2, 4, 1);

-- Grant camera access without a prompt
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceCamera', 'com.attacker.malware', 0, 2, 4, 1);
```

> [!CAUTION]
> La modifica del database TCC è il **elusione definitiva delle protezioni della privacy** : concede qualsiasi autorizzazione senza notifiche all’utente o indicatori visibili. Storicamente, diverse catene di escalation dei privilegi di macOS si sono concluse con la scrittura nel database TCC come payload finale.

#### <span class="translation-source-anchor" id="keychain-database-access"></span>Accesso al database del portachiavi

L’accesso grezzo a un database che funge da archivio del portachiavi non equivale all’accesso ai segreti in chiaro. Se un altro confine di privilegi consente a un aggressore di copiare il database, è comunque necessario attaccare il materiale crittografico e gli ACL degli elementi; consulta la pagina dedicata al [Portachiavi di macOS](../../macos-red-teaming/macos-keychain.md) invece di presumere che sia sufficiente un entitlement di controller DataVault.

#### <span class="translation-source-anchor" id="backup-copy-boundary-time-machine"></span>Limite della copia di backup: Time Machine

Un’analisi del 2026 ha dimostrato uno schema generale utile: `backupd` dispone sia di `com.apple.rootless.datavault.controller` sia dell’accesso completo al disco, così da poter copiare archivi protetti. Nella configurazione testata, `/private/var/folders` era incluso in Time Machine e la copia di backup montata non applicava il limite DataVault attivo. Il ricercatore ha sfruttato questa possibilità per individuare l’archivio SQLite di Tempo di utilizzo e leggere il PIN delle restrizioni in testo semplice senza aprire l’archivio attivo. Consideratelo un **attacco al limite della copia**: individuate i processi delegati di backup, esportazione, migrazione, indicizzazione e diagnostica che possono materializzare i dati dell’archivio in un punto di montaggio o percorso con protezioni più deboli.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
# Confirm the deputy's privileges and whether the source tree is included
codesign -d --entitlements - /System/Library/CoreServices/TimeMachine/backupd 2>&1
tmutil isexcluded /private/var/folders

# Inspect the newest mounted backup; paths vary per host
backup="$(tmutil latestbackup)"
db="$(find "$backup/Data/private/var/folders" -path '*/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite' -print -quit 2>/dev/null)"
sqlite3 "$db" 'SELECT ZPASSCODE1 FROM ZCOREORGANIZATIONSETTINGS WHERE ZPASSCODE1 IS NOT NULL LIMIT 1;'
```

Questo comportamento dipende dalla versione e dalla struttura del backup. Verificatelo sulla build di destinazione e ricordate che una destinazione di Time Machine cifrata protegge la copia solo quando è bloccata; una volta montata, i relativi controlli di accesso diventano parte della superficie di attacco.

### <span class="translation-source-anchor" id="real-world-cves-involving-datavaulttcc-bypass"></span>CVE reali che coinvolgono l’elusione di DataVault/TCC

| CVE | Descrizione |
|---|---|
| CVE-2024-44131 | Una race condition con link simbolici in FileProvider consente a un helper privilegiato di raggiungere dati protetti da TCC ([Jamf](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/))<sup>[[5]](#references)</sup> |
| CVE-2023-40424 | Come root, **creare un nuovo utente la cui `NFSHomeDirectory` punti a un `TCC.db` controllato dall’attaccante**; al login `tccd` lo utilizza e applica le autorizzazioni, consentendo di raggiungere i dati di altri utenti ([Kandji](https://blog.kandji.io/malware-bypass-tcc))<sup>[[6]](#references)</sup> |
| CVE-2021-30970 | «powerdir»: modificare la cartella Inizio dell’utente per installare un TCC.db controllato dall’attaccante ([Microsoft](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/))<sup>[[7]](#references)</sup> |
| CVE-2021-30713 | Una vulnerabilità nella chiusura del bundle consente a un’app di **ereditare le autorizzazioni TCC di un bundle donatore** senza mostrare una richiesta; sfruttata attivamente in natura da **XCSSET** per acquisire schermate della Scrivania ([Jamf](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/))<sup>[[8]](#references)</sup> |
| CVE-2020-9934 | `tccd` costruiva il percorso del DB a partire da `$HOME`, quindi `launchctl setenv HOME` lo reindirizzava a un `TCC.db` controllato dall’attaccante ([Matt Shockley](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8))<sup>[[9]](#references)</sup> |
| CVE-2020-29621 | `coreaudiod` disponeva di `com.apple.private.tcc.manager` **e** aveva disabilitato la convalida delle librerie; pertanto, un plug-in HAL inserito in `/Library/Audio/Plug-Ins/HAL` poteva concedere qualsiasi autorizzazione TCC ([Wojciech Reguła](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/))<sup>[[10]](#references)</sup> |



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Microsoft scopre una nuova vulnerabilità di macOS, Shrootless, che potrebbe eludere la protezione dell’integrità del sistema](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [2] [Analisi tecnica: CVE-2022-22583 - Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)
- [3] [MacDirtyCow - Meglio farlo male](https://worthdoingbadly.com/macdirtycow/)
- [4] [Sicurezza della piattaforma Apple — Protezione dei dati](https://support.apple.com/guide/security/data-protection-overview-sece3bee0835/web)
- [5] [Jamf Threat Labs - CVE-2024-44131: l'elusione di TCC ruba dati da iCloud](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)
- [6] [Kandji - Alla scoperta del malware per macOS: elusione di TCC](https://blog.kandji.io/malware-bypass-tcc)
- [7] [Una nuova vulnerabilità di macOS, «powerdir», potrebbe consentire l'accesso non autorizzato ai dati degli utenti](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)
- [8] [Scoperta un'elusione zero-day di TCC nel malware XCSSET](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)
- [9] [CVE-2020–9934: elusione del framework Transparency, Consent, and Control (TCC) di macOS](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)
- [10] [Riprodurre musica ed eludere TCC, alias CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [11] [L'incubo degli aggiornamenti OTA di Apple (snapshot APFS)](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [12] [Objective-See — Sfruttamento di TCC](https://objective-see.org/blog/blog_0x4C.html)
- [13] [XNU `stat.h` — `UF_DATAVAULT`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h)
- [14] [Come aggirare il codice di accesso di Tempo di utilizzo — analisi del codice sorgente e di Time Machine/DataVault](https://tangled.org/dunkirk.sh/zera/commit/e6b6236c395e5c9ec1a27ad2a76217d8cc2b4312)
{{#include ../../../banners/hacktricks-training.md}}
