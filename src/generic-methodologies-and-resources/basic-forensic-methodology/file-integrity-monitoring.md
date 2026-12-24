# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Monitoraggio dell'integrità dei file

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Базова лінія

Una baseline consiste nel creare un'istantanea di determinate parti di un sistema per **confrontarla con uno stato futuro e mettere in evidenza le modifiche**.

Per esempio, puoi calcolare e memorizzare l'hash di ogni file del filesystem per scoprire quali file sono stati modificati.\
Questo si può fare anche con gli account utente creati, i processi in esecuzione, i servizi attivi e qualsiasi altra cosa che non dovrebbe cambiare molto, o per niente.

Una **baseline utile** di solito memorizza più di un semplice digest: vale la pena monitorare anche permessi, proprietario, gruppo, timestamp, inode, destinazione del collegamento simbolico, ACL e attributi estesi selezionati.<sup>[[4]](#references)</sup> Dal punto di vista della ricerca di attività malevole, questo aiuta a rilevare **manomissioni limitate ai permessi**, **sostituzioni atomiche di file** e **persistenza tramite file di servizio/unità modificati** anche quando l'hash del contenuto non è la prima cosa a cambiare.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Monitoraggio dell’integrità dei file

Il monitoraggio dell'integrità dei file (FIM) è una tecnica di sicurezza fondamentale che protegge gli ambienti IT e i dati monitorando le modifiche ai file. Di solito combina:<sup>[[1]](#references)[[3]](#references)</sup>

1. **Confronto di riferimento:** Memorizza i metadati e i checksum crittografici (preferibilmente `SHA-256` o superiore) per confronti futuri.
2. **Notifiche in tempo reale:** Iscriviti agli eventi sui file nativi del sistema operativo per sapere **quale file è cambiato, quando e, idealmente, quale processo/utente vi ha interagito**.
3. **Nuova scansione periodica:** Ricostruisci il livello di affidabilità dopo riavvii, eventi persi, interruzioni degli agent o attività anti-forense deliberata.

Per la ricerca proattiva delle minacce, FIM è solitamente più utile se si concentra su **percorsi di alto valore** come:

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- unità `systemd`, percorsi di cron, materiale SSH, moduli PAM, directory root web
- Percorsi di persistenza di Windows, file binari dei servizi, file delle attività pianificate, cartelle di avvio
- Livelli scrivibili dei container e segreti/configurazione montati tramite bind mount

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Backend in tempo reale e punti ciechi

### Linux

Il backend della raccolta è importante:<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`**: semplice e comune, ma i limiti di monitoraggio possono esaurirsi e alcuni casi limite possono sfuggire.
- **`auditd` / framework di audit**: è preferibile quando vuoi sapere **chi ha modificato il file** (UID di accesso, ID del processo e nome del processo).
- **`eBPF` / `kprobes`**: opzioni più recenti utilizzate dagli stack FIM moderni per arricchire gli eventi e ridurre alcuni dei problemi operativi delle implementazioni basate sul semplice `inotify`.

Alcune insidie pratiche:<sup>[[1]](#references)[[5]](#references)</sup>

- Se un programma **sostituisce** un file con `write temp -> rename`, monitorare il file stesso potrebbe non essere più utile. **Monitora la directory padre**, non solo il file.
- I collettori basati su `inotify` possono non rilevare o funzionare peggio in presenza di **alberi di directory enormi**, **attività sui collegamenti fisici** o dopo che un **file monitorato viene eliminato**.
- Sistemi di monitoraggio ricorsivi molto estesi possono smettere di funzionare senza avvisi se `fs.inotify.max_user_watches`, `max_user_instances` o `max_queued_events` sono impostati su valori troppo bassi.
- Il monitoraggio basato su `inotify` non rileva le modifiche nei file system di rete, perché le modifiche remote non vengono segnalate.

Esempio di configurazione di base e verifica con AIDE:<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Esempio di configurazione FIM di `osquery` incentrata sui percorsi usati dagli aggressori per mantenere la persistenza:<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Se serve attribuire le modifiche ai **processi** anziché limitarsi ai cambiamenti dei percorsi, è preferibile usare la telemetria basata sugli audit, come `osquery` `process_file_events` o la modalità `whodata` di Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring`: la telemetria delle chiamate di sistema non è FIM

Sui sistemi Linux moderni, monitorare `openat(2)`, `write(2)` o altri punti di ingresso delle chiamate di sistema **non equivale a monitorare l'operazione sul file system che ne risulta**. La proof of concept **Curing** del 2025 ha accodato richieste di file e di rete tramite `io_uring`; di conseguenza, i prodotti o le policy associati solo ai corrispondenti punti di ingresso delle chiamate di sistema per singola operazione hanno perso la telemetria dei processi. Negli stessi test, un componente FIM basato sui percorsi ha continuato a rilevare le modifiche ai file, dimostrando che si tratta di un **punto cieco dovuto al posizionamento degli hook**, non di un aggiramento delle autorizzazioni né di un metodo per eludere ogni backend FIM.<sup>[[10]](#references)</sup>

Per convalidare un sensore, modifica lo stesso file canarino tramite diversi percorsi: `write` normale, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, sostituzione atomica e `io_uring`. Verifica non solo che venga rilevata la variazione dell'hash finale, ma anche che l'evento conservi le informazioni sul processo responsabile, sul container/cgroup, sul percorso visibile nello spazio dei nomi, sull'inode e sulla coppia di rinomina. Un evento in tempo reale mancante, seguito da una discrepanza rilevata dalla scansione periodica, deve essere trattato come **perdita di telemetria**, non come una normale modifica inspiegabile.<sup>[[10]](#references)[[11]](#references)</sup>

Per il monitoraggio basato su eBPF, è preferibile usare punti di applicazione comuni del kernel invece di un elenco di probe sui punti di ingresso delle chiamate di sistema. Ad esempio, la policy di Tetragon per l'accesso ai file usa `security_file_permission` per coprire le normali operazioni di I/O, `sendfile`, `copy_file_range`, AIO e `io_uring`; copre separatamente i mapping della memoria con `security_mmap_file` e le modifiche alle dimensioni con `security_path_truncate`. Questo dimostra anche perché un singolo hook raramente garantisce una copertura completa.<sup>[[11]](#references)</sup>

### Windows

Su Windows, la FIM è più efficace combinando i **journal delle modifiche** con la **telemetria ad alto valore informativo relativa ai processi e ai file**:<sup>[[6]](#references)[[7]](#references)</sup>

- Il **journal USN di NTFS** fornisce un registro persistente delle modifiche ai file per ogni volume.
- **Sysmon Event ID 11** è utile per rilevare la creazione o la sovrascrittura dei file.
- **Sysmon Event ID 2** aiuta a rilevare la **manipolazione dei timestamp**.
- **Sysmon Event ID 15** è utile per rilevare i **flussi di dati alternativi denominati (ADS)** , come `Zone.Identifier` o flussi nascosti contenenti payload.

Esempi rapidi di triage USN:<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Per approfondire le tecniche antiforensi legate alla **manipolazione dei timestamp**, all'**abuso degli ADS** e alla **manomissione del journal USN**, consulta [Tecniche antiforensi](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Contenitori

Il monitoraggio dell’integrità dei file (FIM) nei container spesso non rileva il percorso di scrittura effettivo. Con Docker `overlay2`, il filesystem del container combina i livelli `lowerdir` di sola lettura dell’immagine con un **livello superiore** scrivibile (`upperdir`/`diff`); le scritture sui file dell’immagine vengono copiate in questo livello superiore.<sup>[[8]](#references)</sup> Pertanto:

- Monitorare solo i percorsi **all’interno** di un container di breve durata può far perdere di vista le modifiche dopo la ricreazione del container.
- Spesso è più utile monitorare il **percorso host** che funge da base per il livello scrivibile o per il volume pertinente montato in bind.
- Il FIM sui livelli dell’immagine è diverso dal FIM sul filesystem del container in esecuzione.

Per confrontare snapshot durante un’indagine, consulta [Analisi delle modifiche ai container e alle immagini Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Note di ricerca orientate agli aggressori

- Tieni traccia delle **definizioni dei servizi** e degli **scheduler delle attività** con la stessa attenzione riservata ai binari. Spesso gli aggressori ottengono persistenza modificando un file unit, una voce cron o un XML di attività, invece di patchare `/bin/sshd`.
- Il solo hash del contenuto non è sufficiente. Molte compromissioni si manifestano inizialmente come **variazioni di proprietario/modalità/attributi estesi/ACL**.
- Se sospetti un’intrusione avanzata, fai entrambe le cose: usa il **FIM in tempo reale** per rilevare attività recenti e confronta una **baseline offline** ottenuta da supporti attendibili.
- Se l’aggressore dispone dell’accesso root o può eseguire codice nel kernel, considera non attendibili l’agente FIM e il relativo database. Quando possibile, archivia log e baseline in remoto o su supporti di sola lettura.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Strumenti

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh monitoraggio dell'integrità dei file / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Modulo di integrità dei file di Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Monitoraggio dell’integrità dei file con osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Tracing di Linux: un caso d’uso per il monitoraggio dell’integrità dei file (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Monitoraggio dell’integrità dei file di Wazuh (Syscheck e modalità whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Manuale di AIDE, versione 0.16.2](https://aide.github.io/doc/)
- [5] [Pagina del manuale Linux inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Driver di archiviazione OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Impostazioni avanzate di Wazuh FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [Il rootkit io_uring aggira gli strumenti di sicurezza Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Accesso ai nomi dei file: copertura dei percorsi sincroni, asincroni, mappati e di troncamento (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
