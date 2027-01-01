# <span class="translation-source-anchor" id="android-forensics"></span>Analisi forense Android

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="locked-device"></span>Dispositivo bloccato

Preferire metodi di acquisizione che preservino lo stato del dispositivo e documentare ogni azione. Se il dispositivo è bloccato, le opzioni disponibili dipendono dal modello, dalla versione di Android, dal livello delle patch e dal fatto che l’accesso sia stato configurato prima del sequestro. NIST raccomanda di scegliere un metodo in base al dispositivo e all’autorizzazione per l’esame.<sup>[[1]](#references)</sup>

- Verificare se il debug USB era abilitato e se la workstation di acquisizione è già autorizzata. L’accesso ADB richiede normalmente che l’utente sblocchi il dispositivo e confermi la chiave RSA della workstation.<sup>[[3]](#references)</sup>
- Valutare se l’accesso biometrico è ancora disponibile nel rispetto delle norme giuridiche e procedurali applicabili.
- Un **attacco tramite impronte** può rivelare una sequenza grafica di sblocco dai residui sullo schermo, anche se i tocchi successivi e la pulizia ne riducono l’affidabilità.<sup>[[2]](#references)</sup>
- Se gli strumenti autorizzati supportano il dispositivo esatto e la versione software installata, possono tentare di recuperare o forzare con un attacco brute force il PIN, la password o la sequenza. La verifica delle credenziali basata sull’hardware, i ritardi tra i tentativi e le policy di cancellazione rendono questa procedura altamente specifica per il dispositivo; non sostituire quindi una tecnica o un risultato per iPhone a una prova che il dispositivo Android sia supportato.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="data-acquisition"></span>Acquisizione dei dati

Sui dispositivi meno recenti, un’[acquisizione di backup ADB](../../mobile-pentesting/android-app-pentesting/adb-commands.md#legacy-adb-backup) legacy può generare un file `.backup` che Android Backup Extractor è in grado di estrarre:<sup>[[6]](#references)</sup>

```bash
java -jar abe.jar unpack file.backup file.tar
```

Non dare per scontato che acquisisca tutti i dati delle applicazioni. ADB indica che il comando è deprecato e Android 12 esclude i dati delle app destinate al livello API 31 o successivo, a meno che l’app non sia debuggable.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="root-or-physical-debug-access"></span>Accesso root o debug fisico

Con accesso root su un dispositivo acceso, innanzitutto inventariare le partizioni e i mount; i comandi seguenti non si applicano direttamente a un’acquisizione fisica JTAG. Il dispositivo a blocchi corretto dipende dall’hardware: non dare per scontato che sia sempre `mmcblk0`. Creare un’immagine solo dalla sorgente verificata, salvandola su un supporto separato:<sup>[[1]](#references)</sup>

Un’acquisizione JTAG utilizza invece l’interfaccia hardware di test e accesso del dispositivo e apparecchiature di acquisizione compatibili per leggere la memoria accessibile. Il pinout, il supporto del chipset, lo stato del dispositivo e la distinzione tra destinazioni volatili e non volatili variano a seconda del dispositivo; documentare il percorso hardware e utilizzare una procedura convalidata per quel modello.<sup>[[1]](#references)</sup>

```bash
cat /proc/partitions
df /data
dd if=/dev/block/<verified-device> of=/sdcard/device.img bs=4096
```

Ad esempio, se l’inventario delle partizioni conferma che `/dev/block/mmcblk0` è l’intero dispositivo flash e la destinazione dispone di spazio sufficiente, il comando di acquisizione originale diventa:<sup>[[1]](#references)</sup>

```bash
dd if=/dev/block/mmcblk0 of=/sdcard/blk0.img bs=4096
```

In questo caso, `df /data` aiuta ad associare `/data` al file system montato; non va considerato una prova che `mmcblk0` sia la sorgente corretta dell’intero dispositivo o che `4096` sia l’unica dimensione di blocco valida per `dd`.

Calcolare l’hash del risultato e annotare il comando esatto, gli identificativi del dispositivo, l’ora e tutte le modifiche effettuate durante l’acquisizione.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory"></span>Memoria

LiME può acquisire la memoria fisica da Linux e da alcuni dispositivi Android, ma il suo modulo del kernel deve essere compilato per il kernel di destinazione e caricato con privilegi sufficienti. La firma dei moduli, il blocco del kernel e le moderne misure di protezione di Android potrebbero impedirne il caricamento.<sup>[[5]](#references)</sup>

Il flusso di lavoro Android del progetto invia il modulo corrispondente con ADB, inoltra una porta TCP, carica il modulo da una shell con privilegi root e acquisisce il flusso sull'host di analisi:<sup>[[5]](#references)</sup>

```bash
adb push lime.ko /sdcard/lime.ko
adb forward tcp:4444 tcp:4444
adb shell
su
insmod /sdcard/lime.ko "path=tcp:4444 format=lime"
```

```bash
nc localhost 4444 > ram.lime
```

In alternativa, LiME può scrivere nella memoria del dispositivo con `path=/sdcard/ram.lime`, ma questo modifica la memoria del dispositivo e richiede spazio libero sufficiente. Registra questo effetto collaterale e calcola l'hash dell'immagine acquisita.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

Per l’analisi delle immagini di memoria del libro e i punti di ingresso ai dump di arresto anomalo, consulta [Analisi dei dump di memoria](memory-dump-analysis/README.md#choose-by-evidence-or-task).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [NIST SP 800-101 Rev. 1 - Linee guida per l'analisi forense dei dispositivi mobili](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf)
- [2] [USENIX WOOT 2010 - Attacchi Smudge ai touchscreen degli smartphone](https://www.usenix.org/legacy/event/woot10/tech/full_papers/Aviv.pdf)
- [3] [Sviluppatori Android - Android Debug Bridge](https://developer.android.com/tools/adb)
- [4] [Android Developers - Restrizioni al backup ADB in Android 12](https://developer.android.com/about/versions/12/behavior-changes-12#adb-backup-restrictions)
- [5] [504ensicsLabs - Estrattore di memoria Linux (LiME)](https://github.com/504ensicsLabs/LiME)
- [6] [Estrattore di backup di Android](https://sourceforge.net/projects/adbextractor/)

{{#include ../../banners/hacktricks-training.md}}
