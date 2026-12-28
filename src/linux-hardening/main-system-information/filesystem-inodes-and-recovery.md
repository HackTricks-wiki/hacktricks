# <span class="translation-source-anchor" id="filesystem-inodes-and-recovery"></span>Filesystem, inode e ripristino

{{#include ../../banners/hacktricks-training.md}}

L'abuso del filesystem spesso consiste nel confondere la relazione tra un percorso visibile e l'oggetto che si trova dietro di esso.

Le immagini disco possono nascondere un altro filesystem.<sup>[[1]](#references)</sup> I mount scrivibili possono essere utilizzati da processi privilegiati.

Gli hard link possono esporre lo stesso inode tramite un nome diverso.<sup>[[3]](#references)</sup> I file eliminati possono essere ancora leggibili tramite un descrittore di file aperto.<sup>[[5]](#references)[[6]](#references)</sup>

Questa pagina si concentra sulla tecnica, non su uno specifico laboratorio o obiettivo.

## <span class="translation-source-anchor" id="disk-images-and-loop-mounts"></span>Immagini disco e mount loop

Un file normale può contenere un filesystem completo, quindi un'immagine disco può esporre un secondo albero del filesystem quando viene montata.<sup>[[1]](#references)</sup>

Di conseguenza, immagini di backup, dispositivi a blocchi copiati, artefatti di VM o blob rinominati possono contenere credenziali, script, chiavi SSH, file di configurazione o flag, anche quando dall'esterno non sembrano utili.

Individua le possibili immagini con `file` per classificare un candidato, `blkid` per esaminare i metadati riconosciuti del filesystem e `strings -a` per cercare sequenze stampabili nell'intero file.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

```bash
file ./candidate
ls -lh ./candidate
blkid ./candidate 2>/dev/null
strings -a ./candidate | head -n 50
```

Quando è possibile montare l'immagine, usa un mount loop con `ro` per collegarla in sola lettura; il comando `find` qui sotto limita la profondità di ispezione e il tipo di file.<sup>[[1]](#references)[[4]](#references)</sup>

```bash
mkdir -p /tmp/imgmnt
sudo mount -o loop,ro ./candidate /tmp/imgmnt
find /tmp/imgmnt -maxdepth 3 -type f -ls 2>/dev/null
sudo umount /tmp/imgmnt
```

Se il montaggio non è disponibile e l'immagine è ext2/ext3/ext4, esamina direttamente i suoi metadati con `debugfs`.<sup>[[2]](#references)</sup>

```bash
debugfs -R 'ls -l /' ./candidate 2>/dev/null
debugfs -R 'stat /' ./candidate 2>/dev/null
```

Questa tecnica è utile perché trasforma un file dall'aspetto normale in un secondo albero del filesystem.<sup>[[1]](#references)</sup> Considerala un modo per recuperare dati nascosti, non una tecnica di escalation dei privilegi di per sé.

## <span class="translation-source-anchor" id="writable-mount-abuse"></span>Abuso dei mount scrivibili

Un mount scrivibile diventa pericoloso quando in seguito un contesto con privilegi maggiori si fida di qualcosa al suo interno. La domanda importante non è solo «posso scrivere qui?», ma «chi in seguito legge, esegue, importa o carica elementi da qui?».

Usa `findmnt` per esaminare i filesystem montati e le relative opzioni.<sup>[[9]](#references)</sup>

Individua i mount scrivibili e i processi che potrebbero utilizzarli con i predicati documentati di `find` per permessi, tipo e limiti del filesystem; quindi usa `grep` ricorsivo per cercare nelle configurazioni dei possibili utilizzatori.<sup>[[4]](#references)[[20]](#references)</sup>

```bash
findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS
find /mnt /media /srv /opt -xdev -type d -writable -ls 2>/dev/null
find /mnt /media /srv /opt -xdev -type f -writable -ls 2>/dev/null | head -n 50
grep -RniE 'cron|systemd|ExecStart|backup|hook|plugin|sh |bash |python' /mnt /media /srv /opt 2>/dev/null | head -n 50
```

Schemi di abuso comuni:

- Un processo cron o un servizio systemd esegue uno script scrivibile dal mount.<sup>[[13]](#references)[[14]](#references)</sup>
- Un servizio privilegiato carica plugin, configurazioni, modelli o binari ausiliari dal mount.
- Un mount contiene file SUID e consente di modificarli, sostituirli o manipolarne i percorsi.
- Un container o un chroot espone un percorso basato sull'host, scrivibile dall'ambiente con restrizioni. Gli spazi dei nomi dei mount forniscono gerarchie di mount distinte, mentre `chroot()` cambia solo la risoluzione dei percorsi e non è una sandbox completa.<sup>[[15]](#references)[[16]](#references)</sup>

Schema di convalida generico che utilizza gli stessi predicati di `find`.<sup>[[4]](#references)</sup>

```bash
find /mnt /media /srv /opt -xdev -perm -4000 -type f -ls 2>/dev/null
find /mnt /media /srv /opt -xdev -type f -writable -ls 2>/dev/null | head -n 50
```

Quando dimostri l'impatto in un laboratorio autorizzato, mantieni il payload osservabile e minimo, ad esempio scrivendo l'output di `id` in un file temporaneo.<sup>[[23]](#references)</sup> La tecnica fondamentale consiste nell'esecuzione differita tramite una posizione scrivibile considerata attendibile.

## <span class="translation-source-anchor" id="inodes-and-path-confusion"></span>Inode e confusione dei percorsi

Un inode è l’oggetto del filesystem; un percorso è solo un nome che vi fa riferimento. I metadati del dispositivo e dell’inode consentono di distinguere gli oggetti tra filesystem, mentre il numero di link rivela la presenza di più hard link.<sup>[[3]](#references)</sup> L’eliminazione di un percorso non significa sempre che i dati siano andati persi, se un processo ha ancora il file aperto.<sup>[[5]](#references)</sup>

I predicati di `find` riportati di seguito confrontano l’identità dell’inode, il numero di link, i confini dei dispositivi e i timestamp.<sup>[[4]](#references)</sup>

Confronta i file in base all’inode e al dispositivo usando `ls -i` e i formati dei metadati di `stat`.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
ls -li /path/a /path/b
stat -c 'dev=%d inode=%i links=%h mode=%A owner=%U:%G path=%n' /path/a /path/b
```

Trova tutti i percorsi visibili per lo stesso inode con `find -samefile`.<sup>[[4]](#references)</sup>

```bash
find / -xdev -samefile /path/to/file -ls 2>/dev/null
```

Cerca direttamente in base al numero di inode con `find -inum` quando disponi solo dei metadati.<sup>[[4]](#references)</sup>

```bash
find / -xdev -inum <inode_number> -ls 2>/dev/null
```

Questa tecnica è utile quando un file compare con un nome inaspettato, quando un’applicazione convalida un percorso ma ne usa un altro oppure quando un wrapper privilegiato interagisce con un inode raggiungibile anche da un’altra posizione.

## <span class="translation-source-anchor" id="hardlink-abuse"></span>Abuso degli hard link

Gli hard link creano più nomi per lo stesso inode. A differenza dei link simbolici, non puntano a un percorso di destinazione: sono nomi equivalenti per lo stesso oggetto file.<sup>[[3]](#references)</sup>

Trova i file SUID con più hard link usando i predicati di `find` per i permessi e il numero di link.<sup>[[4]](#references)</sup>

```bash
find / -xdev -perm -4000 -type f -links +1 -ls 2>/dev/null
```

Esamina un file sospetto con `stat` e `find -samefile`.<sup>[[4]](#references)[[17]](#references)</sup>

```bash
stat /path/to/suspicious
find / -xdev -samefile /path/to/suspicious -ls 2>/dev/null
```

Perché è importante:

- Un file sensibile potrebbe essere raggiungibile tramite un percorso meno evidente.
- Un wrapper SUID potrebbe essere nascosto dietro un nome che non sembra privilegiato.
- La pulizia che rimuove un percorso potrebbe lasciare attivo un altro hard link.

Il sysctl `fs.protected_hardlinks` di Linux può limitare la creazione di hard link attraverso i confini dei privilegi.<sup>[[7]](#references)</sup> È comunque opportuno esaminare gli hard link esistenti.

## <span class="translation-source-anchor" id="deleted-file-recovery-through-open-fds"></span>Recupero di file eliminati tramite descrittori di file aperti

Quando un processo mantiene aperto un file, l’eliminazione del suo ultimo percorso lascia il file in vita finché non viene chiuso l’ultimo descrittore; Linux espone questi descrittori in `/proc/<pid>/fd/`.<sup>[[5]](#references)[[6]](#references)</sup>

Trova i file aperti ed eliminati elencando i descrittori di `/proc` e filtrando l’output dei file aperti.<sup>[[5]](#references)[[6]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

```bash
ls -l /proc/*/fd/* 2>/dev/null | grep ' (deleted)' | head -n 50
lsof 2>/dev/null | grep deleted | head -n 50
```

Il recupero tramite questi link dipende dai permessi, perché la dereferenziazione di `/proc/<pid>/fd` è soggetta ai controlli di accesso di ptrace e ai permessi del file.<sup>[[6]](#references)</sup>

Se disponi dei permessi necessari, `readlink` mostra la destinazione del descrittore e `cp` ne copia i contenuti.<sup>[[21]](#references)[[22]](#references)</sup>

```bash
readlink /proc/<pid>/fd/<fd>
cp /proc/<pid>/fd/<fd> /tmp/recovered-file
file /tmp/recovered-file
```

Questa è una tecnica pratica per recuperare log eliminati, segreti temporanei, binari rimossi, file ruotati o script eliminati dopo l’esecuzione.

## <span class="translation-source-anchor" id="ext-recovery-with-debugfs"></span>Recupero di file ext con debugfs

Nei filesystem ext2/ext3/ext4, `debugfs` può esaminare i metadati degli inode e scaricarne i contenuti da un dispositivo a blocchi o da un’immagine; senza `-w`, apre il filesystem in sola lettura.<sup>[[2]](#references)</sup> Quando possibile, lavora su una copia o un’immagine in sola lettura.

Elenca le voci e ispeziona gli inode con le richieste di `debugfs` per ottenere elenchi di directory, lo stato degli inode e verifiche da inode a percorso.<sup>[[2]](#references)</sup>

```bash
debugfs -R 'ls -l /' ./disk.img
debugfs -R 'stat <inode_number>' ./disk.img
debugfs -R 'ncheck <inode_number>' ./disk.img
```

Scarica un inode noto con il comando `debugfs dump`, quindi classifica l'output recuperato con `file`.<sup>[[2]](#references)[[10]](#references)</sup>

```bash
debugfs -R 'dump <inode_number> /tmp/recovered.bin' ./disk.img
file /tmp/recovered.bin
```

Il recupero non è garantito. Dipende dallo stato del filesystem, dal fatto che i blocchi siano stati riutilizzati e dalla presenza dei metadati. Per ext3/ext4, il manuale di `debugfs` segnala che il recupero degli inode eliminati può non riuscire perché i blocchi dati degli inode rilasciati non sono più disponibili.<sup>[[2]](#references)</sup> La tecnica è comunque utile perché consente di ispezionare lo stato a livello di inode senza affidarsi alla normale risoluzione dei percorsi.

## <span class="translation-source-anchor" id="inode-exhaustion-and-ordering"></span>Esaurimento e ordinamento degli inode

L'esaurimento degli inode si verifica quando un filesystem termina i nodi dei file, anche se rimane spazio libero sul disco.<sup>[[8]](#references)[[17]](#references)</sup> Di solito causa problemi di affidabilità, ma può anche spiegare comportamenti anomali durante la risposta agli incidenti o l'analisi preliminare in laboratorio.

Usa `df -i` per visualizzare le informazioni sugli inode anziché l'utilizzo dei blocchi.<sup>[[8]](#references)</sup>

Controlla la pressione sugli inode con `df` e un conteggio con `find` delle directory padre.<sup>[[4]](#references)[[8]](#references)</sup>

```bash
df -h
df -i
find /var /tmp /home -xdev -printf '%h\n' 2>/dev/null | sort | uniq -c | sort -n | tail
```

Anche i numeri degli inode e le marche temporali possono aiutare a ricostruire le attività in semplici ambienti di laboratorio.

Le direttive di formato di `find` riportate di seguito mostrano questi campi.<sup>[[4]](#references)</sup>

```bash
find /path -xdev -printf '%i %TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | sort -n | tail -n 50
find /path -xdev -newermt '2026-01-01' -ls 2>/dev/null
```

Considera l'ordinamento un indizio, non una prova. Le operazioni di copia, l'estrazione di archivi, il tipo di filesystem, i ripristini e le scritture simultanee possono tutti modificare gli schemi di allocazione.

## <span class="translation-source-anchor" id="defensive-notes"></span>Note di sicurezza

- Monta in sola lettura le immagini sconosciute durante l'analisi.<sup>[[1]](#references)</sup>
- Tieni gli script privilegiati, le unità di servizio, i plug-in e i percorsi degli strumenti ausiliari fuori dai mount scrivibili dagli utenti.
- Usa `nosuid`, `nodev` e `noexec` quando è opportuno dal punto di vista operativo; queste opzioni disabilitano rispettivamente l'esecuzione con set-ID/capacità, l'interpretazione dei dispositivi o l'esecuzione diretta di binari sul mount.<sup>[[1]](#references)</sup> Non considerarle una protezione completa.
- Limita l'accesso a `/proc/<pid>/fd`; la dereferenziazione di questi collegamenti è regolata dai controlli di accesso ptrace e dai permessi dei file.<sup>[[6]](#references)</sup> Ove possibile, limita l'accesso ai metadati più ampi dei processi e l'ispezione tra utenti.
- Monitora i punti di mount scrivibili, i collegamenti fisici imprevisti a file privilegiati e i file sensibili eliminati ma ancora aperti.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [mount(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/mount.8.html)
- [2] [debugfs(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/debugfs.8.html)
- [3] [inode(7) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man7/inode.7.html)
- [4] [find(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/find.1.html)
- [5] [unlink(2) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man2/unlink.2.html)
- [6] [proc_pid_fd(5) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)
- [7] [Documentazione di /proc/sys/fs/ — Documentazione del kernel Linux](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/fs.html)
- [8] [df(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/df.1.html)
- [9] [findmnt(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/findmnt.8.html)
- [10] [file(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/file.1.html)
- [11] [blkid(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/blkid.8.html)
- [12] [strings(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/strings.1.html)
- [13] [crontab(5) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man5/crontab.5.html)
- [14] [systemd.service(5) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man5/systemd.service.5.html)
- [15] [mount_namespaces(7) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html)
- [16] [chroot(2) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man2/chroot.2.html)
- [17] [stat(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/stat.1.html)
- [18] [ls(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/ls.1.html)
- [19] [lsof(8) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man8/lsof.8.html)
- [20] [grep(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/grep.1.html)
- [21] [readlink(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/readlink.1.html)
- [22] [cp(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/cp.1.html)
- [23] [id(1) — pagina del manuale di Linux](https://man7.org/linux/man-pages/man1/id.1.html)

{{#include ../../banners/hacktricks-training.md}}
