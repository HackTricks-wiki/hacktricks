# <span class="translation-source-anchor" id="interesting-files-and-permissions"></span>File e permessi interessanti

{{#include ../../banners/hacktricks-training.md}}

La proprietà dei file, l’accesso in scrittura, le opzioni di montaggio e i privilegi di esecuzione possono modificare le capacità effettive di un utente locale. Inizia individuando il file di destinazione o il percorso di esecuzione, quindi consulta la pagina pertinente:

- [SUID, SGID, ACL e file sensibili](suid-sgid-and-acl-triage.md) fornisce un flusso di lavoro iniziale per i privilegi di esecuzione e le autorizzazioni di accesso nascoste.
- [Scrittura arbitraria di file come root](write-to-root.md) descrive come sfruttare le scritture in percorsi privilegiati per ottenere un’escalation.
- [Capacità Linux](linux-capabilities.md) spiega le capacità associate ai processi e ai singoli file.
- [Abuso di librerie condivise SUID e del linker](suid-shared-library-and-linker-abuse.md) tratta il caricamento dinamico nei file binari privilegiati.
- [Esempio di escalation dei privilegi con `ld.so`](ld.so.conf-example.md) illustra un caso di configurazione del linker.
- [Configurazione errata di NFS con `no_root_squash` e `no_all_squash`](nfs-no_root_squash-misconfiguration-pe.md) tratta la mappatura delle identità nei file system remoti.
- [Trucchi con i caratteri jolly](wildcards-spare-tricks.md) tratta l’espansione degli argomenti nei comandi privilegiati.
- [SELinux](selinux.md) spiega l’applicazione delle policy e le relative procedure di indagine.
{{#include ../../banners/hacktricks-training.md}}
