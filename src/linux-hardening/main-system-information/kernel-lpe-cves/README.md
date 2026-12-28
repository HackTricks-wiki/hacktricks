# <span class="translation-source-anchor" id="kernel-lpe-and-cve-material"></span>Materiale su kernel, LPE e CVE

{{#include ../../../banners/hacktricks-training.md}}

Questi casi di studio esaminano primitive distinte per l’escalation locale dei privilegi. Prima di applicare una tecnica, verifica il prodotto o il kernel interessato, la configurazione e i prerequisiti indicati in ciascun articolo. Per un’enumerazione più ampia dell’host, consulta la [checklist per l’escalation dei privilegi su Linux](../linux-privilege-escalation-checklist.md).

Per Dirty Pipe (CVE-2022-0847), la [ricerca originale](https://dirtypipe.cm4all.com/) individua le correzioni upstream stabili nelle versioni 5.10.102, 5.15.25 e 5.16.11. Una versione del kernel compresa in un intervallo interessato precedente è solo un indizio da verificare: i kernel delle distribuzioni possono includere correzioni retroportate con nomi di release diversi, e il file di destinazione pertinente deve essere leggibile perché funzioni la primitiva di scrittura nella page cache. Sovrascrivere un eseguibile SUID leggibile è un possibile percorso verso l’escalation dei privilegi quando la transizione set-ID resta effettiva; anche modificare `/etc/passwd` e autenticarsi successivamente può dipendere dallo stack PAM locale. Prima di valutare la raggiungibilità, controlla il pacchetto del kernel del fornitore installato, il kernel in esecuzione dopo il riavvio, i permessi sul file di destinazione, il mount `nosuid` e `no_new_privs`. Non eseguire una prova di scrittura durante l’enumerazione passiva. Consulta lo [stato specifico della release di Ubuntu](https://ubuntu.com/security/CVE-2022-0847).

- [Individuazione del servizio VMware Tools, CVE-2025-41244](vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md): esecuzione con privilegi elevati tramite l’individuazione di percorsi di processo non attendibili.
- [Sovrascrittura della page cache tramite splice di AF_ALG, CVE-2026-31431](copy-fail-af_alg-splice-page-cache-overwrite-cve-2026-31431.md): un percorso di sovrascrittura della page cache del kernel.
- [Race TOCTOU dei timer CPU POSIX e sfruttamento, CVE-2025-38352](../../../binary-exploitation/linux-kernel-exploitation/posix-cpu-timers-toctou-cve-2025-38352.md#root-cause-toctou-between-irq-time-expiry-and-concurrent-deletion-under-task-exit): scadenza/eliminazione del timer durante l’uscita del task, inclusi i prerequisiti del percorso IRQ e la ricerca sullo sfruttamento.
- [Race in uscita di ptrace su Linux e furto di descrittori di file tramite `pidfd_getfd`](linux-ptrace-exit-race-pidfd_getfd-fd-theft.md): accesso ai descrittori durante una race di uscita di un processo.

## <span class="translation-source-anchor" id="related-binary-exploitation-case-studies"></span>Casi di studio correlati sullo sfruttamento dei binari

La sezione Binary Exploitation approfondisce le primitive di exploit, il layout della memoria e l’elusione delle mitigazioni per questi target del kernel Linux:

- [Use-after-free di SKB fuori banda in AF_UNIX](../../../binary-exploitation/linux-kernel-exploitation/af-unix-msg-oob-uaf-skb-primitives.md): un bug dei socket è stato sviluppato in primitive di lettura e scrittura del kernel.
- [Underflow della scatterlist con writer concorrenti in AF_ALG](../../../binary-exploitation/linux-kernel-exploitation/af-alg-concurrent-writer-scatterlist-oob.md): una race tra writer skcipher è stata sviluppata in una scrittura nel kernel.
- [Use-after-free di Futex PI](../../../binary-exploitation/linux-kernel-exploitation/futex-pi-uaf-pipe-buffer-workqueue-usermodehelper.md): una primitiva di scrittura di puntatori è stata estesa tramite buffer di pipe e workqueue.
- [Scrittura fuori dai limiti nei flussi ksmbd, CVE-2025-37947](../../../binary-exploitation/linux-kernel-exploitation/ksmbd-streams_xattr-oob-write-cve-2025-37947.md): sfruttamento dell’heap del kernel ed elusione delle mitigazioni.
- [Elusione di KASLR della mappa lineare statica su Arm64](../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md): individuazione degli indirizzi per lo sfruttamento del kernel arm64.
- [Elusione dei privilegi della GPU/SMMU Adreno A7xx](../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md): un percorso della GPU Android per accedere alla memoria del kernel.
- [Use-after-free del timeout del job Pixel Bigwave](../../../binary-exploitation/linux-kernel-exploitation/pixel-bigwave-bigo-job-timeout-uaf-kernel-write.md): un bug dell’acceleratore Android sfruttato per scrivere nel kernel.
{{#include ../../../banners/hacktricks-training.md}}
