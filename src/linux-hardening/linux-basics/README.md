# <span class="translation-source-anchor" id="linux-basics"></span>Fondamenti di Linux

{{#include ../../banners/hacktricks-training.md}}

Questo è il punto di partenza per valutare gli host Linux. Le pagine trattano un ampio flusso di lavoro per l'escalation dei privilegi, comandi pratici, variabili d'ambiente e restrizioni comuni che influiscono su ciò che può essere eseguito su un host.

- [L'escalation dei privilegi in Linux](linux-privilege-escalation/README.md) illustra l'enumerazione e i potenziali percorsi di escalation locale. Per un elenco di attività più breve, consulta la [checklist per l'escalation dei privilegi](../main-system-information/linux-privilege-escalation-checklist.md).
- [Avvio della shell, alias e cronologia](shell-startup-aliases-and-history.md) spiega la risoluzione dei comandi, l'esecuzione dei file di avvio e gli indizi presenti nella cronologia.
- [Comandi Linux utili](useful-linux-commands.md) raccoglie comandi per esaminare file, processi, servizi e ambiente.
- [Variabili d'ambiente di Linux](linux-environment-variables.md) spiega come i valori dell'ambiente influiscono sull'esecuzione e dove possono comparire valori sensibili.
- [Eludere le restrizioni di Linux](bypass-linux-restrictions/README.md) tratta le shell con restrizioni e gli ambienti di esecuzione, incluse le protezioni del filesystem, `noexec` e i sistemi distroless.

## <span class="translation-source-anchor" id="native-binary-exploitation"></span>Sfruttamento di binari nativi

Quando una valutazione porta a individuare un eseguibile Linux vulnerabile, consulta i contenuti pertinenti di Sfruttamento dei binari:

- [Formato ELF e comportamento del loader](../../binary-exploitation/basic-stack-binary-exploitation-methodology/elf-tricks.md) e [protezioni dei binari ed elusione](../../binary-exploitation/common-binary-protections-and-bypasses/README.md) spiegano la struttura degli eseguibili e le mitigazioni.
- [Sfruttamento dello stack](../../binary-exploitation/basic-stack-binary-exploitation-methodology/README.md) e [ROP](../../binary-exploitation/rop-return-oriented-programing/README.md) trattano gli attacchi al flusso di controllo.
- [Sfruttamento dell'heap di libc](../../binary-exploitation/libc-heap/README.md) e [stringhe di formato](../../binary-exploitation/format-strings/README.md) trattano altri comuni percorsi di corruzione della memoria.

I casi di studio specifici del kernel sono collegati da [materiale su Kernel/LPE/CVE](../main-system-information/kernel-lpe-cves/README.md).
{{#include ../../banners/hacktricks-training.md}}
