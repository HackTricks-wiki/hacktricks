# <span class="translation-source-anchor" id="main-system-information"></span>Informazioni principali sul sistema

{{#include ../../banners/hacktricks-training.md}}

Esamina il kernel dell'host, il filesystem, gli helper con privilegi e le possibili vie di evasione prima di scegliere una tecnica di escalation locale. La [checklist per l'escalation dei privilegi](linux-privilege-escalation-checklist.md) fornisce una sequenza operativa sintetica.

- [Valutazione delle vulnerabilità del kernel ed esposizione in fase di esecuzione](kernel-vulnerability-assessment.md) verifica l'applicabilità alla build, la raggiungibilità e le mitigazioni attive.
- [Moduli del kernel e abuso di modprobe](kernel-modules-and-modprobe.md) tratta il caricamento dei moduli e l'esposizione del percorso degli helper.
- [Abuso dei comandi sudo](sudo-command-abuse.md) esamina i modi in cui i comandi delegati possono oltrepassare i confini dei privilegi.
- [Link simbolici, hard link e descrittori di file](filesystem-links-and-file-descriptors.md) tratta il reindirizzamento dei percorsi e i file ereditati o aperti ma eliminati.
- [Filesystem, inode e ripristino](filesystem-inodes-and-recovery.md) spiega il comportamento del filesystem utile durante le indagini.
- [Checklist: escalation dei privilegi su Linux](linux-privilege-escalation-checklist.md) elenca i controlli dell'host e rimanda ad approfondimenti.
- [Evasione dalle jail](escaping-from-limited-bash.md) tratta le shell limitate e gli ambienti vincolati.
- [Materiale su kernel/LPE/CVE](kernel-lpe-cves/README.md) raccoglie approfondimenti specifici sull'escalation locale dei privilegi e sulle vulnerabilità.
{{#include ../../banners/hacktricks-training.md}}
