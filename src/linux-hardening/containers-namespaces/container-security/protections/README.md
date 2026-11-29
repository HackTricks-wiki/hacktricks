# <span class="translation-source-anchor" id="container-protections-overview"></span>Panoramica delle protezioni dei container

{{#include ../../../../banners/hacktricks-training.md}}

L’idea più importante nell’hardening dei container è che non esiste un singolo controllo chiamato «sicurezza dei container». Quella che viene chiamata isolamento dei container è in realtà il risultato di diversi meccanismi Linux di sicurezza e gestione delle risorse che operano insieme. Se la documentazione ne descrive solo uno, i lettori tendono a sopravvalutarne l’efficacia. Se la documentazione li elenca tutti senza spiegare come interagiscono, i lettori si ritrovano con un catalogo di nomi, ma senza un modello concreto. Questa sezione cerca di evitare entrambi gli errori.

Al centro del modello ci sono i **namespace**, che isolano ciò che il workload può vedere. Offrono al processo una visualizzazione privata o parzialmente privata dei mount del filesystem, dei PID, della rete, degli oggetti IPC, dei nomi host, delle mappature di utenti/gruppi, dei percorsi cgroup e di alcuni clock. Ma i namespace, da soli, non stabiliscono cosa può fare un processo. È qui che entrano in gioco i livelli successivi. <sup>[[1]](#references)</sup>

I **cgroup** regolano l’uso delle risorse. Non sono principalmente un confine di isolamento nello stesso senso dei namespace mount o PID, ma sono fondamentali sul piano operativo perché limitano memoria, CPU, PID, I/O e accesso ai dispositivi. Sono rilevanti anche per la sicurezza, perché tecniche storiche di breakout hanno sfruttato funzionalità cgroup scrivibili, specialmente negli ambienti cgroup v1. <sup>[[2]](#references)</sup>

Le **capabilities** suddividono il vecchio modello in cui root aveva ogni potere in unità di privilegi più piccole. Questo è fondamentale per i container, perché molti workload continuano a essere eseguiti come UID 0 all’interno del container. La domanda, quindi, non è soltanto «il processo è root?», ma piuttosto «quali capabilities sono rimaste, all’interno di quali namespace e con quali restrizioni seccomp e MAC?». Ecco perché un processo root in un container può essere relativamente limitato, mentre un processo root in un altro container può essere, in pratica, quasi indistinguibile da root sull’host. <sup>[[3]](#references)</sup>

**seccomp** filtra le syscall e riduce la superficie di attacco del kernel esposta al workload. Spesso è questo il meccanismo che blocca chiamate pericolose come `unshare`, `mount`, `keyctl` e altre syscall usate nelle catene di breakout, quando il profilo attivo le nega. Anche se un processo dispone di una capability che altrimenti permetterebbe un’operazione, seccomp può comunque bloccare il percorso della syscall prima che il kernel la elabori completamente. <sup>[[4]](#references)</sup>

**AppArmor** e **SELinux** aggiungono il Controllo degli accessi obbligatorio (MAC) ai normali controlli del filesystem e dei privilegi. Sono particolarmente importanti perché continuano a essere rilevanti anche quando un container dispone di più capabilities di quante dovrebbe. Un workload può possedere il privilegio teorico per tentare un’azione, ma può comunque essergli impedito di eseguirla perché la sua etichetta o il suo profilo vieta l’accesso al percorso, all’oggetto o all’operazione pertinenti.

Infine, ci sono ulteriori livelli di hardening che ricevono meno attenzione, ma che spesso sono determinanti negli attacchi reali: `no_new_privs`, percorsi procfs mascherati, percorsi di sistema in sola lettura, filesystem root in sola lettura e impostazioni predefinite attente del runtime. Questi meccanismi spesso impediscono di compiere l’«ultimo passo» di una compromissione, specialmente quando un attaccante cerca di trasformare l’esecuzione di codice in un aumento più ampio dei privilegi.

Il resto di questa cartella spiega ciascuno di questi meccanismi più nel dettaglio, compreso ciò che fa effettivamente la primitiva del kernel, come osservarla localmente, come la usano i runtime più comuni e come gli operatori la indeboliscono accidentalmente.

## <span class="translation-source-anchor" id="prossima-lettura"></span><span class="translation-source-anchor" id="read-next"></span>Leggi dopo

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

Molti escape reali dipendono anche dai contenuti dell’host montati nel workload, quindi, dopo aver letto le protezioni fondamentali, è utile proseguire con:

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [namespaces(7) - pagina del manuale Linux](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Control Group v2 - documentazione del kernel Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - pagina del manuale Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - documentazione del kernel Linux](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
