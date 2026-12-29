# <span class="translation-source-anchor" id="linux-hardening"></span>Hardening di Linux

{{#include ../banners/hacktricks-training.md}}

Usa questa sezione per analizzare gli host Linux, comprendere i confini dei privilegi e verificare i controlli che limitano l'accesso locale. Inizia dalle [basi di Linux](linux-basics/README.md) e dalla [lista di controllo per l'escalation dei privilegi](main-system-information/linux-privilege-escalation-checklist.md) per una valutazione generale, quindi passa all'argomento pertinente qui sotto.

- [Basi di Linux](linux-basics/README.md): metodologia di escalation dei privilegi, comandi utili, variabili d'ambiente ed elusione delle restrizioni.
- [Informazioni principali sul sistema](main-system-information/README.md): kernel, moduli, sudo, comportamento del filesystem, jail e lista di controllo per l'escalation.
- [Informazioni sugli utenti](user-information/README.md): identità Linux, gruppi, inoltro dell'agente SSH e integrazione con Active Directory.
- [File e autorizzazioni interessanti](interesting-files-permissions/README.md): percorsi scrivibili, capability, comportamento SUID, NFS, espansione dei caratteri jolly e SELinux.
- [Informazioni di rete](network-information/README.md): servizi locali, socket ed esempi di exploit correlati alla rete.
- [Informazioni sul software](software-information/README.md): moduli di autenticazione e superfici di attacco specifiche delle applicazioni.
- [Processi, crontab, systemd e D-Bus](processes-crontab-systemd-dbus/README.md): esecuzione pianificata e comunicazione tra processi.
- [Container e namespace](containers-namespaces/README.md): runtime, confini di isolamento e hardening dei container.
- [Abuso dei file di controllo delle policy di AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): verifica se un helper privilegiato può scrivere in un file di controllo di AppArmor aperto da un utente locale.
- [Post-exploitation](post-exploitation/README.md): individuazione delle credenziali, persistenza e tecniche successive a livello di host.

Nei kernel interessati, l'apertura da parte di un utente non privilegiato di un file di controllo delle policy in securityfs di AppArmor può riuscire, anche se la scrittura diretta viene negata. Se un helper privilegiato eredita quel file come stdout, la sua scrittura può modificare la policy caricata; si tratta di un vettore di attacco locale distinto dal semplice rilevamento di un profilo container debole. Prima di eseguire i test, verifica le correzioni del kernel del fornitore e dell'helper.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Risposta agli incidenti

Per l’acquisizione di host attivi, le prove del file system e il triage delle tracce di chiamate di sistema, consulta [Analisi forense di Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). La sezione [Telemetria eBPF e ricerca di rootkit](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) tratta i programmi e le mappe BPF. Per syslog, i journal, auditd, la cronologia dei comandi e la cronologia degli eventi USB, consulta [Analisi dei log di Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Avviso tecnico Qualys su CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Knowledge base di Ubuntu sulla vulnerabilità CrackArmor](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
