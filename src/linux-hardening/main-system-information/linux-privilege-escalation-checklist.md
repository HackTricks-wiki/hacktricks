# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Elenco di controllo per l'escalation dei privilegi su Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Elenco di controllo - Escalation dei privilegi su Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Miglior strumento per cercare vettori di escalation dei privilegi locali su Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Informazioni di sistema](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Ottenere informazioni sul **sistema operativo**
- [ ] Controllare il [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path): ci sono **cartelle scrivibili**?
- [ ] Controllare le [**variabili d'ambiente**](../linux-basics/linux-privilege-escalation/index.html#env-info): contengono informazioni sensibili?
- [ ] Cercare [**exploit del kernel**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **usando script** (DirtyCow?)
- [ ] Prima di eseguire un PoC del kernel, verificarne i **prerequisiti effettivi**, non solo `uname -r`: architettura, opzioni/moduli `CONFIG_*` necessari, creazione di namespace e mitigazioni attive. Ad esempio, verificare la disponibilità dei namespace utente/rete con `unshare -Urn true`; gli exploit moderni di netfilter possono richiedere `CONFIG_USER_NS`, namespace utente non privilegiati e `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Verificare** se la [**versione di sudo** è vulnerabile](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** verifica della firma non riuscita](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Esaminare le [**configurazioni errate dei moduli del kernel e del caricamento dei moduli**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, applicazione della verifica delle firme e `modules_disabled`.
- [ ] Verificare i [**vettori di abuso di kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) se il percorso dell'helper può essere modificato o attivato.
- [ ] Controllare i [**percorsi scrivibili in /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review), inclusi i file `.ko*` scrivibili e i metadati `modules.*`.
- [ ] Ulteriore enumerazione del sistema ([data, statistiche di sistema, informazioni sulla CPU, stampanti](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Enumerare altre difese](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Unità](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Elencare le unità montate**
- [ ] **Ci sono unità non montate?**
- [ ] **Ci sono credenziali in fstab?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Software installato**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Verificare la presenza di**[ **software utile**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **installato**
- [ ] **Verifica la presenza di** [**software vulnerabile**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **installato**
- [ ] Su Debian/Ubuntu, verifica se **la scansione degli interpreti di needrestart** è installata/abilitata: `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Le versioni vulnerabili oltrepassavano il confine dei privilegi riutilizzando `PYTHONPATH`/`RUBYLIB` controllati dall’attaccante, sfruttando una condizione di race `/proc/<pid>/exe` oppure analizzando percorsi Perl controllati dall’attaccante quando APT o `unattended-upgrades` invocavano needrestart come root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Processi](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] È in esecuzione qualche **software sconosciuto**?
- [ ] È in esecuzione qualche software con **privilegi superiori a quelli previsti**?
- [ ] Cerca **exploit per i processi in esecuzione** (soprattutto per la versione in esecuzione).
- [ ] Puoi **modificare il binario** di qualche processo in esecuzione?
- [ ] **Monitora i processi** e verifica se qualche processo interessante è in esecuzione frequentemente.
- [ ] Puoi **leggere** la **memoria di processo** di qualche processo interessante (dove potrebbero essere salvate password)?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Attività pianificate/Cron?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Il [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)viene modificato da qualche cron e puoi **scriverci** ?
- [ ] C’è qualche [**wildcard** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)in un’attività cron?
- [ ] Qualche [**script modificabile** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)viene **eseguito** oppure si trova in una **cartella modificabile**?
- [ ] Hai rilevato che qualche **script** potrebbe essere o è [**eseguito** molto **frequentemente**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs)? (ogni 1, 2 o 5 minuti)

### <span class="translation-source-anchor" id="services"></span>[Servizi](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] C’è qualche file **.service scrivibile** ?
- [ ] C’è qualche **binario scrivibile** eseguito da un **servizio**?
- [ ] Ci sono **helper, file di configurazione o file di ambiente scrivibili referenziati da un’unità root** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`)? Esamina l’unità risultante con `systemctl cat <unit>` e consulta [l’abuso dei file service/socket](../interesting-files-permissions/write-to-root.md).
- [ ] Un flusso di lavoro privilegiato su richiesta esegue un helper in una directory scrivibile con privilegi inferiori? Controlla sia l’helper sia la directory padre per individuare [l’esecuzione come root di percorsi modificabili dall’utente](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries); gli helper di breve durata potrebbero comparire solo mentre è in esecuzione il flusso di lavoro.
- [ ] C’è qualche **cartella scrivibile nel PATH di systemd**?
- [ ] C’è qualche **drop-in di un’unità systemd scrivibile** in `/etc/systemd/system/<unit>.d/*.conf` che può sovrascrivere `ExecStart`/`User`?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Timer](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Qualche **timer scrivibile**?

### <span class="translation-source-anchor" id="sockets"></span>[Socket](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Qualche file **.socket scrivibile** ?
- [ ] Puoi **comunicare con qualche socket**?
- [ ] **Socket HTTP** con informazioni interessanti?
- [ ] Puoi accedere a un'[**API del runtime dei container o dell'agente del nodo**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), come `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` o a un endpoint kubelet? Verifica l'API HTTP/gRPC grezza anche se la relativa CLI abituale non è disponibile.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Puoi **comunicare tramite qualche D-Bus**?

### <span class="translation-source-anchor" id="network"></span>[Rete](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Esamina la rete per capire dove ti trovi
- [ ] **Porte aperte a cui non potevi accedere** prima di ottenere una shell all'interno della macchina?
- [ ] Puoi **intercettare il traffico** usando `tcpdump`?

### <span class="translation-source-anchor" id="users"></span>[Utenti](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] **Enumerazione** generica di utenti e gruppi
- [ ] Hai un **UID molto elevato**? La **macchina** è **vulnerabile**?
- [ ] Puoi [**escalare i privilegi grazie a un gruppo**](../user-information/interesting-groups-linux-pe/index.html) di cui fai parte?
- [ ] Dati degli **appunti** ?
- [ ] Criteri delle password?
- [ ] Prova a **usare** ogni **password nota** che hai scoperto in precedenza per accedere **con ciascun** possibile **utente**. Prova anche ad accedere senza password.

### <span class="translation-source-anchor" id="writable-path"></span>[PATH scrivibile](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Se disponi di **permessi di scrittura su una cartella inclusa nel PATH** , potresti riuscire a escalare i privilegi

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Comandi SUDO e SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Puoi eseguire **qualsiasi comando con sudo**? Puoi usarlo per LEGGERE, SCRIVERE o ESEGUIRE qualsiasi cosa come root? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Se `sudo -l` consente `sudoedit`, verifica la presenza di **un'iniezione di argomenti in sudoedit** (CVE-2023-22809) tramite `SUDO_EDITOR`/`VISUAL`/`EDITOR` per modificare file arbitrari nelle versioni vulnerabili (`sudo -V` < 1.9.12p2). Esempio: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] È presente un **binario SUID sfruttabile**? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] I comandi [**sudo** sono **limitati** dal **percorso**? È possibile **aggirare** le restrizioni](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths)?
- [ ] [**Binario Sudo/SUID senza percorso specificato**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path)?
- [ ] [**Binario SUID con percorso specificato**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path)? Aggiramento
- [ ] [**Vulnerabilità LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Libreria .so mancante nel binario SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) da una cartella scrivibile?
- [ ] [**RPATH/RUNPATH SUID o percorso di libreria scrivibile**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath)?
- [ ] Sono disponibili [**token SUDO**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens)? [**È possibile creare un token SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than)?
- [ ] Puoi [**leggere o modificare i file sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d)?
- [ ] Puoi [**modificare /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration)?
- [ ] Comando [**DOAS di OpenBSD**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Capacità](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Un binario possiede una **capacità imprevista**?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Un file possiede un'**ACL imprevista**?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Sessioni shell aperte](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **schermo**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**PRNG prevedibile di OpenSSL - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Valori di configurazione SSH interessanti**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[File interessanti](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **File di profilo** - Leggere dati sensibili? Scrivere per ottenere l'escalation dei privilegi?
- [ ] **File passwd/shadow** - Leggere dati sensibili? Scrivere per ottenere l'escalation dei privilegi?
- [ ] **Controllare le cartelle comunemente interessanti** per individuare dati sensibili
- [ ] **File in posizioni insolite/di proprietà,** a cui potresti avere accesso o che potresti modificare se eseguibili
- [ ] **Modificati** negli ultimi minuti
- [ ] **File di database SQLite**
- [ ] **File nascosti**
- [ ] **Script/binari nel PATH**
- [ ] **File web** (password?)
- [ ] **Backup**?
- [ ] **File noti che contengono password**: usa **Linpeas** e **LaZagne**
- [ ] **Ricerca generica**

### <span class="translation-source-anchor" id="writable-files"></span>[**File scrivibili**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Modificare una libreria Python** per eseguire comandi arbitrari?
- [ ] Puoi **modificare i file di log**? Exploit **Logtotten**
- [ ] Puoi **modificare /etc/sysconfig/network-scripts/**? Exploit per CentOS/Red Hat
- [ ] Puoi [**scrivere nei file ini, int.d, systemd o rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d)?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Altri trucchi**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Puoi [**sfruttare NFS per aumentare i privilegi**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation)?
- [ ] Devi [**uscire da una shell con restrizioni**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells)?



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Avviso sudo: modifica arbitraria di file tramite sudoedit](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Documentazione di Oracle Linux: configurazione drop-in di systemd](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: requisiti di exploit e ricerca su CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Avviso di sicurezza Qualys: LPE in needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
