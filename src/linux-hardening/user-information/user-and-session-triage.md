# <span class="translation-source-anchor" id="users-sessions-and-credential-artifacts"></span>Utenti, sessioni e artefatti delle credenziali

{{#include ../../banners/hacktricks-training.md}}

Inizia dall’identità proprietaria della shell corrente, quindi elenca gli altri utenti, i gruppi, le sessioni attive e gli archivi delle credenziali. La pagina sugli [ID utente reale, effettivo e salvato](euid-ruid-suid.md) spiega perché i privilegi effettivi di un processo possono differire dall’account di accesso.

## <span class="translation-source-anchor" id="enumerate-identities-and-group-based-access"></span>Elencare le identità e gli accessi basati sui gruppi

```bash
id
getent passwd
getent group
whoami
stat -c '%A %U:%G %n' /etc/passwd /etc/shadow /etc/group
```

`getent` include gli account gestiti da directory che una semplice lettura di `/etc/passwd` potrebbe non rilevare. Esamina gli account con UID 0, le shell di accesso, le directory home, i gruppi supplementari e gli account la cui configurazione consente inaspettatamente l’accesso interattivo. La pagina sui [gruppi interessanti](interesting-groups-linux-pe/README.md) tratta gli accessi delegati, ad esempio tramite `sudo`, `docker`, `disk` e `shadow`. Prima di considerare un nome di gruppo come un privilegio, controlla gli ACL effettivi del file system e le policy locali.

Se [NSS instrada le ricerche di `passwd`, `group` o `shadow`](https://man7.org/linux/man-pages/man5/nsswitch.conf.5.html) verso un database, esamina il provider attivo e il relativo percorso di configurazione prima di valutare le identità gestite dal database. Per le installazioni NSS con PostgreSQL, `/etc/nss-pgsql.conf` e `/etc/nss-pgsql-root.conf` sono solo indizi sui percorsi, poiché le impostazioni di connessione potrebbero contenere credenziali. Un ruolo del database è rilevante solo se può modificare record effettivamente restituiti dal provider NSS attivo e se un account può autenticarsi usando tali record. Un GID primario pari a 0 conferisce l’appartenenza al gruppo root, non l’UID 0; una mappatura al gruppo sudo richiede una [regola sudoers per il gruppo](https://man7.org/linux/man-pages/man5/sudoers.5.html) effettiva e l’eventuale autenticazione richiesta. Una mappatura all’UID 0 costituisce un confine di identità diverso. Non stampare stringhe di connessione né modificare i record degli account durante l’enumerazione passiva.

Confronta anche gli UID numerici tra i nomi degli account locali. Due nomi in [`/etc/passwd`](https://man7.org/linux/man-pages/man5/passwd.5.html) possono riferirsi alla stessa identità di file Unix, mentre i relativi record di autenticazione per l’accesso possono essere diversi. Un alias aggiunto di recente con un UID non nullo condiviso può quindi consentire di accedere ai file o ai processi di un altro utente dopo un’autenticazione riuscita; non concede privilegi root, a meno che tale UID o un percorso di privilegi separato non li conceda. Gli UID condivisi possono essere intenzionali. Verifica la fonte dell’account (`/etc/passwd` o NSS), la cronologia della creazione, la shell e la home, le policy di autenticazione effettive e se gli account sono autorizzati a condividere l’identità. Un controllo dei duplicati limitato agli account locali non può escludere un alias gestito da una directory.

## <span class="translation-source-anchor" id="find-active-and-recent-sessions"></span>Individuare le sessioni attive e recenti

```bash
who -a
w
last -a | head
loginctl list-sessions 2>/dev/null
ps -eo user,pid,ppid,tty,cmd --sort=user | head -80
screen -ls 2>/dev/null
tmux ls 2>/dev/null
```

Un socket di `screen` o `tmux` può esporre una shell esistente se i relativi permessi consentono all’utente corrente di collegarsi. Controlla il proprietario e i permessi del socket prima di tentare l’accesso; non è automatico potersi collegare alla sessione di un altro utente. Anche un timestamp sudo attivo o un socket dell’agente SSH possono essere rilevanti, ma il loro riutilizzo dipende dall’identità dell’utente, dai permessi e dalle policy. Per l’abuso dell’inoltro dell’agente, consulta [Sfruttamento dell’inoltro dell’agente SSH](ssh-forward-agent-exploitation.md).

Un [socket di controllo per il multiplexing di OpenSSH](https://man.openbsd.org/ssh_config#ControlMaster) è distinto da `SSH_AUTH_SOCK`: `ControlMaster` e `ControlPath` consentono ai successivi client SSH di condividere una connessione autenticata esistente, mentre `ControlPersist` può mantenere disponibile il master dopo la chiusura della prima sessione. Esamina `.ssh/config` dell’utente corrente e i percorsi dei socket sotto `.ssh`, includendo proprietario e permessi. Il solo nome di un file socket non dimostra che il master sia attivo, che l’utente corrente possa connettersi o quale account remoto utilizzi.

## <span class="translation-source-anchor" id="review-user-artifacts"></span>Esamina gli artefatti degli utenti

```bash
find /home -maxdepth 3 -type f \( -name 'authorized_keys' -o -name 'id_*' -o -name '*history' -o -name '.netrc' -o -name '.git-credentials' \) -ls 2>/dev/null
find /home -maxdepth 3 -type f \( -name '.bashrc' -o -name '.profile' -o -name '.zshrc' \) -ls 2>/dev/null
printenv SSH_AUTH_SOCK KRB5CCNAME GNUPGHOME 2>/dev/null
```

La cronologia della shell, i file di avvio, le chiavi SSH, la configurazione delle applicazioni, i portachiavi GPG e le cache Kerberos possono rivelare credenziali o punti di persistenza scrivibili. È opportuno esaminare un file `authorized_keys` o un file di avvio della shell scrivibile per un account con privilegi maggiori. La [pagina dedicata alla post-exploitation](../post-exploitation/README.md) tratta il trasferimento della directory principale GPG e la ricerca di credenziali; [Linux Active Directory](linux-active-directory.md) tratta il riutilizzo della cache Kerberos e dei keytab. La [pagina PAM](../software-information/pam-pluggable-authentication-modules.md) spiega i rischi delle policy di autenticazione.
{{#include ../../banners/hacktricks-training.md}}
