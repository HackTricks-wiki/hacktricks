# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Analyse des journaux Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Utilisez ce chapitre pour les journaux système et d’authentification Linux, les journaux systemd copiés, les enregistrements d’audit, l’historique des commandes et l’historique des événements USB. Pour l’acquisition sur un hôte en fonctionnement, la mémoire, les preuves du système de fichiers et la recherche de rootkits, consultez [Linux Forensics](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Fichiers journaux système et d’authentification

Les systèmes Linux consignent les activités des utilisateurs et les événements système dans différents fichiers journaux. Ces journaux sont essentiels pour détecter les accès non autorisés, les infections par des logiciels malveillants et d’autres incidents de sécurité.<sup>[[1]](#references)</sup> Les principaux fichiers journaux sont les suivants :

- **/var/log/syslog** (Debian) ou **/var/log/messages** (RedHat) : enregistre les messages et activités à l’échelle du système.
- **/var/log/auth.log** (Debian) ou **/var/log/secure** (RedHat) : consigne les tentatives d’authentification et les connexions réussies ou échouées.
  - Utilisez `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` pour filtrer les événements d’authentification pertinents.
- **/var/log/boot.log** : contient les messages de démarrage du système.
- **/var/log/maillog** ou **/var/log/mail.log** : consigne les activités du serveur de messagerie, ce qui est utile pour suivre les services liés aux e-mails.
- **/var/log/kern.log** : stocke les messages du noyau, y compris les erreurs et les avertissements.
- **/var/log/dmesg** : contient les messages des pilotes de périphériques.
- **/var/log/faillog** : consigne les tentatives de connexion échouées, ce qui facilite les enquêtes sur les failles de sécurité.
- **/var/log/cron** : consigne l’exécution des tâches cron.
- **/var/log/daemon.log** : suit les activités des services en arrière-plan.
- **/var/log/btmp** : consigne les tentatives de connexion échouées.
- **/var/log/httpd/** : contient les journaux d’erreurs et d’accès d’Apache HTTPD.
- **/var/log/mysqld.log** ou **/var/log/mysql.log** : consigne les activités de la base de données MySQL.
- **/var/log/xferlog** : consigne les transferts de fichiers FTP.
- **/var/log/** : vérifiez toujours la présence de journaux inattendus à cet emplacement.

> [!TIP]
> Les journaux système Linux et les sous-systèmes d’audit peuvent être désactivés ou supprimés lors d’une intrusion ou d’un incident lié à un logiciel malveillant. Comme les journaux des systèmes Linux contiennent généralement certaines des informations les plus utiles sur les activités malveillantes, les intrus les suppriment régulièrement. Par conséquent, lors de l’examen des fichiers journaux disponibles, il est important de repérer les lacunes ou les entrées désordonnées, qui peuvent indiquer une suppression ou une altération.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Triage du journal systemd (`journalctl`)

Sur les hôtes Linux modernes, le **journal systemd** est généralement la source la plus précieuse pour les **exécutions de services**, les **événements d’authentification**, les **opérations sur les paquets** et les **messages du noyau et de l’espace utilisateur**. Lors d’une réponse en direct, essayez de préserver à la fois le journal **persistant** (`/var/log/journal/`) et le journal **d’exécution** (`/run/log/journal/`), car l’activité de courte durée d’un attaquant peut n’exister que dans ce dernier.<sup>[[2]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Parmi les champs de journal utiles au triage figurent `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` et `MESSAGE`. Si journald a été configuré sans stockage persistant, attendez-vous à ne trouver que des données récentes dans `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Filtrage, exportation JSON et taille du journal

`journalctl` lit les entrées structurées de `systemd-journald` et permet de filtrer par démarrage, priorité, unité, UID et temps relatif. Combinez ces filtres avec la sortie JSON lorsque vous devez préserver ou comparer des éléments de preuve ; le filtrage seul ne prouve pas que les journaux n’ont pas été altérés.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Ajoutez `--grep 'Invalid user' --case-sensitive` ou `-k` (messages du noyau uniquement) lorsque vous avez besoin de filtres plus précis, et gardez à l’esprit que les sélecteurs `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` et `_TRANSPORT` peuvent être combinés pour des recherches ciblées.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triage avec le framework d’audit (`auditd`)

Si `auditd` est activé, privilégiez-le dès que vous avez besoin d’attribuer les modifications de fichiers, l’exécution de commandes, les connexions ou les installations de paquets à un **processus** .<sup>[[3]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Lorsque des règles ont été déployées avec des clés, partez de celles-ci plutôt que de rechercher dans les journaux bruts :

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Historique des utilisateurs et des applications

**Linux conserve un historique des commandes pour chaque utilisateur**, stocké dans :

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_historique

De plus, la commande `last -Faiwx` fournit une liste des connexions des utilisateurs. Vérifiez qu’elle ne contient aucune connexion inconnue ou inattendue.

Vérifiez les fichiers susceptibles d’accorder des privilèges supplémentaires :

- Examinez `/etc/sudoers` pour repérer d’éventuels privilèges utilisateur accordés de manière inattendue.
- Examinez `/etc/sudoers.d/` pour repérer d’éventuels privilèges utilisateur accordés de manière inattendue.
- Examinez `/etc/groups` pour repérer d’éventuelles appartenances à des groupes ou autorisations inhabituelles.
- Examinez `/etc/passwd` pour repérer d’éventuelles appartenances à des groupes ou autorisations inhabituelles.

Certaines applications génèrent également leurs propres journaux :

- **SSH** : Examinez _\~/.ssh/authorized_keys_ et _\~/.ssh/known_hosts_ pour repérer les connexions à distance non autorisées.
- **Bureau Gnome** : Consultez _\~/.recently-used.xbel_ pour repérer les fichiers récemment ouverts avec des applications Gnome.
- **Firefox/Chrome** : Vérifiez l’historique de navigation et les téléchargements dans _\~/.mozilla/firefox_ ou _\~/.config/google-chrome_ afin de détecter toute activité suspecte.
- **VIM** : Consultez _\~/.viminfo_ pour obtenir des détails sur l’utilisation, comme les chemins des fichiers consultés et l’historique des recherches.
- **Open Office** : Vérifiez les accès récents aux documents, qui peuvent révéler des fichiers compromis.
- **FTP/SFTP** : Consultez les journaux dans _\~/.ftp_history_ ou _\~/.sftp_history_ pour repérer les transferts de fichiers potentiellement non autorisés.
- **MySQL** : Examinez _\~/.mysql_history_ pour retrouver les requêtes MySQL exécutées, qui pourraient révéler des activités non autorisées sur la base de données.
- **Less** : Analysez _\~/.lesshst_ pour consulter l’historique d’utilisation, notamment les fichiers affichés et les commandes exécutées.
- **Git** : Examinez _\~/.gitconfig_ et _.git/logs_ des projets pour repérer les modifications apportées aux dépôts.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Historique des événements USB (`usbrip`)

[**usbrip**](https://github.com/snovvcrash/usbrip) est un petit logiciel écrit entièrement en Python 3 qui analyse les fichiers journaux Linux (`/var/log/syslog*` ou `/var/log/messages*`, selon la distribution) afin de créer des tableaux d’historique des événements USB.

Il est intéressant de **connaître toutes les clés USB qui ont été utilisées** , et il est encore plus utile de disposer d’une liste de clés USB autorisées afin de repérer les « événements de violation » (l’utilisation de clés USB qui ne figurent pas dans cette liste).

### Installation

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Exemples

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Vous trouverez d’autres exemples et informations sur GitHub : [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Explication des journaux Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Analyse forensique des journaux Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Audit du système](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Comment utiliser la commande journalctl pour afficher les journaux Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — page de manuel Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
