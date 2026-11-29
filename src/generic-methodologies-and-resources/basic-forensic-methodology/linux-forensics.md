# <span class="translation-source-anchor" id="linux-forensics"></span>Analyse forensique Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Collecte initiale d’informations

### <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Tout d’abord, il est recommandé de disposer d’une **clé USB** contenant des **binaires et des bibliothèques dont la fiabilité est connue** (vous pouvez simplement utiliser Ubuntu et copier les dossiers _/bin_, _/sbin_, _/lib,_ et _/lib64_), puis de monter la clé USB et de modifier les variables d’environnement pour utiliser ces binaires :

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Une fois que vous avez configuré le système pour utiliser des binaires fiables et connus, vous pouvez commencer à **extraire quelques informations de base** :

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Informations suspectes

Lors de la collecte des informations de base, vérifiez les éléments inhabituels, par exemple :

- Les **processus root** ont généralement des PID peu élevés ; un processus root dont le PID est élevé peut donc être suspect
- Vérifiez les **connexions enregistrées** des utilisateurs sans shell dans `/etc/passwd`
- Vérifiez la présence de **hashs de mots de passe** dans `/etc/shadow` pour les utilisateurs sans shell

### <span class="translation-source-anchor" id="memory-dump"></span>Dump mémoire

Pour obtenir une copie de la mémoire du système en cours d'exécution, il est recommandé d'utiliser [**LiME**](https://github.com/504ensicsLabs/LiME).\
Pour le **compiler**, vous devez utiliser le **même noyau** que celui de la machine victime.

> [!TIP]
> N'oubliez pas que vous **ne pouvez pas installer LiME ni quoi que ce soit d'autre** sur la machine victime, car cela y apporterait plusieurs modifications

Si vous disposez d'une version identique d'Ubuntu, vous pouvez donc utiliser `apt-get install lime-forensics-dkms`.\
Dans les autres cas, vous devez télécharger [**LiME**](https://github.com/504ensicsLabs/LiME) depuis GitHub et le compiler avec les en-têtes du noyau appropriés. Pour **obtenir les en-têtes exacts du noyau** de la machine victime, vous pouvez simplement **copier le répertoire** `/lib/modules/<kernel version>` sur votre machine, puis **compiler** LiME à l'aide de ces en-têtes :

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME prend en charge 3 **formats** :

- Raw (tous les segments concaténés)
- Padded (comme Raw, mais avec des zéros dans les bits de droite)
- Lime (format recommandé avec des métadonnées

LiME peut aussi être utilisé pour **envoyer le dump par le réseau** au lieu de le stocker sur le système, avec une option comme : `path=tcp:4444`

### <span class="translation-source-anchor" id="imaging-du-disque"></span><span class="translation-source-anchor" id="disk-imaging"></span>Création d'une image du disque

#### <span class="translation-source-anchor" id="arrêt"></span><span class="translation-source-anchor" id="shutting-down"></span>Arrêt du système

Tout d'abord, vous devrez **arrêter le système**. Ce n'est pas toujours possible : le système peut être un serveur de production que l'entreprise ne peut pas se permettre d'arrêter.\
Il existe **2 façons** d'arrêter le système : un **arrêt normal** et un **arrêt en « débranchant la prise »**. La première permet aux **processus de se terminer normalement** et au **système de fichiers** d'être **synchronisé**, mais elle peut aussi permettre à un éventuel **malware** de **détruire des preuves**. Débrancher la prise peut entraîner **une certaine perte d'informations** (peu d'informations seront perdues, puisque nous avons déjà pris une image de la mémoire) et **le malware n'aura aucune occasion** de réagir. Par conséquent, si vous **soupçonnez** la présence d'un **malware**, exécutez simplement la **commande** **`sync`** sur le système, puis débranchez la prise.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Création d'une image du disque

Il est important de noter qu'**avant de connecter votre ordinateur à quoi que ce soit en rapport avec le cas**, vous devez vous assurer que le support sera **monté en lecture seule** afin d'éviter de modifier la moindre information.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="pré-analyse-de-limage-disque"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Pré-analyse d’une image disque

Création d’une image à partir d’une image disque sans données supplémentaires.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="rechercher-les-malware-connus"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Rechercher des malwares connus

### <span class="translation-source-anchor" id="modified-system-files"></span>Fichiers système modifiés

Linux fournit des outils permettant de vérifier l’intégrité des composants du système, ce qui est essentiel pour repérer les fichiers potentiellement problématiques.<sup>[[1]](#references)</sup>

- **Systèmes basés sur RedHat** : utilisez `rpm -Va` pour une vérification complète.
- **Systèmes basés sur Debian** : utilisez `dpkg --verify` pour une première vérification, puis `debsums | grep -v "OK$"` (après avoir installé `debsums` avec `apt-get install debsums`) pour détecter d’éventuels problèmes.

### <span class="translation-source-anchor" id="détecteurs-de-malwarerootkit"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Détecteurs de malwares/rootkits

Consultez la page suivante pour découvrir des outils qui peuvent aider à trouver des malwares :


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Rechercher les programmes installés

Pour rechercher efficacement les programmes installés sur les systèmes Debian et RedHat, appuyez-vous sur les journaux et les bases de données du système, en complément de vérifications manuelles dans les répertoires courants.<sup>[[1]](#references)</sup>

- Sur Debian, examinez _**`/var/lib/dpkg/status`**_ et _**`/var/log/dpkg.log`**_ pour obtenir des informations sur l’installation des paquets, en utilisant `grep` pour filtrer les informations recherchées.
- Sur RedHat, interrogez la base de données RPM avec `rpm -qa --root=/mntpath/var/lib/rpm` pour lister les paquets installés.

Pour trouver les logiciels installés manuellement ou en dehors de ces gestionnaires de paquets, explorez des répertoires comme _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ et _**`/sbin`**_. Associez l’examen du contenu des répertoires à des commandes propres au système pour identifier les exécutables qui ne sont associés à aucun paquet connu et rendre votre recherche de tous les programmes installés plus exhaustive.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="récupérer-des-binaires-en-cours-dexécution-supprimés"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Récupérer les binaires en cours d’exécution qui ont été supprimés

Imaginez un processus lancé depuis /tmp/exec, puis supprimé. Il est possible de récupérer son binaire.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triage des traces d’appels système avec SQLite et FTS5

Lorsqu’un processus est encore en cours d’exécution ou peut être relancé en laboratoire, **`strace`** permet d’obtenir rapidement une trace de son comportement sans avoir besoin de modules noyau ni d’une télémétrie EDR complète. Pour les traces volumineuses, évitez de lire directement le journal brut ou de le coller dans un LLM : stockez-le dans une base de données **SQLite** et n’interrogez que le sous-ensemble minimal dont vous avez besoin.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> L’attachement de `strace` modifie la chronologie d’exécution du processus et peut affecter les conditions de concurrence ou d’autres bogues sensibles au timing. Dans la mesure du possible, privilégiez une reproduction sur une copie ou dans un système de laboratoire.

### Capture

Pour un nouveau processus :

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Pour un processus en cours d’exécution :

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Options utiles :

- `-ff` : suivre les forks/threads et conserver des sorties distinctes pour chaque processus
- `-ttt` : utiliser des horodatages au format epoch pour faciliter la corrélation chronologique
- `-yy` : associer, lorsque c’est possible, les descripteurs de fichiers aux chemins ou sockets correspondants
- `-s 4096` : éviter la troncature des longs chemins et des arguments contenant des données mises en tampon

### <span class="translation-source-anchor" id="normalize"></span>Normaliser

Un schéma pratique comporte une ligne par appel système et une ligne par argument :

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Cela évite de chercher à convertir des lignes d’appels système hétérogènes en une seule table comportant de nombreuses colonnes et permet de prévoir les jointures lors du triage.

### <span class="translation-source-anchor" id="indexer-les-arguments-riches-en-texte-avec-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indexer les arguments contenant beaucoup de texte avec FTS5

La recherche naïve de chemins avec `LIKE "%...%"` devient très lente sur les traces volumineuses. Créez plutôt un index FTS5 sur le texte des arguments et effectuez vos recherches dans cet index :

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Exemple : retrouver l’activité des fichiers dans `/tmp` sans parcourir toutes les lignes :

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="investigations-à-signal-élevé"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Investigations à fort potentiel

- **Détournement du PATH / faux sudo** : recherchez les écritures et les opérations `chmod`/`rename` sous `~/.local/bin/`, puis mettez-les en corrélation avec les appels `execve` ultérieurs portant sur des noms évoquant des commandes privilégiées, comme `sudo`.
- **TOCTOU sur les fichiers temporaires** : suivez le même chemin `/tmp/...` dans les appels `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` et `execve` afin de repérer les intervalles entre vérification et utilisation.
- **Cause première d’un plantage** : mettez en corrélation le `mmap` d’un fichier avec les écritures ou la troncature du même inode/chemin par un autre processus, puis examinez la séquence des signaux et de la fin du processus à la recherche de `SIGBUS`.
- **Récupération des destinations réseau** : filtrez `connect`, `sendto`, `sendmsg`, `recvfrom` et les arguments liés aux sockets pour extraire les adresses IP et les ports des pairs.

### <span class="translation-source-anchor" id="analyse-de-traces-assistée-par-llm"></span><span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analyse des traces assistée par un LLM

Si vous souhaitez l’aide d’un LLM, donnez-lui accès à une connexion SQLite **en lecture seule** et fournissez-lui le schéma complet. Laissez-le exécuter directement des requêtes SQL plutôt que de masquer la base de données derrière des fonctions auxiliaires limitées. Cette approche fonctionne généralement mieux pour les jointures, les corrélations temporelles et les recherches FTS.

Règles pratiques :

- Gardez la base de données en lecture seule, par exemple avec `sqlite3 'file:trace.db?mode=ro'`.
- Donnez au modèle des exemples de requêtes `JOIN` et `FTS5 MATCH` valides.
- Ne collez **pas** de journaux `strace` bruts de plusieurs Go dans le prompt.
- Posez des questions ciblées, comme :
  - « Liste les fichiers persistants écrits par ce programme. »
  - « A-t-il créé ou remplacé des exécutables dans des répertoires du PATH contrôlés par l’utilisateur ? »
  - « Explique pourquoi cette trace se termine par SIGBUS. »

## <span class="translation-source-anchor" id="inspecter-les-emplacements-de-démarrage-automatique"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Examiner les emplacements de démarrage automatique

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tâches planifiées

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="chasse--abus-de-cronanacron-via-0anacron-et-stubs-suspects"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Recherche : abus de Cron/Anacron via 0anacron et stubs suspects
Les attaquants modifient souvent le stub 0anacron présent dans chaque répertoire /etc/cron.*/ afin d’assurer une exécution périodique.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-rollback-du-hardening-ssh-et-shells-backdoor"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Recherche : annulation du durcissement SSH et shells de porte dérobée
Les modifications de sshd_config et des shells des comptes système sont courantes après une exploitation pour conserver l’accès.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="chasse--marqueurs-de-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Recherche : marqueurs de C2 dans le cloud (Dropbox/Cloudflare Tunnel)
- Les beacons de l’API Dropbox utilisent généralement api.dropboxapi.com ou content.dropboxapi.com via HTTPS, avec des jetons Authorization: Bearer.
  - Recherchez dans les journaux proxy, Zeek et NetFlow les connexions sortantes inattendues de serveurs vers Dropbox.
- Cloudflare Tunnel (`cloudflared`) fournit un C2 de secours via le port 443 sortant.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### Services

Emplacements où un malware pourrait être installé en tant que service :

- **/etc/inittab** : Appelle des scripts d’initialisation comme rc.sysinit, qui renvoient ensuite vers des scripts de démarrage.
- **/etc/rc.d/** et **/etc/rc.boot/** : Contiennent des scripts de démarrage des services, le second répertoire se trouvant dans les anciennes versions de Linux.
- **/etc/init.d/** : Utilisé dans certaines versions de Linux, comme Debian, pour stocker les scripts de démarrage.
- Les services peuvent également être activés via **/etc/inetd.conf** ou **/etc/xinetd/**, selon la variante de Linux.
- **/etc/systemd/system** : Répertoire contenant des scripts destinés au gestionnaire du système et des services.
- **/etc/systemd/system/multi-user.target.wants/** : Contient des liens vers les services qui doivent être démarrés au niveau d’exécution multi-utilisateur.
- **/usr/local/etc/rc.d/** : Pour les services personnalisés ou tiers.
- **\~/.config/autostart/** : Pour les applications propres à un utilisateur qui démarrent automatiquement ; ce répertoire peut servir de cachette aux malwares ciblant cet utilisateur.
- **/lib/systemd/system/** : Fichiers d’unités par défaut à l’échelle du système, fournis par les paquets installés.

#### <span class="translation-source-anchor" id="recherche--systemd-timers-et-unités-transitoires"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Recherche : timers systemd et unités transitoires

La persistance via systemd ne se limite pas aux fichiers `.service`. Examinez les unités `.timer`, les unités au niveau utilisateur et les **unités transitoires** créées à l’exécution.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Les unités transitoires sont faciles à manquer, car `/run/systemd/transient/` est **non persistant**. Si vous collectez une image du système en cours d’exécution, récupérez ce répertoire avant l’arrêt.

### <span class="translation-source-anchor" id="kernel-modules"></span>Modules du noyau

Les modules du noyau Linux, souvent utilisés par les logiciels malveillants comme composants de rootkits, sont chargés au démarrage du système. Les répertoires et fichiers essentiels à ces modules comprennent :

- **/lib/modules/$(uname -r)** : contient les modules correspondant à la version du noyau en cours d’exécution.
- **/etc/modprobe.d** : contient les fichiers de configuration qui contrôlent le chargement des modules.
- **/etc/modprobe** et **/etc/modprobe.conf** : fichiers de paramètres globaux des modules.

### <span class="translation-source-anchor" id="autres-emplacements-dautostart"></span><span class="translation-source-anchor" id="other-autostart-locations"></span>Autres emplacements de démarrage automatique

Linux utilise divers fichiers pour exécuter automatiquement des programmes lors de la connexion d’un utilisateur, fichiers qui peuvent héberger des logiciels malveillants :

- **/etc/profile.d/**\*, **/etc/profile** et **/etc/bash.bashrc** : exécutés lors de la connexion de tout utilisateur.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** et **\~/.config/autostart** : fichiers propres à chaque utilisateur, exécutés lors de sa connexion.
- **/etc/rc.local** : s’exécute après le démarrage de tous les services système, marquant la fin de la transition vers un environnement multiutilisateur.

## <span class="translation-source-anchor" id="examine-logs"></span>Examiner les journaux

Les systèmes Linux consignent les activités des utilisateurs et les événements système dans divers fichiers journaux. Ces journaux sont essentiels pour identifier les accès non autorisés, les infections par des logiciels malveillants et d’autres incidents de sécurité.<sup>[[2]](#references)</sup> Les principaux fichiers journaux comprennent :

- **/var/log/syslog** (Debian) ou **/var/log/messages** (RedHat) : consignent les messages et les activités à l’échelle du système.
- **/var/log/auth.log** (Debian) ou **/var/log/secure** (RedHat) : consignent les tentatives d’authentification ainsi que les connexions réussies et échouées.
  - Utilisez `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` pour filtrer les événements d’authentification pertinents.
- **/var/log/boot.log** : contient les messages de démarrage du système.
- **/var/log/maillog** ou **/var/log/mail.log** : consignent les activités du serveur de messagerie, ce qui permet de suivre les services liés au courrier électronique.
- **/var/log/kern.log** : stocke les messages du noyau, notamment les erreurs et les avertissements.
- **/var/log/dmesg** : contient les messages des pilotes de périphériques.
- **/var/log/faillog** : consigne les tentatives de connexion échouées, ce qui facilite les enquêtes sur les atteintes à la sécurité.
- **/var/log/cron** : consigne les exécutions des tâches cron.
- **/var/log/daemon.log** : suit les activités des services en arrière-plan.
- **/var/log/btmp** : documente les tentatives de connexion échouées.
- **/var/log/httpd/** : contient les journaux d’erreurs et d’accès d’Apache HTTPD.
- **/var/log/mysqld.log** ou **/var/log/mysql.log** : consignent les activités de la base de données MySQL.
- **/var/log/xferlog** : consigne les transferts de fichiers FTP.
- **/var/log/** : vérifiez toujours si des journaux inattendus s’y trouvent.

> [!TIP]
> Les journaux système et les sous-systèmes d’audit Linux peuvent être désactivés ou supprimés lors d’une intrusion ou d’un incident impliquant un logiciel malveillant. Comme les journaux des systèmes Linux contiennent généralement certaines des informations les plus utiles sur les activités malveillantes, les intrus les suppriment régulièrement. Par conséquent, lorsque vous examinez les fichiers journaux disponibles, il est important de rechercher des lacunes ou des entrées dans le désordre qui pourraient indiquer une suppression ou une altération.

### <span class="translation-source-anchor" id="journald-triage-journalctl"></span>Triage de journald (`journalctl`)

Sur les hôtes Linux modernes, le **journal systemd** est généralement la source la plus précieuse pour **l’exécution des services**, **les événements d’authentification**, **les opérations sur les paquets** et **les messages du noyau et de l’espace utilisateur**. Lors d’une intervention sur un système en cours d’exécution, essayez de préserver à la fois le journal **persistant** (`/var/log/journal/`) et le journal **d’exécution** (`/run/log/journal/`), car les activités éphémères d’un attaquant peuvent n’exister que dans ce dernier.<sup>[[5]](#references)</sup>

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

Les champs du journal utiles au triage comprennent `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` et `MESSAGE`. Si journald a été configuré sans stockage persistant, attendez-vous à ne trouver que des données récentes sous `/run/log/journal/`.

### <span class="translation-source-anchor" id="triage-de-laudit-framework-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Triage du système d’audit (`auditd`)

Si `auditd` est activé, utilisez-le en priorité chaque fois que vous avez besoin d’une **attribution aux processus** pour des modifications de fichiers, l’exécution de commandes, des activités de connexion ou l’installation de paquets.<sup>[[6]](#references)</sup>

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

Lorsque des règles ont été déployées avec des clés, appuyez-vous sur celles-ci plutôt que de rechercher dans les journaux bruts avec grep :

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Linux conserve un historique des commandes pour chaque utilisateur**, stocké dans :

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

De plus, la commande `last -Faiwx` fournit la liste des connexions des utilisateurs. Vérifiez si elle contient des connexions inconnues ou inattendues.

Vérifiez les fichiers susceptibles d’accorder des privilèges supplémentaires :

- Examinez `/etc/sudoers` pour repérer les privilèges inattendus qui auraient pu être accordés à des utilisateurs.
- Examinez `/etc/sudoers.d/` pour repérer les privilèges inattendus qui auraient pu être accordés à des utilisateurs.
- Examinez `/etc/groups` pour repérer toute appartenance à un groupe ou permission inhabituelle.
- Examinez `/etc/passwd` pour repérer toute appartenance à un groupe ou permission inhabituelle.

Certaines applications génèrent également leurs propres journaux :

- **SSH** : Examinez _\~/.ssh/authorized_keys_ et _\~/.ssh/known_hosts_ pour repérer des connexions distantes non autorisées.
- **Gnome Desktop** : Consultez _\~/.recently-used.xbel_ pour trouver les fichiers récemment ouverts au moyen des applications Gnome.
- **Firefox/Chrome** : Vérifiez l’historique du navigateur et les téléchargements dans _\~/.mozilla/firefox_ ou _\~/.config/google-chrome_ pour repérer des activités suspectes.
- **VIM** : Examinez _\~/.viminfo_ pour obtenir des détails sur son utilisation, comme les chemins des fichiers ouverts et l’historique des recherches.
- **Open Office** : Vérifiez les documents récemment ouverts, qui pourraient révéler des fichiers compromis.
- **FTP/SFTP** : Examinez les journaux dans _\~/.ftp_history_ ou _\~/.sftp_history_ pour repérer des transferts de fichiers potentiellement non autorisés.
- **MySQL** : Examinez _\~/.mysql_history_ pour trouver les requêtes MySQL exécutées, susceptibles de révéler des activités non autorisées sur la base de données.
- **Less** : Analysez _\~/.lesshst_ pour consulter l’historique d’utilisation, notamment les fichiers affichés et les commandes exécutées.
- **Git** : Examinez _\~/.gitconfig_ et les fichiers _.git/logs_ des projets pour repérer les modifications apportées aux dépôts.

### <span class="translation-source-anchor" id="usb-logs"></span>Journaux USB

[**usbrip**](https://github.com/snovvcrash/usbrip) est un petit logiciel écrit entièrement en Python 3 qui analyse les fichiers journaux de Linux (`/var/log/syslog*` ou `/var/log/messages*`, selon la distribution) pour construire des tableaux retraçant l’historique des événements USB.

Il est intéressant de **connaître tous les périphériques USB qui ont été utilisés**. Une liste des périphériques USB autorisés sera encore plus utile pour détecter les « événements constituant une infraction » (l’utilisation de périphériques USB absents de cette liste).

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

Plus d’exemples et d’informations dans le dépôt GitHub : [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="examiner-les-comptes-utilisateur-et-les-activités-de-connexion"></span><span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Examiner les comptes utilisateurs et les activités de connexion

Examinez les fichiers _**/etc/passwd**_ et _**/etc/shadow**_, ainsi que les **journaux de sécurité**, à la recherche de noms inhabituels ou de comptes créés ou utilisés peu avant ou après des événements non autorisés connus. Vérifiez également les éventuelles attaques par force brute contre sudo.\
De plus, examinez des fichiers comme _**/etc/sudoers**_ et _**/etc/groups**_ pour repérer les privilèges inattendus accordés aux utilisateurs.\
Enfin, recherchez les comptes **sans mot de passe** ou dotés de mots de passe **faciles à deviner**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Examiner le système de fichiers

### <span class="translation-source-anchor" id="analyser-les-structures-du-système-de-fichiers-lors-dune-investigation-de-malware"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analyser les structures du système de fichiers lors d’une enquête sur un malware

Lors d’une enquête sur un incident impliquant un malware, la structure du système de fichiers constitue une source d’informations essentielle : elle révèle à la fois la chronologie des événements et le contenu du malware. Toutefois, les auteurs de malwares développent des techniques pour entraver cette analyse, notamment en modifiant les horodatages des fichiers ou en évitant d’utiliser le système de fichiers pour stocker des données.<sup>[[1]](#references)</sup>

Pour contrer ces méthodes anti-forensiques, il est essentiel de :

- **Effectuer une analyse chronologique approfondie** à l’aide d’outils comme **Autopsy** pour visualiser la chronologie des événements, ou `mactime` de **Sleuth Kit** pour obtenir des données chronologiques détaillées.
- **Rechercher les scripts inattendus** dans le $PATH du système, notamment les scripts shell ou PHP susceptibles d’être utilisés par des attaquants.
- **Examiner `/dev` à la recherche de fichiers atypiques** : ce répertoire contient traditionnellement des fichiers spéciaux, mais peut aussi héberger des fichiers liés à un malware.
- **Rechercher les fichiers ou répertoires cachés** portant des noms comme « .. » suivi d’une espace (« .. » avec espace final) ou « ..^G » (deux points suivis d’un contrôle-G), qui pourraient dissimuler du contenu malveillant.
- **Identifier les fichiers setuid appartenant à root** à l’aide de la commande : `find / -user root -perm -04000 -print` Cette commande repère les fichiers dotés de permissions élevées, dont des attaquants pourraient abuser.
- **Examiner les horodatages de suppression** dans les tables d’inodes pour repérer les suppressions massives de fichiers, qui peuvent indiquer la présence de rootkits ou de chevaux de Troie.
- **Inspecter les inodes consécutifs** à proximité d’un fichier malveillant identifié, car d’autres fichiers malveillants peuvent avoir été placés avec lui.
- **Vérifier les répertoires courants de binaires** (_/bin_, _/sbin_) à la recherche de fichiers récemment modifiés, qui pourraient avoir été altérés par un malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Notez qu’un **attaquant** peut **modifier** l’**heure** pour faire **paraître les fichiers** **légitimes**, mais qu’il **ne peut pas** modifier l’**inode**. Si vous constatez qu’un **fichier** indique avoir été créé et modifié au **même moment** que les autres fichiers du même dossier, mais que son **inode** est **anormalement plus grand**, alors les **horodatages de ce fichier ont été modifiés**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triage rapide axé sur les inodes

Si vous soupçonnez des techniques anti-forensiques, effectuez rapidement ces vérifications axées sur les inodes :

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Lorsqu’un inode suspect se trouve sur une image ou un périphérique doté d’un système de fichiers EXT, inspectez directement ses métadonnées :

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Champs utiles :
- **Links** : si la valeur est `0`, aucune entrée de répertoire ne référence actuellement l’inode.
- **dtime** : horodatage de suppression défini lorsque l’inode a été dissocié.
- **ctime/mtime** : aident à corréler les modifications des métadonnées et du contenu avec la chronologie de l’incident.

### <span class="translation-source-anchor" id="capabilities-xattrs-et-userland-rootkits-basés-sur-preload"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capacités, attributs étendus et rootkits en espace utilisateur fondés sur le préchargement

Sur les systèmes Linux modernes, les mécanismes de persistance évitent souvent les binaires `setuid` évidents et exploitent plutôt les **capacités de fichier**, les **attributs étendus** et le chargeur dynamique.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Portez une attention particulière aux bibliothèques référencées depuis des chemins **accessibles en écriture** tels que `/tmp`, `/dev/shm`, `/var/tmp`, ou des emplacements inhabituels sous `/usr/local/lib`. Vérifiez également les binaires dotés de capacités qui ne sont pas gérés par les paquets habituels et recoupez-les avec les résultats de vérification des paquets (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Comparer les fichiers de différentes versions du système de fichiers

### <span class="translation-source-anchor" id="résumé-de-la-comparaison-des-versions-du-filesystem"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Résumé de la comparaison des versions du système de fichiers

Pour comparer les versions du système de fichiers et repérer les modifications, nous utilisons des commandes `git diff` simplifiées :<sup>[[3]](#references)</sup>

- **Pour trouver les nouveaux fichiers**, comparez deux répertoires :

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Pour le contenu modifié**, répertoriez les modifications en ignorant certaines lignes :

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Pour détecter les fichiers supprimés** :

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- Les **options de filtrage** (`--diff-filter`) permettent de limiter les résultats à certains types de modifications, comme les fichiers ajoutés (`A`), supprimés (`D`) ou modifiés (`M`).
  - `A` : Fichiers ajoutés
  - `C` : Fichiers copiés
  - `D` : Fichiers supprimés
  - `M` : Fichiers modifiés
  - `R` : Fichiers renommés
  - `T` : Changements de type (par exemple, de fichier à lien symbolique)
  - `U` : Fichiers non fusionnés
  - `X` : Fichiers inconnus
  - `B` : Fichiers endommagés

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide pratique d’analyse forensique des malwares pour les systèmes Linux : guides pratiques d’analyse forensique numérique – chapitre 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Les journaux Linux expliqués](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Documentation de git diff – option --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Correctifs pour assurer la persistance : comment le malware Linux DripDropper se propage dans le cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Analyse forensique des journaux Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Audit du système](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Dites bonjour à Pike !](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Extension SQLite FTS5](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
