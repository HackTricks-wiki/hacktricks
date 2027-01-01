# <span class="translation-source-anchor" id="linux-forensics"></span>Analyse forensique Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Choisir selon les preuves ou la tâche

| Preuve ou tâche | Commencer ici |
| --- | --- |
| Hôte Linux en cours d’exécution | [Collecte initiale d’informations](#initial-information-gathering) |
| Programmes ou maps BPF inattendus | [Télémétrie eBPF et recherche de rootkits](#ebpf-telemetry-and-rootkit-hunting) |
| Fichiers journaux système ou d’authentification | [Analyse des journaux Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Journaux systemd, actifs ou copiés | [Conservation des journaux et inspection hors ligne](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Enregistrements d’audit | [Attribution auditd et recherches par clé](linux-log-analysis.md#audit-framework-triage-auditd) |
| Trace des appels système d’un processus | [Trieuse de strace, SQLite et FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Image disque | [Pré-analyse d’une image disque](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Collecte initiale d’informations

### <span class="translation-source-anchor" id="basic-information"></span>Informations de base

Tout d’abord, il est recommandé de disposer d’une clé **USB** contenant de **bons binaires et bibliothèques connus** (vous pouvez simplement récupérer Ubuntu et copier les dossiers _/bin_, _/sbin_, _/lib,_ et _/lib64_), puis de monter la clé USB, et de modifier les variables d’environnement pour utiliser ces binaires :

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Une fois le système configuré pour utiliser des binaires fiables et connus, vous pouvez commencer à **extraire quelques informations de base** :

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

Lors de la collecte des informations de base, vous devriez rechercher des éléments inhabituels tels que :

- **Les processus root** ont généralement un PID faible ; si vous trouvez un processus root avec un PID élevé, vous pouvez vous en méfier
- Vérifiez les **connexions enregistrées** des utilisateurs sans shell dans `/etc/passwd`
- Vérifiez la présence de **hachages de mots de passe** dans `/etc/shadow` pour les utilisateurs sans shell

### <span class="translation-source-anchor" id="memory-dump"></span>Vidage de la mémoire

Pour obtenir le contenu de la mémoire du système en cours d’exécution, il est recommandé d’utiliser [**LiME**](https://github.com/504ensicsLabs/LiME).\
Pour le **compiler** , vous devez utiliser le **même noyau** que celui de la machine victime.

> [!TIP]
> N’oubliez pas que vous **ne pouvez pas installer LiME ni quoi que ce soit d’autre** sur la machine victime, car cela entraînerait plusieurs modifications.

Ainsi, si vous disposez d’une version identique d’Ubuntu, vous pouvez utiliser `apt-get install lime-forensics-dkms`\
Dans les autres cas, vous devez télécharger [**LiME**](https://github.com/504ensicsLabs/LiME) depuis GitHub et le compiler avec les en-têtes du noyau appropriés. Pour **obtenir les en-têtes exacts du noyau** de la machine victime, il vous suffit de **copier le répertoire** `/lib/modules/<kernel version>` sur votre machine, puis de **compiler** LiME en les utilisant :

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

LiME prend en charge 3 **formats** :

- Brut (tous les segments concaténés)
- Avec remplissage (comme le format brut, mais avec des zéros dans les bits de droite)
- Lime (format recommandé avec métadonnées

LiME peut également **envoyer le vidage via le réseau** au lieu de l’enregistrer sur le système, en utilisant par exemple : `path=tcp:4444`

Pour analyser l’image mémoire système acquise, poursuivez avec [les symboles et profils OS de Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Image disque

#### <span class="translation-source-anchor" id="shutting-down"></span>Arrêt

Tout d’abord, vous devrez **arrêter le système**. Ce n’est pas toujours possible, car il peut parfois s’agir d’un serveur de production que l’entreprise ne peut pas se permettre d’arrêter.\
Il existe **2 façons** d’arrêter le système : un **arrêt normal** et un **arrêt par « débranchement »**. La première permet aux **processus de se terminer normalement** et au **système de fichiers** d’être **synchronisé**, mais elle permet également à un éventuel **logiciel malveillant** de **détruire des preuves**. La méthode du « débranchement » peut entraîner une **perte de certaines informations** (peu d’informations seront perdues, puisque nous avons déjà effectué une image de la mémoire) et le **logiciel malveillant n’aura aucune possibilité** d’intervenir. Par conséquent, si vous **soupçonnez** la présence d’un **logiciel malveillant**, exécutez simplement la **`sync`** **commande** sur le système et débranchez-le.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Créer une image du disque

Il est important de noter qu’**avant de connecter votre ordinateur à quoi que ce soit en lien avec l’affaire**, vous devez vous assurer qu’il sera **monté en lecture seule** afin d’éviter toute modification des informations.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Pré-analyse de l’image disque

Créer une image disque sans ajouter de données.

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

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Rechercher les logiciels malveillants connus

### <span class="translation-source-anchor" id="modified-system-files"></span>Fichiers système modifiés

Linux propose des outils pour vérifier l’intégrité des composants système, ce qui est essentiel pour repérer les fichiers potentiellement problématiques.<sup>[[1]](#references)</sup>

- **Systèmes basés sur RedHat** : utilisez `rpm -Va` pour effectuer une vérification complète.
- **Systèmes basés sur Debian** : utilisez `dpkg --verify` pour une vérification initiale, puis `debsums | grep -v "OK$"` (après avoir installé `debsums` avec `apt-get install debsums`) afin de détecter les problèmes éventuels.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Télémétrie eBPF et recherche de rootkits

Les recherches sur les rootkits ont mis en évidence des implants basés sur eBPF, comme TripleCross, ainsi que des portes dérobées basées sur BPF, comme certaines variantes de BPFDoor. Considérez les programmes, les points d’attache ou les cartes BPF inattendus comme des pistes d’enquête plutôt que comme des preuves de compromission.<sup>[[8]](#references)[[9]](#references)</sup> Établissez une référence pour les systèmes autorisés avec `bpftool` ou `eBPFmon` : `bpftool` peut répertorier les programmes et les cartes, vider les instructions des programmes et interroger les fonctionnalités prises en charge, tandis qu’eBPFmon présente ces informations dans une interface TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Comparez la sortie de `bpftool` aux attachements NIC/cgroup attendus ; un programme `xdp` ou `kprobe` soudainement détenu par un PID non approuvé constitue une piste d’enquête, et non une preuve concluante de l’injection d’une charge utile.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Détecteurs de logiciels malveillants et de rootkits

Consultez la page suivante pour découvrir des outils utiles à la détection des logiciels malveillants :


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Rechercher les programmes installés

Pour rechercher efficacement les programmes installés sur les systèmes Debian et RedHat, pensez à exploiter les journaux et les bases de données système, en complément de vérifications manuelles dans les répertoires courants.<sup>[[1]](#references)</sup>

- Pour Debian, consultez _**`/var/lib/dpkg/status`**_ et _**`/var/log/dpkg.log`**_ pour obtenir des détails sur les installations de paquets et utilisez `grep` pour filtrer les informations recherchées.
- Les utilisateurs de RedHat peuvent interroger la base de données RPM avec `rpm -qa --root=/mntpath/var/lib/rpm` pour répertorier les paquets installés.

Pour repérer les logiciels installés manuellement ou en dehors de ces gestionnaires de paquets, examinez des répertoires tels que _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ et _**`/sbin`**_. Combinez les listes de répertoires aux commandes propres au système pour repérer les exécutables qui ne sont associés à aucun paquet connu et ainsi étendre votre recherche à tous les programmes installés.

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

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Récupérer les binaires exécutés supprimés

Imaginez un processus lancé depuis /tmp/exec, puis supprimé. Il est possible de l’extraire

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Triage des traces d’appels système avec SQLite et FTS5

Lorsqu’un processus est toujours en cours d’exécution ou peut être relancé dans un environnement de laboratoire, **`strace`** peut fournir rapidement une trace comportementale sans nécessiter de modules du noyau ni de télémétrie EDR complète. Pour les traces volumineuses, évitez de lire directement le journal brut ou de le coller dans un LLM : stockez-le dans une base de données **SQLite** et ne recherchez que le sous-ensemble minimal dont vous avez besoin.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> L’attachement de `strace` modifie le minutage du processus et peut influer sur les conditions de concurrence ou d’autres bogues fragiles. Dans la mesure du possible, préférez reproduire le problème sur une copie ou dans un environnement de laboratoire.

### Capture

Pour un nouveau processus :

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Pour un processus en cours :

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Options utiles :

- `-ff` : suivre les forks et les threads, et conserver des sorties par processus
- `-ttt` : horodatages Unix pour faciliter la corrélation chronologique
- `-yy` : résoudre les descripteurs de fichiers en chemins d’accès ou sockets sous-jacents, lorsque c’est possible
- `-s 4096` : éviter la troncature des longs chemins et des arguments de tampon

### <span class="translation-source-anchor" id="normalize"></span>Normalisation

Un schéma pratique consiste à créer une ligne par appel système et une ligne par argument :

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

Cela évite d’essayer d’aplatir des lignes d’appels système hétérogènes en une seule table très large et rend les jointures prévisibles pendant le triage.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Indexer les arguments contenant beaucoup de texte avec FTS5

La recherche naïve de chemins avec `LIKE "%...%"` devient très lente sur les traces volumineuses. Créez un index FTS5 pour le texte des arguments, puis effectuez plutôt la recherche dans cet index :

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Exemple : retrouver l’activité des fichiers sous `/tmp` sans parcourir chaque ligne :

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Investigations à fort signal

- **Détournement de PATH / faux sudo** : recherchez les écritures et les activités `chmod`/`rename` sous `~/.local/bin/`, puis établissez une corrélation avec les appels ultérieurs à `execve` portant sur des noms évoquant des privilèges, comme `sudo`.
- **TOCTOU sur des fichiers temporaires** : suivez le même chemin `/tmp/...` à travers `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` et `execve` pour repérer les écarts entre vérification et utilisation.
- **Cause première d’un plantage** : mettez en corrélation un `mmap` de fichier avec des écritures ou une troncature du même inode ou chemin par un autre processus, puis examinez la séquence des signaux et de fin de processus pour repérer `SIGBUS`.
- **Récupération des destinations réseau** : filtrez `connect`, `sendto`, `sendmsg`, `recvfrom` et les arguments liés aux sockets pour extraire les adresses IP et les ports des pairs.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Analyse de traces assistée par LLM

Si vous souhaitez qu’un LLM vous aide, exposez-lui un handle SQLite **en lecture seule** et fournissez-lui le schéma complet. Laissez-le exécuter des requêtes SQL brutes plutôt que de masquer la base de données derrière des fonctions auxiliaires restreintes. Cette approche fonctionne généralement mieux pour les jointures, les corrélations temporelles et les recherches FTS.

Règles pratiques :

- Gardez la base de données en lecture seule, par exemple avec `sqlite3 'file:trace.db?mode=ro'`.
- Donnez au modèle des exemples de requêtes `JOIN` et `FTS5 MATCH` valides.
- Ne **collez pas** de journaux `strace` bruts de plusieurs Go dans le prompt.
- Posez des questions précises, par exemple :
  - « Liste les fichiers persistants écrits par ce programme. »
  - « A-t-il créé ou remplacé des exécutables dans des répertoires PATH contrôlés par l’utilisateur ? »
  - « Explique pourquoi cette trace se termine par SIGBUS. »

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Inspecter les emplacements de démarrage automatique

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

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Recherche : abus de Cron/Anacron via 0anacron et des fichiers factices suspects
Les attaquants modifient souvent le fichier factice 0anacron présent dans chaque répertoire /etc/cron.*/ afin de garantir une exécution périodique.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Recherche : retour en arrière du renforcement de SSH et shells dérobés
Les modifications de sshd_config et des shells des comptes système sont courantes après une compromission pour préserver l’accès.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Recherche : marqueurs de C2 cloud (Dropbox/Cloudflare Tunnel)
- Les balises de l’API Dropbox utilisent généralement api.dropboxapi.com ou content.dropboxapi.com sur HTTPS avec des jetons Authorization: Bearer.
  - Recherchez dans les données de proxy/Zeek/NetFlow les sorties Dropbox inattendues provenant de serveurs.
- Cloudflare Tunnel (`cloudflared`) fournit un C2 de secours via des connexions sortantes sur le port 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### Services

Chemins où un logiciel malveillant peut être installé en tant que service :

- **/etc/inittab** : appelle des scripts d’initialisation comme rc.sysinit, qui redirige ensuite vers des scripts de démarrage.
- **/etc/rc.d/** et **/etc/rc.boot/** : contiennent des scripts de démarrage des services, le second répertoire étant présent dans les anciennes versions de Linux.
- **/etc/init.d/** : utilisé dans certaines versions de Linux, comme Debian, pour stocker les scripts de démarrage.
- Les services peuvent également être activés via **/etc/inetd.conf** ou **/etc/xinetd/**, selon la variante de Linux.
- **/etc/systemd/system** : répertoire contenant les scripts du gestionnaire système et de services.
- **/etc/systemd/system/multi-user.target.wants/** : contient des liens vers les services à démarrer dans un niveau d’exécution multiutilisateur.
- **/usr/local/etc/rc.d/** : destiné aux services personnalisés ou tiers.
- **\~/.config/autostart/** : destiné aux applications à démarrage automatique propres à l’utilisateur ; peut servir de cachette à des logiciels malveillants ciblant des utilisateurs.
- **/lib/systemd/system/** : fichiers d’unités par défaut à l’échelle du système, fournis par les paquets installés.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Rechercher : les minuteurs systemd et les unités transitoires

La persistance de systemd ne se limite pas aux fichiers `.service`. Examinez les unités `.timer`, les unités au niveau utilisateur et les **unités transitoires** créées à l’exécution.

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

Les unités transitoires passent facilement inaperçues, car `/run/systemd/transient/` est **non persistant**. Si vous collectez une image à chaud, récupérez-la avant l’arrêt.

### <span class="translation-source-anchor" id="kernel-modules"></span>Modules du noyau

Les modules du noyau Linux, souvent utilisés par les logiciels malveillants comme composants de rootkit, sont chargés au démarrage du système. Les répertoires et fichiers essentiels à ces modules sont les suivants :

- **/lib/modules/$(uname -r)** : contient les modules correspondant à la version du noyau en cours d’exécution.
- **/etc/modprobe.d** : contient les fichiers de configuration qui contrôlent le chargement des modules.
- **/etc/modprobe** et **/etc/modprobe.conf** : fichiers contenant les paramètres globaux des modules.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Autres emplacements de démarrage automatique

Linux utilise divers fichiers pour exécuter automatiquement des programmes à la connexion de l’utilisateur, qui peuvent potentiellement héberger des logiciels malveillants :

- **/etc/profile.d/**\*, **/etc/profile** et **/etc/bash.bashrc** : exécutés à la connexion de tout utilisateur.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** et **\~/.config/autostart** : fichiers propres à l’utilisateur, exécutés lors de sa connexion.
- **/etc/rc.local** : s’exécute après le démarrage de tous les services système et marque la fin du passage à un environnement multiutilisateur.

## <span class="translation-source-anchor" id="examine-logs"></span>Examiner les journaux

Pour les journaux système et d’authentification, journald, auditd, l’historique des commandes et des applications, ainsi que l’historique des événements USB, consultez [l’analyse des journaux Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Examiner les comptes utilisateur et les activités de connexion

Examinez _**/etc/passwd**_, _**/etc/shadow**_ et les **journaux de sécurité** afin de repérer les noms inhabituels ou les comptes créés et/ou utilisés à peu près au moment d’événements non autorisés connus. Vérifiez également la présence d’éventuelles attaques par force brute contre sudo.\
Examinez aussi des fichiers comme _**/etc/sudoers**_ et _**/etc/groups**_ pour repérer les privilèges inattendus accordés à des utilisateurs.\
Enfin, recherchez les comptes sans **mot de passe** ou dotés de mots de passe **faciles à deviner** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Examen du système de fichiers

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Analyse des structures du système de fichiers dans le cadre d’une investigation sur les logiciels malveillants

Lors de l’investigation d’incidents impliquant des logiciels malveillants, la structure du système de fichiers constitue une source d’informations cruciale, qui révèle à la fois la séquence des événements et le contenu du logiciel malveillant. Cependant, les auteurs de logiciels malveillants développent des techniques pour entraver cette analyse, par exemple en modifiant les horodatages des fichiers ou en évitant le système de fichiers pour stocker des données.<sup>[[1]](#references)</sup>

Pour contrer ces méthodes d’anti-investigation numérique, il est essentiel de :

- **Effectuer une analyse approfondie de la chronologie** à l’aide d’outils comme **Autopsy** pour visualiser les chronologies des événements, ou **mactime** de `mactime` pour obtenir des données chronologiques détaillées.
- **Rechercher les scripts inattendus** dans le $PATH du système, qui peuvent inclure des scripts shell ou PHP utilisés par des pirates.
- **Examiner `/dev` à la recherche de fichiers inhabituels**, car ce répertoire contient généralement des fichiers spéciaux, mais peut aussi héberger des fichiers liés à des logiciels malveillants.
- **Rechercher les fichiers ou répertoires cachés** portant des noms comme « .. » (deux points suivis d’une espace) ou « ..^G » (deux points suivis du caractère de contrôle G), qui pourraient dissimuler du contenu malveillant.
- **Identifier les fichiers setuid appartenant à root** à l’aide de la commande : `find / -user root -perm -04000 -print` Cette commande trouve les fichiers dotés de privilèges élevés, qui pourraient être exploités par des pirates.
- **Examiner les horodatages de suppression** dans les tables d’inodes pour repérer les suppressions massives de fichiers, susceptibles d’indiquer la présence de rootkits ou de chevaux de Troie.
- **Inspecter les inodes consécutifs** à la recherche de fichiers malveillants à proximité après en avoir identifié un, car ils ont peut-être été placés ensemble.
- **Vérifier les répertoires binaires courants** (_/bin_, _/sbin_) à la recherche de fichiers récemment modifiés, car ceux-ci pourraient avoir été altérés par un logiciel malveillant.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Notez qu’un **pirate** peut **modifier** l’**heure** pour faire **paraître les fichiers** **légitimes**, mais il ne **peut pas** modifier l’**inode**. Si vous constatez qu’un **fichier** semble avoir été créé et modifié au **même moment** que les autres fichiers du même dossier, mais que son **inode** est **anormalement élevé**, alors les **horodatages de ce fichier ont été modifiés**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Triage rapide axé sur les inodes

Si vous soupçonnez des techniques d’anti-investigation numérique, effectuez rapidement les vérifications suivantes, axées sur les inodes :

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Lorsqu’un inode suspect se trouve sur une image ou un périphérique de système de fichiers EXT, examinez directement les métadonnées de l’inode :

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Champs utiles :
- **Liens** : si la valeur est `0`, aucune entrée de répertoire ne référence actuellement l’inode.
- **dtime** : horodatage de suppression défini lorsque l’inode a été dissocié.
- **ctime/mtime** : aide à mettre en corrélation les modifications des métadonnées et du contenu avec la chronologie de l’incident.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capacités, attributs étendus et rootkits en espace utilisateur basés sur le préchargement

Les mécanismes de persistance modernes sous Linux évitent souvent les binaires `setuid` évidents et exploitent plutôt les **capacités de fichiers**, les **attributs étendus** et le chargeur dynamique.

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

Portez une attention particulière aux bibliothèques référencées depuis des chemins **inscriptibles** , tels que `/tmp`, `/dev/shm`, `/var/tmp` ou des emplacements inhabituels sous `/usr/local/lib`. Vérifiez également la présence de binaires dotés de capacités en dehors des paquets habituels et comparez-les aux résultats de la vérification des paquets (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Comparer des versions différentes du système de fichiers

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Résumé de la comparaison des versions du système de fichiers

Pour comparer des versions du système de fichiers et repérer les modifications, nous utilisons des commandes `git diff` simplifiées :<sup>[[2]](#references)</sup>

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

- Les **options de filtrage** (`--diff-filter`) permettent de cibler certaines modifications, comme les fichiers ajoutés (`A`), supprimés (`D`) ou modifiés (`M`).
  - `A` : fichiers ajoutés
  - `C` : fichiers copiés
  - `D` : fichiers supprimés
  - `M` : fichiers modifiés
  - `R` : fichiers renommés
  - `T` : changements de type (par ex., fichier vers lien symbolique)
  - `U` : fichiers non fusionnés
  - `X` : fichiers inconnus
  - `B` : fichiers endommagés

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide pratique de l’expertise en malveillance pour les systèmes Linux : Guides pratiques de criminalistique numérique – Chapitre 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Des correctifs pour assurer la persistance : comment le logiciel malveillant Linux DripDropper circule dans le cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Dites bonjour à Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Extension SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon : un nouvel outil pour explorer et interagir avec les applications eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs : BPFdoor dans les réseaux de télécommunications](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Documentation BPF — Documentation du noyau Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
