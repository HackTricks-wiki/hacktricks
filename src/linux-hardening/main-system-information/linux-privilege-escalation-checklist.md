# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Liste de contrôle de l’élévation de privilèges sous Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Liste de contrôle — élévation de privilèges sous Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Meilleur outil pour rechercher des vecteurs d’élévation locale de privilèges sous Linux :** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Informations système](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Obtenir des **informations sur le système d’exploitation**
- [ ] Vérifier le [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) : existe-t-il un **dossier accessible en écriture** ?
- [ ] Vérifier les [**variables d’environnement**](../linux-basics/linux-privilege-escalation/index.html#env-info) : contiennent-elles des informations sensibles ?
- [ ] Rechercher des [**exploits du noyau**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **à l’aide de scripts** (DirtyCow ?)
- [ ] Avant d’exécuter un PoC du noyau, vérifier ses **prérequis réels**, et pas seulement `uname -r` : architecture, options/modules `CONFIG_*` requis, création d’espaces de noms et mesures d’atténuation actives. Par exemple, tester la disponibilité des espaces de noms utilisateur/réseau avec `unshare -Urn true` ; les exploits modernes de netfilter peuvent nécessiter `CONFIG_USER_NS`, les espaces de noms utilisateur sans privilèges et `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Vérifier** si la [**version de sudo** est vulnérable](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** : échec de la vérification de signature](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Examiner les [**mauvaises configurations des modules du noyau et de leur chargement**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations) : `insmod`, `modinfo`, `lsmod`, `dmesg`, application de la vérification des signatures et `modules_disabled`.
- [ ] Vérifier les [**possibilités d’abus de kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks) si le chemin de l’utilitaire peut être modifié ou déclenché.
- [ ] Vérifier les [**chemins /lib/modules accessibles en écriture**](kernel-modules-and-modprobe.md#writable-libmodules-review), y compris les fichiers `.ko*` et les métadonnées `modules.*` accessibles en écriture.
- [ ] Compléter l’énumération du système ([date, statistiques système, informations sur le processeur, imprimantes](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Recenser d’autres mécanismes de défense](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Lecteurs](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Répertorier les lecteurs montés**
- [ ] **Y a-t-il un lecteur non monté ?**
- [ ] **Y a-t-il des identifiants dans fstab ?**

### <span class="translation-source-anchor" id="installed-software"></span>[**Logiciels installés**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Rechercher**[ **des logiciels utiles**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **installés**
- [ ] **Vérifier la présence de** [**logiciels vulnérables**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **installés**
- [ ] Sur Debian/Ubuntu, vérifier si **l’analyse des interpréteurs par needrestart** est installée/activée : `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Les versions vulnérables franchissaient la frontière de privilèges en réutilisant `PYTHONPATH`/`RUBYLIB` contrôlés par l’attaquant, en provoquant une course `/proc/<pid>/exe`, ou en analysant des chemins Perl contrôlés par l’attaquant lorsque APT ou `unattended-upgrades` invoquait needrestart en tant que root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Processus](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Un **logiciel inconnu est-il en cours d’exécution** ?
- [ ] Un logiciel s’exécute-t-il avec **plus de privilèges qu’il ne devrait** ?
- [ ] Rechercher des **exploits visant les processus en cours d’exécution** (en particulier la version utilisée).
- [ ] Pouvez-vous **modifier le binaire** d’un processus en cours d’exécution ?
- [ ] **Surveiller les processus** et vérifier si un processus intéressant s’exécute fréquemment.
- [ ] Pouvez-vous **lire** la **mémoire d’un processus** intéressant (où des mots de passe pourraient être enregistrés) ?

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Tâches planifiées/Cron ?](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Le [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)est-il modifié par un cron, et pouvez-vous y **écrire** ?
- [ ] Y a-t-il un [**caractère générique** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)dans une tâche cron ?
- [ ] Un [**script modifiable** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink)est-il **exécuté** ou se trouve-t-il dans un **dossier modifiable** ?
- [ ] Avez-vous détecté qu’un **script** pourrait être ou est [**exécuté** très **fréquemment**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) ? (toutes les 1, 2 ou 5 minutes)

### [Services](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Un fichier **.service modifiable** ?
- [ ] Un **binaire modifiable** exécuté par un **service** ?
- [ ] Un **programme auxiliaire, fichier de configuration ou fichier d’environnement modifiable référencé par une unité root** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`) ? Inspectez l’unité fusionnée avec `systemctl cat <unit>` et examinez les [abus des fichiers de service/socket](../interesting-files-permissions/write-to-root.md).
- [ ] Un flux de travail privilégié à la demande exécute-t-il un programme auxiliaire dans un répertoire modifiable avec des privilèges inférieurs ? Vérifiez le programme auxiliaire et son répertoire parent pour détecter l’[exécution par root de chemins modifiables par l’utilisateur](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries) ; les programmes auxiliaires de courte durée peuvent n’apparaître que pendant l’exécution du flux de travail.
- [ ] Un **dossier modifiable dans le PATH de systemd** ?
- [ ] Un **fichier drop-in d’unité systemd modifiable** dans `/etc/systemd/system/<unit>.d/*.conf` pouvant remplacer `ExecStart`/`User` ?<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Minuteurs](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Y a-t-il un **minuteur accessible en écriture** ?

### [Sockets](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Y a-t-il un fichier **.socket accessible en écriture** ?
- [ ] Pouvez-vous **communiquer avec un socket** ?
- [ ] Des **sockets HTTP** contenant des informations intéressantes ?
- [ ] Pouvez-vous accéder à une [**API de moteur de conteneurs ou d’agent de nœud**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), telle que `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` ou un point de terminaison kubelet ? Testez l’API HTTP/gRPC brute, même si son interface en ligne de commande habituelle est absente.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Pouvez-vous **communiquer avec un D-Bus** ?

### <span class="translation-source-anchor" id="network"></span>[Réseau](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Énumérez le réseau pour savoir où vous vous trouvez
- [ ] Des **ports ouverts auxquels vous ne pouviez pas accéder auparavant** après avoir obtenu un shell sur la machine ?
- [ ] Pouvez-vous **intercepter le trafic** à l’aide de `tcpdump` ?

### <span class="translation-source-anchor" id="users"></span>[Utilisateurs](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] **Énumération** générique des utilisateurs et des groupes
- [ ] Avez-vous un **UID très élevé** ? La **machine** est-elle **vulnérable** ?
- [ ] Pouvez-vous [**élever vos privilèges grâce à un groupe**](../user-information/interesting-groups-linux-pe/index.html) auquel vous appartenez ?
- [ ] Des données dans le **presse-papiers** ?
- [ ] Politique de mots de passe ?
- [ ] Essayez d’**utiliser** chaque **mot de passe connu** découvert précédemment pour vous connecter avec **chaque** **utilisateur** possible. Essayez également de vous connecter sans mot de passe.

### <span class="translation-source-anchor" id="writable-path"></span>[PATH accessible en écriture](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Si vous disposez de **droits d’écriture sur un dossier du PATH** , vous pourrez peut-être élever vos privilèges

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Commandes SUDO et SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Pouvez-vous exécuter **n’importe quelle commande avec sudo** ? Pouvez-vous l’utiliser pour LIRE, ÉCRIRE ou EXÉCUTER quoi que ce soit en tant que root ? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Si `sudo -l` autorise `sudoedit`, vérifiez la présence d’une **injection d’arguments sudoedit** (CVE-2023-22809) via `SUDO_EDITOR`/`VISUAL`/`EDITOR` pour modifier des fichiers arbitraires sur les versions vulnérables (`sudo -V` < 1.9.12p2). Exemple : `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Existe-t-il un **binaire SUID exploitable** ? ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Les commandes [**sudo** sont-elles **limitées** par le **chemin d’accès** ? pouvez-vous **contourner** les restrictions](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths) ?
- [ ] [**Binaire Sudo/SUID sans chemin indiqué**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path) ?
- [ ] [**Binaire SUID avec chemin spécifié**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path) ? Contournement
- [ ] [**Vulnérabilité LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Absence de bibliothèque .so dans un binaire SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) depuis un dossier accessible en écriture ?
- [ ] [**RPATH/RUNPATH SUID ou chemin de bibliothèque accessible en écriture**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath) ?
- [ ] [**Jetons SUDO disponibles**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens) ? [**Pouvez-vous créer un jeton SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than) ?
- [ ] Pouvez-vous [**lire ou modifier les fichiers sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d) ?
- [ ] Pouvez-vous [**modifier /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration) ?
- [ ] Commande [**DOAS d’OpenBSD**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Capacités](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Un binaire possède-t-il une **capacité inattendue** ?

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Un fichier possède-t-il une **ACL inattendue** ?

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Sessions de shell ouvertes](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **écran**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Générateur de nombres pseudo-aléatoires prévisible d’OpenSSL - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Valeurs de configuration SSH intéressantes**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Fichiers intéressants](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Fichiers de profil** - Lire des données sensibles ? Écrire pour obtenir une élévation de privilèges ?
- [ ] **Fichiers passwd/shadow** - Lire des données sensibles ? Écrire pour obtenir une élévation de privilèges ?
- [ ] **Vérifiez les dossiers généralement intéressants** à la recherche de données sensibles
- [ ] **Fichiers dans des emplacements inhabituels ou dont vous êtes propriétaire,** auxquels vous pourriez accéder ou que vous pourriez modifier : des fichiers exécutables
- [ ] **Modifiés** au cours des dernières minutes
- [ ] **Fichiers de base de données SQLite**
- [ ] **Fichiers cachés**
- [ ] **Scripts/binaires dans le PATH**
- [ ] **Fichiers Web** (mots de passe ?)
- [ ] **Sauvegardes** ?
- [ ] **Fichiers connus contenant des mots de passe** : utilisez **Linpeas** et **LaZagne**
- [ ] **Recherche générique**

### <span class="translation-source-anchor" id="writable-files"></span>[**Fichiers modifiables**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Modifier une bibliothèque Python** pour exécuter des commandes arbitraires ?
- [ ] Pouvez-vous **modifier les fichiers journaux** ? Exploitation **Logtotten**
- [ ] Pouvez-vous **modifier /etc/sysconfig/network-scripts/** ? Exploitation CentOS/Red Hat
- [ ] Pouvez-vous [**écrire dans des fichiers ini, init.d, systemd ou rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d) ?

### <span class="translation-source-anchor" id="other-tricks"></span>[**Autres astuces**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Pouvez-vous [**exploiter NFS pour élever vos privilèges**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation) ?
- [ ] Devez-vous [**sortir d’un shell restreint**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells) ?



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Avis de sécurité sudo : modification arbitraire de fichiers avec sudoedit](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Documentation Oracle Linux : configuration des fichiers drop-in de systemd](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn : exigences et recherche sur l’exploitation de CVE-2024-1086](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Avis de sécurité Qualys : élévations de privilèges dans needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
