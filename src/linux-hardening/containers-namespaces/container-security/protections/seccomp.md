# seccomp

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="vue-densemble"></span><span class="translation-source-anchor" id="overview"></span>Présentation

**seccomp** est le mécanisme qui permet au noyau d’appliquer un filtre aux appels système qu’un processus peut invoquer. Dans les environnements conteneurisés, seccomp est généralement utilisé en mode filtre, afin que le processus ne soit pas simplement déclaré « restreint » de manière vague, mais qu’il soit soumis à une politique concrète concernant les appels système. Cela importe, car de nombreuses évasions de conteneur nécessitent l’accès à des interfaces très spécifiques du noyau. Si le processus ne peut pas invoquer avec succès les appels système concernés, toute une catégorie d’attaques disparaît avant même que les subtilités des espaces de noms ou des capacités n’entrent en jeu.

Le modèle mental clé est simple : les espaces de noms déterminent **ce que le processus peut voir**, les capacités déterminent **quelles actions privilégiées le processus est théoriquement autorisé à tenter**, et seccomp détermine **si le noyau acceptera seulement le point d’entrée de l’appel système correspondant à l’action tentée**. C’est pourquoi seccomp empêche souvent des attaques qui sembleraient autrement possibles en se fondant uniquement sur les capacités.

## <span class="translation-source-anchor" id="security-impact"></span>Impact sur la sécurité

Une grande partie de la surface dangereuse du noyau n’est accessible qu’au moyen d’un ensemble relativement restreint d’appels système. Parmi les exemples qui comptent régulièrement pour le renforcement de la sécurité des conteneurs figurent `mount`, `unshare`, `clone` ou `clone3` avec des indicateurs particuliers, `bpf`, `ptrace`, `keyctl` et `perf_event_open`. Un attaquant qui peut accéder à ces appels système pourrait créer de nouveaux espaces de noms, manipuler des sous-systèmes du noyau ou interagir avec une surface d’attaque dont un conteneur d’application ordinaire n’a aucunement besoin.

C’est pourquoi les profils seccomp par défaut des environnements d’exécution sont si importants. Ils ne constituent pas simplement une « défense supplémentaire ». Dans de nombreux environnements, ils font la différence entre un conteneur capable d’exploiter une vaste partie des fonctionnalités du noyau et un conteneur dont la surface d’appels système se limite davantage aux besoins réels de l’application.

## <span class="translation-source-anchor" id="modes-and-filter-construction"></span>Modes et construction des filtres

Historiquement, seccomp disposait d’un mode strict dans lequel seul un ensemble minuscule d’appels système restait disponible. Toutefois, le mode pertinent pour les environnements d’exécution de conteneurs modernes est le mode filtre de seccomp, souvent appelé **seccomp-bpf**. Dans ce modèle, le noyau évalue un programme de filtrage qui décide si un appel système doit être autorisé, refusé avec un code d’erreur errno, piégé ou consigné, ou s’il faut tuer le processus.<sup>[[1]](#references)</sup> Les environnements d’exécution de conteneurs utilisent ce mécanisme, car il est assez souple pour bloquer de grandes catégories d’appels système dangereux tout en autorisant le fonctionnement normal des applications.

Deux exemples de bas niveau sont utiles, car ils rendent le mécanisme concret plutôt que mystérieux. Le mode strict illustre l’ancien modèle où « seul un ensemble minimal d’appels système subsiste » :

```c
#include <fcntl.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void) {
  int output = open("output.txt", O_WRONLY);
  const char *val = "test";
  prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
  write(output, val, strlen(val) + 1);
  open("output.txt", O_RDONLY);
}
```

Le dernier `open` provoque l’arrêt du processus, car il ne fait pas partie de l’ensemble minimal du mode strict.

Un exemple de filtre libseccomp illustre plus clairement le modèle de politique moderne :

```c
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(exit_group), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(getpid), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(brk), 0);
  seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 2,
    SCMP_A0(SCMP_CMP_EQ, 1),
    SCMP_A2(SCMP_CMP_LE, 512));
  seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EBADF), SCMP_SYS(write), 1,
    SCMP_A0(SCMP_CMP_NE, 1));
  seccomp_load(ctx);
  seccomp_release(ctx);
  printf("pid=%d\n", getpid());
}
```

C’est ce type de politique que la plupart des lecteurs devraient imaginer lorsqu’ils pensent aux profils seccomp d’un environnement d’exécution.

## <span class="translation-source-anchor" id="lab"></span>Travaux pratiques

Voici une méthode simple pour vérifier que seccomp est actif dans un conteneur :

```bash
docker run --rm debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
docker run --rm --security-opt seccomp=unconfined debian:stable-slim sh -c 'grep Seccomp /proc/self/status'
```

Vous pouvez également essayer une opération que les profils par défaut restreignent couramment :

```bash
docker run --rm debian:stable-slim sh -c 'apt-get update >/dev/null 2>&1 && apt-get install -y util-linux >/dev/null 2>&1 && unshare -Ur true'
```

Si le conteneur s’exécute avec un profil seccomp par défaut classique, les opérations de type `unshare` sont souvent bloquées. C’est une démonstration utile, car elle montre que même si l’outil de l’espace utilisateur est présent dans l’image, le chemin du noyau dont il a besoin peut rester indisponible.
Si le conteneur s’exécute avec un profil seccomp par défaut classique, les opérations de type `unshare` sont souvent bloquées, même si l’outil de l’espace utilisateur est présent dans l’image.

Pour examiner plus généralement l’état du processus, exécutez :

```bash
grep -E 'Seccomp|NoNewPrivs' /proc/self/status
```

## <span class="translation-source-anchor" id="utilisation-au-runtime"></span><span class="translation-source-anchor" id="runtime-usage"></span>Utilisation à l’exécution

Docker prend en charge les profils seccomp par défaut et personnalisés, et permet aux administrateurs de les désactiver avec `--security-opt seccomp=unconfined`.<sup>[[2]](#references)</sup> Podman offre une prise en charge similaire et associe souvent seccomp à une exécution sans privilèges, selon une configuration par défaut tout à fait judicieuse. Kubernetes expose seccomp dans la configuration des charges de travail, où `RuntimeDefault` constitue généralement une base raisonnable, tandis que `Unconfined` doit être considéré comme une exception à justifier, et non comme une option pratique à activer.<sup>[[3]](#references)</sup>

Dans les environnements basés sur containerd et CRI-O, le cheminement exact comporte davantage de couches, mais le principe reste le même : le moteur ou l’orchestrateur de niveau supérieur décide du comportement, puis l’environnement d’exécution applique la stratégie seccomp qui en résulte au processus du conteneur. Le résultat dépend toujours de la configuration finale de l’environnement d’exécution transmise au noyau.

### <span class="translation-source-anchor" id="exemple-de-policy-personnalisée"></span><span class="translation-source-anchor" id="custom-policy-example"></span>Exemple de stratégie personnalisée

Docker et les moteurs similaires peuvent charger un profil seccomp personnalisé au format JSON. Voici un exemple minimal qui refuse `chmod` tout en autorisant le reste :

```json
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [
    {
      "name": "chmod",
      "action": "SCMP_ACT_ERRNO"
    }
  ]
}
```

À appliquer avec :

```bash
docker run --rm -it --security-opt seccomp=/path/to/profile.json busybox chmod 400 /etc/hosts
```

La commande échoue avec `Operation not permitted`, ce qui montre que la restriction provient de la stratégie d’appels système, et non des seules permissions de fichiers ordinaires. Pour renforcer réellement la sécurité, les listes d’autorisations sont généralement plus robustes que les paramètres permissifs par défaut assortis d’une courte liste d’interdictions.

## <span class="translation-source-anchor" id="misconfigurations"></span>Erreurs de configuration

L’erreur la plus grossière consiste à définir seccomp comme **unconfined** parce qu’une application échoue avec la stratégie par défaut. C’est fréquent lors du dépannage, mais très dangereux comme solution permanente. Une fois le filtre supprimé, de nombreux mécanismes d’évasion fondés sur les appels système redeviennent accessibles, surtout si des capacités puissantes ou le partage des espaces de noms de l’hôte sont également présents.

Un autre problème fréquent est l’utilisation d’un **profil personnalisé permissif** , copié d’un article de blog ou d’un contournement interne sans examen attentif. Les équipes conservent parfois presque tous les appels système dangereux simplement parce que le profil a été conçu dans l’optique d’« éviter de bloquer l’application » plutôt que d’« accorder uniquement les droits réellement nécessaires à l’application ». Une troisième idée reçue consiste à supposer que seccomp est moins important pour les conteneurs sans privilèges. En réalité, une grande partie de la surface d’attaque du noyau reste pertinente même lorsque le processus n’a pas l’UID 0.

## <span class="translation-source-anchor" id="abuse"></span>Exploitation

Si seccomp est absent ou fortement affaibli, un attaquant peut être en mesure d’appeler des appels système de création d’espaces de noms, d’élargir la surface d’attaque du noyau accessible via `bpf` ou `perf_event_open`, d’abuser de `keyctl`, ou de combiner ces appels système avec des capacités dangereuses telles que `CAP_SYS_ADMIN`. Dans de nombreuses attaques réelles, seccomp n’est pas le seul contrôle manquant, mais son absence raccourcit considérablement le chemin d’exploitation, car elle supprime l’une des rares défenses capables de bloquer un appel système risqué avant même que le reste du modèle de privilèges entre en jeu.

Le test pratique le plus utile consiste à essayer les familles exactes d’appels système que les profils par défaut bloquent généralement. Si elles fonctionnent soudainement, la posture de sécurité du conteneur a beaucoup changé :

```bash
grep Seccomp /proc/self/status
unshare -Ur true 2>/dev/null && echo "unshare works"
unshare -m true 2>/dev/null && echo "mount namespace creation works"
```

Si `CAP_SYS_ADMIN` ou une autre capacité élevée est présente, vérifiez si seccomp est le seul obstacle manquant à une exploitation fondée sur le montage :

```bash
capsh --print | grep cap_sys_admin
mkdir -p /tmp/m
mount -t tmpfs tmpfs /tmp/m 2>/dev/null && echo "tmpfs mount works"
mount -t proc proc /tmp/m 2>/dev/null && echo "proc mount works"
```

Sur certaines cibles, l’intérêt immédiat ne réside pas dans une évasion complète, mais dans la collecte d’informations et l’élargissement de la surface d’attaque du noyau. Ces commandes permettent de déterminer si des chemins d’appels système particulièrement sensibles sont accessibles :

```bash
which unshare nsenter strace 2>/dev/null
strace -e bpf,perf_event_open,keyctl true 2>&1 | tail
```

Si seccomp est absent et que le conteneur bénéficie également d’autres privilèges, il est alors pertinent de passer aux techniques d’évasion plus spécifiques déjà documentées dans les anciennes pages consacrées à l’évasion des conteneurs.

### <span class="translation-source-anchor" id="exemple-complet--seccomp-était-le-seul-élément-qui-bloquait-unshare"></span><span class="translation-source-anchor" id="full-example-seccomp-was-the-only-thing-blocking-unshare"></span>Exemple complet : seccomp était le seul obstacle à `unshare`

Sur de nombreuses cibles, la suppression de seccomp a pour effet pratique de rendre soudainement possibles les appels système de création d’espaces de noms ou de montage. Si le conteneur dispose également de `CAP_SYS_ADMIN`, la séquence suivante peut devenir possible :

```bash
grep Seccomp /proc/self/status
capsh --print | grep cap_sys_admin
mkdir -p /tmp/nsroot
unshare -m sh -c '
  mount -t tmpfs tmpfs /tmp/nsroot &&
  mkdir -p /tmp/nsroot/proc &&
  mount -t proc proc /tmp/nsroot/proc &&
  mount | grep /tmp/nsroot
'
```

À lui seul, ce résultat ne constitue pas encore une évasion vers l’hôte, mais il montre que seccomp était l’obstacle qui empêchait l’exploitation liée au montage.

### <span class="translation-source-anchor" id="full-example-seccomp-disabled--cgroup-v1-release_agent"></span>Exemple complet : seccomp désactivé + `release_agent` de cgroup v1

Si seccomp est désactivé et que le conteneur peut monter des hiérarchies cgroup v1, la technique `release_agent` de la section consacrée aux cgroups devient accessible :

```bash
grep Seccomp /proc/self/status
mount | grep cgroup
unshare -UrCm sh -c '
  mkdir /tmp/c
  mount -t cgroup -o memory none /tmp/c
  echo 1 > /tmp/c/notify_on_release
  echo /proc/self/exe > /tmp/c/release_agent
  (sleep 1; echo 0 > /tmp/c/cgroup.procs) &
  while true; do sleep 1; done
'
```

Il ne s’agit pas d’une exploitation reposant uniquement sur seccomp. L’idée est qu’une fois seccomp non confiné, des chaînes d’évasion faisant largement appel aux appels système et auparavant bloquées peuvent se mettre à fonctionner exactement comme décrit.

## <span class="translation-source-anchor" id="checks"></span>Vérifications

Ces vérifications visent à déterminer si seccomp est actif, s’il s’accompagne de `no_new_privs` et si la configuration du runtime indique que seccomp a été explicitement désactivé.

```bash
grep Seccomp /proc/self/status                               # Current seccomp mode from the kernel
cat /proc/self/status | grep NoNewPrivs                      # Whether exec-time privilege gain is also blocked
docker inspect <container> | jq '.[0].HostConfig.SecurityOpt'   # Runtime security options, including seccomp overrides
```

Voici les éléments intéressants :

- Une valeur `Seccomp` non nulle signifie que le filtrage est actif ; `0` signifie généralement qu’il n’y a aucune protection seccomp.
- Si les options de sécurité du runtime comprennent `seccomp=unconfined`, la charge de travail a perdu l’une de ses défenses les plus utiles au niveau des appels système.
- `NoNewPrivs` n’est pas seccomp, mais la présence des deux indique généralement une posture de sécurisation plus rigoureuse que l’absence des deux.

Si un conteneur présente déjà des montages suspects, des capacités étendues ou des espaces de noms partagés avec l’hôte, et que seccomp est également non confiné, cette combinaison doit être considérée comme un important signe d’escalade. Le conteneur n’est peut-être toujours pas facile à compromettre, mais le nombre de points d’entrée du noyau accessibles à l’attaquant a fortement augmenté.

## <span class="translation-source-anchor" id="defaults-du-runtime"></span><span class="translation-source-anchor" id="runtime-defaults"></span>Valeurs par défaut des runtimes

| Runtime / plateforme | État par défaut | Comportement par défaut | Affaiblissement manuel courant |
| --- | --- | --- | --- |
| Docker Engine | Généralement activé par défaut | Utilise le profil seccomp intégré par défaut de Docker, sauf remplacement explicite | `--security-opt seccomp=unconfined`, `--security-opt seccomp=/path/profile.json`, `--privileged` |
| Podman | Généralement activé par défaut | Applique le profil seccomp par défaut de l’environnement d’exécution, sauf remplacement explicite | `--security-opt seccomp=unconfined`, `--security-opt seccomp=profile.json`, `--seccomp-policy=image`, `--privileged` |
| Kubernetes | **Pas garanti par défaut** | Si `securityContext.seccompProfile` n’est pas défini, la valeur par défaut est `Unconfined`, sauf si le kubelet active `--seccomp-default` ; `RuntimeDefault` ou `Localhost` doit sinon être défini explicitement | `securityContext.seccompProfile.type: Unconfined`, laisser seccomp non défini sur les clusters sans `seccompDefault`, `privileged: true` |
| containerd / CRI-O sous Kubernetes | Suit les paramètres des nœuds et des Pods Kubernetes | Le profil de l’environnement d’exécution est utilisé lorsque Kubernetes demande `RuntimeDefault` ou lorsque le kubelet active la définition par défaut de seccomp | Identique à la ligne Kubernetes ; la configuration CRI/OCI directe peut également omettre complètement seccomp |

Le comportement de Kubernetes est celui qui surprend le plus souvent les opérateurs. Dans de nombreux clusters, seccomp reste absent, sauf si le Pod le demande ou si le kubelet est configuré pour utiliser `RuntimeDefault` par défaut.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Documentation du noyau Linux : Seccomp BPF (SECure COMPuting with filters)](https://docs.kernel.org/userspace-api/seccomp_filter.html)
- [2] [Docker Docs: Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/)
- [3] [Documentation Kubernetes : restreindre les appels système d’un conteneur avec seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/)

{{#include ../../../../banners/hacktricks-training.md}}
