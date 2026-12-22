# <span class="translation-source-anchor" id="cgroup-namespace"></span>Espace de noms cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Présentation

L’espace de noms cgroup ne remplace pas les cgroups et n’applique pas lui-même de limites de ressources. Il modifie plutôt **la façon dont la hiérarchie des cgroups apparaît** au processus. Autrement dit, il virtualise les informations de chemin des cgroups visibles, de sorte que la charge de travail voit une vue limitée au conteneur plutôt que l’ensemble de la hiérarchie de l’hôte.

Il s’agit principalement d’une fonctionnalité de visibilité et de réduction des informations. Elle contribue à donner à l’environnement une apparence autonome et révèle moins d’informations sur l’organisation des cgroups de l’hôte. Cela peut sembler modeste, mais c’est tout de même important, car une visibilité inutile sur la structure de l’hôte peut faciliter la reconnaissance et simplifier les chaînes d’exploitation dépendantes de l’environnement.

## <span class="translation-source-anchor" id="operation"></span>Fonctionnement

Sans espace de noms cgroup privé, un processus peut voir des chemins de cgroups relatifs à l’hôte qui exposent une plus grande partie de la hiérarchie de la machine que nécessaire. Avec un espace de noms cgroup privé, `/proc/self/cgroup` et les observations connexes sont davantage limitées à la vue propre au conteneur. Cela est particulièrement utile dans les piles d’exécution modernes qui veulent offrir à la charge de travail un environnement plus épuré, qui révèle moins d’informations sur l’hôte.

La virtualisation concerne également `/proc/<pid>/mountinfo`, et pas seulement `/proc/<pid>/cgroup`. Lorsque vous examinez un autre processus depuis une perspective d’espace de noms cgroup différente, les chemins situés en dehors de la racine de votre espace de noms s’affichent avec des composants `../` en tête, ce qui indique utilement que vous regardez au-dessus de votre sous-arborescence déléguée. Une nuance utile pour les environnements de laboratoire et la post-exploitation : un espace de noms cgroup fraîchement créé nécessite souvent un **remontage de cgroupfs depuis l’intérieur de cet espace de noms** avant que `mountinfo` ne reflète clairement la nouvelle racine. Sinon, vous pouvez encore voir une racine de montage telle que `/..`, ce qui signifie que le montage hérité expose toujours une vue dont la racine est un ancêtre, même si l’espace de noms lui-même a déjà changé.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Travaux pratiques

Vous pouvez examiner un espace de noms cgroup avec :

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Si vous voulez que `mountinfo` affiche plus clairement la nouvelle racine de l’espace de noms cgroup, remontez le système de fichiers cgroup depuis l’intérieur du nouvel espace de noms, puis comparez à nouveau :

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Et comparez le comportement à l’exécution avec :

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

Le changement concerne principalement ce que le processus peut voir, et non l’existence ou non d’un mécanisme d’application des limites cgroup.

## <span class="translation-source-anchor" id="security-impact"></span>Impact sur la sécurité

Il vaut mieux comprendre l’espace de noms cgroup comme une **couche de renforcement de la confidentialité**. À lui seul, il n’empêchera pas une évasion si le conteneur dispose de montages cgroup accessibles en écriture, de capacités étendues ou d’un environnement cgroup v1 dangereux. Cependant, si l’espace de noms cgroup de l’hôte est partagé, le processus en apprend davantage sur l’organisation du système et peut plus facilement faire correspondre les chemins cgroup relatifs à l’hôte avec d’autres observations.

Avec **cgroup v2**, l’espace de noms commence à prendre un peu plus d’importance, car les règles de délégation sont plus strictes. Si la hiérarchie est montée avec `nsdelegate`, le noyau traite les espaces de noms cgroup comme des limites de délégation : les fichiers de contrôle des ancêtres sont censés rester hors de portée du délégataire, et les écritures à la racine de l’espace de noms sont limitées aux fichiers compatibles avec la délégation, comme `cgroup.procs`, `cgroup.threads` et `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Cela ne fait toujours pas de l’espace de noms un mécanisme d’évasion à lui seul, mais cela modifie ce qu’une charge de travail compromise peut inspecter et où elle peut créer des sous-groupes cgroup en toute sécurité.

Ainsi, même si cet espace de noms n’est généralement pas la vedette des récits d’évasion de conteneur, il contribue tout de même à l’objectif plus large de limiter les fuites d’informations sur l’hôte et de restreindre la délégation cgroup.

## <span class="translation-source-anchor" id="abuse"></span>Exploitation

L’intérêt immédiat pour un abus relève surtout de la reconnaissance. Si l’espace de noms cgroup de l’hôte est partagé, comparez les chemins visibles et recherchez des détails sur la hiérarchie susceptibles de révéler des informations sur l’hôte :

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Si des chemins cgroup accessibles en écriture sont également exposés, associez cette visibilité à une recherche d’interfaces héritées dangereuses :

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

L’espace de noms ne permet que rarement une évasion instantanée, mais il facilite souvent la cartographie de l’environnement avant de tester des mécanismes d’abus fondés sur cgroup.

Une vérification rapide de la réalité du runtime aide également à hiérarchiser le vecteur d’attaque. Docker expose `--cgroupns=host|private`, tandis que Podman prend en charge `host`, `private`, `container:<id>` et `ns:<path>`. Sur Podman en particulier, la valeur par défaut est généralement **`host` avec cgroup v1** et **`private` avec cgroup v2** ; ainsi, identifier simplement la version de cgroup indique déjà quelle configuration de l’espace de noms est la plus probable, avant même d’inspecter la configuration OCI complète.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Reconnaissance moderne de v2 : s’agit-il d’un sous-arbre délégué ?

Sur les hôtes modernes, la question intéressante n’est souvent pas `release_agent`, mais plutôt de savoir si le processus actuel se trouve dans un sous-arbre **cgroup v2** délégué, avec suffisamment de visibilité ou de droits d’écriture pour créer des groupes imbriqués :

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Interprétation utile :

- `cgroup2fs` signifie que vous vous trouvez dans la hiérarchie unifiée v2 ; les chaînes classiques `release_agent`, propres à v1, ne devraient donc plus être votre première hypothèse.
- `cgroup.controllers` indique les contrôleurs disponibles auprès du parent et, par conséquent, ceux que le sous-arbre actuel pourrait éventuellement transmettre à ses enfants.
- `cgroup.subtree_control` indique les contrôleurs réellement activés pour les descendants.
- `cgroup.events` expose `populated=0/1`, ce qui est pratique pour surveiller si un sous-arbre est devenu vide, mais ce n’est **pas** un mécanisme d’exécution de code sur l’hôte comme le `release_agent` de v1.

Si vous disposez déjà de privilèges suffisants pour inspecter directement l’espace de noms d’un autre processus, comparez les vues avec :

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Descripteurs de migration cgroup v2 hérités

Un **descripteur de fichier `cgroup.procs` accessible en écriture, ouvert par un processus plus privilégié** , peut conserver son autorité de migration après un changement d’identifiants ; la création d’un espace de noms cgroup privé ne révoque pas ce descripteur. Vérifiez ce point lorsqu’un administrateur entre dans un espace de noms contrôlé par un attaquant avec `nsenter --join-cgroup` et y exécute un programme : contrairement à `nsenter -C`, `--join-cgroup` déplace également le nouveau processus dans le cgroup cible. Avec une version non corrigée d’util-linux, ce descripteur ouvert avec des privilèges peut rester disponible après l’abandon des privilèges et l’exécution du programme cible. Le noyau vérifie la migration à l’aide des identifiants de l’ouvreur enregistrés avec ce descripteur, et non simplement de l’UID actuel du processus qui écrit.<sup>[[3]](#references)[[4]](#references)</sup>

Depuis le programme exécuté, recherchez d’abord un descripteur hérité, puis testez avec un **PID jetable visible dans l’espace de noms PID du processus écrivain**. Écrivez dans le descripteur existant ; rouvrir `/proc/self/fd/N` ou le chemin du cgroup utiliserait les identifiants actuels et pourrait échouer même si le descripteur hérité fonctionne.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Si la cible se trouve hors de l’espace de noms PID actuel, un processus côté hôte doit recevoir le descripteur (par exemple via `SCM_RIGHTS`) et fournir un PID visible depuis l’hôte. Une migration réussie peut soumettre un processus hôte aux contrôles de ressources ou de gel du cgroup de destination ; il ne s’agit **pas** d’une exécution de code sur l’hôte ni d’une élévation autonome de privilèges. Cela nécessite qu’un opérateur privilégié invoque un utilitaire qui divulgue le descripteur.<sup>[[3]](#references)</sup>

Avec `nsdelegate`, cgroup v2 rejette les migrations qui franchissent la limite de l’espace de noms cgroup depuis l’intérieur de cet espace ; le relais côté hôte est nécessaire pour obtenir l’effet transfrontalier présenté.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Exemple complet : espace de noms cgroup partagé + cgroup v1 accessible en écriture

L’espace de noms cgroup ne suffit généralement pas, à lui seul, à permettre une évasion. L’escalade pratique se produit lorsque des chemins cgroup révélant l’hôte sont combinés à des interfaces cgroup v1 accessibles en écriture :

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Si ces fichiers sont accessibles et modifiables, passez immédiatement au processus complet d’exploitation de `release_agent` dans [cgroups.md](../cgroups.md). L’impact est l’exécution de code sur l’hôte depuis le conteneur.

Sans interfaces cgroup accessibles en écriture, l’impact se limite généralement à la reconnaissance.

## <span class="translation-source-anchor" id="checks"></span>Vérifications

Le but de ces commandes est de déterminer si le processus dispose d’une vue privée de l’espace de noms cgroup ou s’il apprend davantage sur la hiérarchie de l’hôte que nécessaire.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Voici les éléments intéressants :

- Si l’identifiant de l’espace de noms correspond à celui d’un processus de l’hôte qui vous intéresse, l’espace de noms cgroup est peut-être partagé.
- Les chemins révélant l’hôte dans `/proc/self/cgroup` ou les entrées dont la racine est un ancêtre dans `mountinfo` constituent des informations utiles pour la reconnaissance, même si elles ne sont pas directement exploitables.
- Si `cgroup2fs` est utilisé, concentrez-vous sur la délégation, les contrôleurs visibles et les sous-arborescences modifiables, plutôt que de supposer que les anciens mécanismes v1 existent toujours.
- Si les montages cgroup sont également accessibles en écriture, la question de la visibilité devient bien plus importante.

L’espace de noms cgroup doit être considéré comme une couche de renforcement de la confidentialité, et non comme un mécanisme principal de prévention des évasions. Exposer inutilement la structure cgroup de l’hôte fournit des informations utiles à la reconnaissance de l’attaquant.



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [cgroup_namespaces(7) — page de manuel Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — documentation du noyau Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup divulgue le pouvoir de migration du cgroup racine](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter : fermer le descripteur de cgroup.procs après la jonction pour éviter une fuite de droits](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
