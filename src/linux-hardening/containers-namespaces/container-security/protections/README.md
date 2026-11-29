# <span class="translation-source-anchor" id="vue-densemble-des-protections-des-containers"></span><span class="translation-source-anchor" id="container-protections-overview"></span>Vue d’ensemble des protections des conteneurs

{{#include ../../../../banners/hacktricks-training.md}}

L’idée la plus importante en matière de renforcement de la sécurité des conteneurs est qu’il n’existe pas de contrôle unique appelé « sécurité des conteneurs ». Ce que l’on appelle l’isolation des conteneurs résulte en réalité de plusieurs mécanismes Linux de sécurité et de gestion des ressources qui fonctionnent ensemble. Si la documentation n’en décrit qu’un seul, les lecteurs ont tendance à surestimer sa puissance. Si elle les énumère tous sans expliquer leurs interactions, les lecteurs obtiennent un catalogue de noms, mais aucun modèle concret. Cette section vise à éviter ces deux erreurs.

Au cœur du modèle se trouvent les **espaces de noms**, qui isolent ce que la charge de travail peut voir. Ils offrent au processus une vue privée ou partiellement privée des montages du système de fichiers, des PID, du réseau, des objets IPC, des noms d’hôte, des mappages d’utilisateurs et de groupes, des chemins cgroup et de certaines horloges. Mais les espaces de noms ne déterminent pas à eux seuls ce qu’un processus est autorisé à faire. C’est là qu’interviennent les couches suivantes. <sup>[[1]](#references)</sup>

Les **cgroups** régissent l’utilisation des ressources. Ils ne constituent pas principalement une frontière d’isolation au même titre que les espaces de noms de montage ou de PID, mais ils sont essentiels sur le plan opérationnel, car ils limitent la mémoire, le CPU, les PID, les E/S et l’accès aux périphériques. Ils ont également une importance en matière de sécurité, car des techniques historiques d’évasion ont exploité des fonctionnalités cgroup accessibles en écriture, en particulier dans les environnements cgroup v1. <sup>[[2]](#references)</sup>

Les **capabilities** divisent l’ancien modèle où root disposait de tous les pouvoirs en unités de privilèges plus restreintes. C’est fondamental pour les conteneurs, car de nombreuses charges de travail s’exécutent encore avec l’UID 0 à l’intérieur du conteneur. La question n’est donc pas simplement « le processus est-il root ? », mais plutôt « quelles capabilities ont été conservées, dans quels espaces de noms, et sous quelles restrictions seccomp et MAC ? » C’est pourquoi un processus root dans un conteneur peut être relativement limité, tandis qu’un processus root dans un autre conteneur peut, en pratique, être presque impossible à distinguer de root sur l’hôte. <sup>[[3]](#references)</sup>

**seccomp** filtre les appels système et réduit la surface d’attaque du noyau exposée à la charge de travail. C’est souvent le mécanisme qui bloque les appels dangereux tels que `unshare`, `mount`, `keyctl` et d’autres appels système utilisés dans les chaînes d’évasion, lorsque le profil actif les interdit. Même si un processus dispose d’une capability qui autoriserait normalement une opération, seccomp peut malgré tout bloquer le chemin de l’appel système avant que le noyau ne le traite entièrement. <sup>[[4]](#references)</sup>

**AppArmor** et **SELinux** ajoutent un contrôle d’accès obligatoire par-dessus les contrôles habituels du système de fichiers et des privilèges. Ils sont particulièrement importants, car ils continuent de jouer un rôle même lorsqu’un conteneur dispose de plus de capabilities qu’il ne le devrait. Une charge de travail peut posséder le privilège théorique nécessaire pour tenter une action, mais être tout de même empêchée de l’exécuter parce que son étiquette ou son profil interdit l’accès au chemin, à l’objet ou à l’opération concernés.

Enfin, d’autres couches de renforcement de la sécurité reçoivent moins d’attention, mais comptent régulièrement dans les attaques réelles : `no_new_privs`, les chemins procfs masqués, les chemins système en lecture seule, les systèmes de fichiers racine en lecture seule et des valeurs par défaut du runtime soigneusement définies. Ces mécanismes bloquent souvent la « dernière étape » d’une compromission, en particulier lorsqu’un attaquant tente de transformer l’exécution de code en une élévation de privilèges plus large.

Le reste de ce dossier explique chacun de ces mécanismes plus en détail, notamment la fonction réelle de la primitive du noyau, la façon de l’observer localement, la manière dont les runtimes courants l’utilisent et les façons dont les opérateurs l’affaiblissent accidentellement.

## <span class="translation-source-anchor" id="read-next"></span>À lire ensuite

{{#ref}}
namespaces/
{{#endref}}

{{#ref}}
cgroups.md
{{#endref}}

{{#ref}}
capabilities.md
{{#endref}}

{{#ref}}
seccomp.md
{{#endref}}

{{#ref}}
apparmor.md
{{#endref}}

{{#ref}}
selinux.md
{{#endref}}

{{#ref}}
no-new-privileges.md
{{#endref}}

{{#ref}}
masked-paths.md
{{#endref}}

{{#ref}}
read-only-paths.md
{{#endref}}

De nombreuses évasions réelles dépendent également du contenu de l’hôte monté dans la charge de travail. Après avoir lu les protections fondamentales, il est donc utile de poursuivre avec :

{{#ref}}
../sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [namespaces(7) - Page de manuel Linux](https://man7.org/linux/man-pages/man7/namespaces.7.html)
- [2] [Groupe de contrôle v2 - Documentation du noyau Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [capabilities(7) - Page de manuel Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [4] [Seccomp BPF - Documentation du noyau Linux](https://docs.kernel.org/userspace-api/seccomp_filter.html)

{{#include ../../../../banners/hacktricks-training.md}}
