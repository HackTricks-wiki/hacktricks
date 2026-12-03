# <span class="translation-source-anchor" id="euid-ruid-suid"></span>uid effectif, uid réel, uid sauvegardé

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Variables d’identification de l’utilisateur

- **`ruid`** : L’**identifiant utilisateur réel** désigne l’utilisateur qui a lancé le processus.<sup>[[1]](#references)</sup>
- **`euid`** : Appelé **identifiant utilisateur effectif**, il représente l’identité utilisée par le système pour déterminer les privilèges du processus. En général, `euid` reflète `ruid`, sauf dans certains cas, comme l’exécution d’un binaire SetUID (lorsque la transition set-user-ID est prise en compte), où `euid` prend l’identité du propriétaire du fichier, accordant ainsi des autorisations spécifiques pour l’exécution.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`** : Cet **identifiant utilisateur enregistré** est essentiel lorsqu’un processus doté de privilèges élevés (généralement exécuté en tant que root) doit renoncer temporairement à ses privilèges pour effectuer certaines tâches, puis retrouver son niveau de privilège initial.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Remarque importante

Un processus sans privilèges ne peut modifier son `euid` que pour lui donner la valeur de son `ruid`, `euid` ou `suid` actuel.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Comprendre les fonctions set\*uid

- **`setuid`** : Contrairement à ce que l’on pourrait penser, `setuid` définit le `euid` du processus appelant. Pour un processus privilégié, cette fonction définit également le `ruid` et le `suid` sur l’utilisateur spécifié ; une fois que tous les identifiants ont été définis sur root, le processus ne peut pas retrouver son identité précédente à l’aide de `setuid`. Pour plus de détails, consultez la [page de manuel de setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** et **`setresuid`** : `setreuid` modifie `ruid` et `euid`, tandis que `setresuid` modifie les trois identifiants. Pour un processus sans privilèges, `setresuid` limite chaque valeur cible au `ruid`, `euid` ou `suid` actuel ; `setreuid` limite `euid` à ces valeurs et `ruid` au `ruid` ou `euid` actuel. Un processus disposant de `CAP_SETUID` peut attribuer des valeurs arbitraires aux identifiants pris en charge par chaque appel. Pour en savoir plus, consultez la [page de manuel de setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) et la [page de manuel de setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Ces fonctionnalités ne sont pas conçues comme un mécanisme de sécurité, mais pour faciliter le déroulement prévu des opérations, par exemple lorsqu’un programme adopte l’identité d’un autre utilisateur en modifiant son identifiant utilisateur effectif.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Il convient de noter qu’un appel privilégié à `setuid` peut attribuer les trois identifiants, tandis que `setreuid` et `setresuid` offrent des contrôles différents ; distinguer ces fonctions est essentiel pour comprendre les transitions d’identifiant utilisateur.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Mécanismes d’exécution des programmes sous Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Appel système `execve`**

- **Fonctionnement** : `execve` lance un programme déterminé par le premier argument. Il prend deux arguments sous forme de tableaux : `argv` pour les arguments et `envp` pour l’environnement.<sup>[[5]](#references)</sup>
- **Comportement** : Il conserve l’espace mémoire de l’appelant, mais actualise la pile, le tas et les segments de données. Le code du programme est remplacé par celui du nouveau programme.<sup>[[5]](#references)</sup>
- **Conservation des identifiants utilisateur** :
  - `ruid` et les identifiants de groupe supplémentaires restent inchangés.<sup>[[5]](#references)</sup>
  - `euid` reste normalement inchangé, mais peut changer si le nouveau programme a le bit SetUID défini.<sup>[[5]](#references)</sup>
  - `suid` est mis à jour à partir de `euid` après l’exécution.<sup>[[5]](#references)</sup>
- **Documentation** : des informations détaillées sont disponibles sur la [page de manuel de `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Fonction `system`**

- **Fonctionnement** : contrairement à `execve`, `system` se comporte comme si elle créait un processus enfant à l’aide de `fork` et exécutait la commande dans ce processus enfant à l’aide de `execl`.<sup>[[6]](#references)</sup>
- **Exécution de la commande** : exécute la commande via `sh` avec `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Comportement** : comme `execl` est un appel de la famille `exec`, il fonctionne de manière similaire à `execve`, mais dans le contexte d’un nouveau processus enfant.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Documentation** : la [page de manuel de `system`](https://man7.org/linux/man-pages/man3/system.3.html) fournit des informations complémentaires.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Comportement de `bash` et `sh` avec SUID**

- **`bash`**:
  - Possède une option `-p` qui influe sur le traitement de `euid` et de `ruid`.<sup>[[7]](#references)</sup>
  - Sans `-p`, `bash` définit `euid` sur `ruid` s’ils sont initialement différents.<sup>[[7]](#references)</sup>
  - Avec `-p`, la valeur initiale de `euid` est préservée.<sup>[[7]](#references)</sup>
  - Pour plus de détails, consultez la [page de manuel de `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - POSIX `sh` ne définit pas d’option de préservation des privilèges `-p` comparable à celle de Bash.<sup>[[8]](#references)</sup>
  - Sa liste d’options POSIX comprend `-i`, qui active le mode interactif et peut être refusée lorsque les ID réels et effectifs diffèrent.<sup>[[8]](#references)</sup>
  - Des informations complémentaires sont disponibles sur la [page de manuel de `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Ces mécanismes, dont le fonctionnement diffère, offrent un large éventail d’options pour exécuter des programmes et passer de l’un à l’autre, avec des nuances spécifiques concernant la gestion et la préservation des ID utilisateur.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Tester le comportement des ID utilisateur lors des exécutions

Exemples tirés de https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, ; consultez-le pour plus d’informations.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Cas 1 : utiliser `setuid` avec `system`

**Objectif** : comprendre l’effet de `setuid` en combinaison avec `system` et `bash` en tant que `sh`.

**Code C** :

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**Compilation et permissions :**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse :**

- `ruid` et `euid` commencent respectivement à 99 (nobody) et 1000 (frank).
- Dans ce contexte sans privilèges, `setuid(1000)` laisse `ruid` à 99 et `euid` à 1000.<sup>[[1]](#references)</sup>
- `system` exécute `/bin/bash -c id` en raison du lien symbolique de sh vers bash.
- `bash`, sans `-p`, ajuste `euid` pour qu’il corresponde à `ruid` ; les deux valent alors 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Cas 2 : utiliser setreuid avec system

**Code C** :

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**Compilation et permissions :**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Exécution et résultat :**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse :**

- `setreuid` définit ruid et euid à 1000.
- `system` invoque bash, qui conserve les identifiants utilisateur puisqu’ils sont identiques et fonctionne ainsi effectivement en tant que frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Cas 3 : utiliser setuid avec execve

Objectif : explorer l’interaction entre setuid et execve.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**Exécution et résultat :**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse :**

- `ruid` reste à 99, mais euid est défini à 1000, conformément à l’effet de setuid.<sup>[[1]](#references)</sup>

**Exemple de code C 2 (appel de Bash) :**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**Exécution et résultat :**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Analyse :**

- Bien que `euid` soit défini à 1000 par `setuid`, `bash` réinitialise euid à `ruid` (99) en l’absence de `-p`.<sup>[[1]](#references)</sup>

**Exemple de code C 3 (utilisation de bash -p) :**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**Exécution et résultat :**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Le terrier de lapin SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - page de manuel setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - page de manuel de setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - page de manuel de setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - page de manuel d’execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - page de manuel de system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - page de manuel de bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - page de manuel de POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
