# <span class="translation-source-anchor" id="file-integrity-monitoring"></span>Surveillance de l’intégrité des fichiers

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="baseline"></span>Référence

Une référence consiste à prendre un instantané de certaines parties d’un système afin de **le comparer à un état ultérieur et de mettre en évidence les changements**.

Par exemple, vous pouvez calculer et stocker le hachage de chaque fichier du système de fichiers afin de découvrir quels fichiers ont été modifiés.\
Vous pouvez également procéder ainsi pour les comptes utilisateur créés, les processus en cours d’exécution, les services actifs et tout autre élément qui ne devrait pas beaucoup changer, voire pas du tout.

Une **référence utile** stocke généralement plus qu’une simple empreinte : les permissions, le propriétaire, le groupe, les horodatages, l’inode, la cible du lien symbolique, les ACL et certains attributs étendus méritent également d’être suivis.<sup>[[4]](#references)</sup> Du point de vue de la recherche de traces d’attaquants, cela aide à détecter les **altérations portant uniquement sur les permissions**, le **remplacement atomique de fichiers** et la **persistance au moyen de fichiers de service ou d’unités modifiés** , même lorsque le hachage du contenu n’est pas le premier élément à changer.

### <span class="translation-source-anchor" id="file-integrity-monitoring-1"></span>Surveillance de l’intégrité des fichiers

La surveillance de l’intégrité des fichiers (FIM) est une technique de sécurité essentielle qui protège les environnements informatiques et les données en suivant les modifications apportées aux fichiers. Elle combine généralement :<sup>[[1]](#references)[[3]](#references)</sup>

1. **Comparaison avec une référence :** Stockez les métadonnées et les sommes de contrôle cryptographiques (préférez `SHA-256` ou une fonction plus robuste) pour les comparaisons ultérieures.
2. **Notifications en temps réel :** Abonnez-vous aux événements de fichiers natifs du système d’exploitation pour savoir **quel fichier a changé, quand, et idéalement quel processus ou utilisateur y a accédé**.
3. **Nouvelle analyse périodique :** Rétablissez le niveau de confiance après des redémarrages, des événements perdus, des pannes d’agents ou des activités délibérées visant à effacer les traces.

Pour la recherche de menaces, la FIM est généralement plus utile lorsqu’elle cible des **chemins à forte valeur** , comme :

- `/etc`, `/boot`, `/usr/local/bin`, `/usr/local/sbin`
- les unités `systemd`, les emplacements cron, les éléments SSH, les modules PAM et les racines Web
- les emplacements de persistance Windows, les fichiers binaires des services, les fichiers de tâches planifiées et les dossiers de démarrage
- les couches inscriptibles des conteneurs et les secrets ou configurations montés par liaison

## <span class="translation-source-anchor" id="real-time-backends--blind-spots"></span>Systèmes de collecte en temps réel et angles morts

### Linux

Le système de collecte est important :<sup>[[2]](#references)[[9]](#references)</sup>

- **`inotify` / `fsnotify`** : simple et courant, mais les limites de surveillance peuvent être atteintes et certains cas particuliers ne sont pas détectés.
- **`auditd` / framework d’audit** : préférable lorsque vous devez savoir **qui a modifié le fichier** (UID de connexion, ID de processus et nom du processus).
- **`eBPF` / `kprobes`** : des options plus récentes utilisées par les piles FIM modernes pour enrichir les événements et atténuer certains problèmes opérationnels des déploiements `inotify` classiques.

Quelques pièges à connaître :<sup>[[1]](#references)[[5]](#references)</sup>

- Si un programme **remplace** un fichier par `write temp -> rename`, surveiller le fichier lui-même peut ne plus être utile. **Surveillez le répertoire parent**, et pas seulement le fichier.
- Les collecteurs basés sur `inotify` peuvent manquer des événements ou se dégrader dans les **arborescences de répertoires volumineuses**, en cas d’activité sur des **liens physiques**, ou après la **suppression d’un fichier surveillé**.
- Les ensembles de surveillance récursifs très volumineux peuvent échouer silencieusement si `fs.inotify.max_user_watches`, `max_user_instances` ou `max_queued_events` sont trop faibles.
- Avec la surveillance basée sur `inotify`, les systèmes de fichiers réseau constituent un angle mort, car les modifications distantes ne sont pas signalées.

Exemple de configuration de référence et de vérification avec AIDE :<sup>[[4]](#references)</sup>

```bash
aide --init
mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
aide --check
```

Exemple de configuration FIM `osquery` axée sur les chemins de persistance des attaquants :<sup>[[1]](#references)</sup>

```json
{
  "schedule": {
    "fim": {
      "query": "SELECT * FROM file_events;",
      "interval": 300,
      "removed": false
    }
  },
  "file_paths": {
    "etc": ["/etc/%%"],
    "systemd": ["/etc/systemd/system/%%", "/usr/lib/systemd/system/%%"],
    "ssh": ["/root/.ssh/%%", "/home/%/.ssh/%%"]
  }
}
```

Si vous avez besoin d’**attribuer les événements aux processus** , plutôt que de ne suivre que les modifications au niveau des chemins, privilégiez la télémétrie reposant sur l’audit, comme `osquery` `process_file_events` ou le mode `whodata` de Wazuh.<sup>[[1]](#references)[[3]](#references)[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="io_uring-syscall-telemetry-is-not-fim"></span>`io_uring` : la télémétrie des appels système n’est pas du FIM

Sur les versions modernes de Linux, surveiller `openat(2)`, `write(2)` ou d’autres points d’entrée d’appels système **ne revient pas à surveiller l’opération du système de fichiers qui en résulte**. La preuve de concept **Curing** de 2025 a fait transiter des requêtes de fichiers et de réseau par `io_uring` ; les produits ou règles associés uniquement aux entrées d’appels système correspondantes pour chaque opération ont donc perdu la télémétrie des processus. Lors des mêmes tests, un composant FIM ciblant des chemins a tout de même détecté les modifications de fichiers, ce qui montre qu’il s’agit d’un **angle mort dû à l’emplacement des hooks**, et non d’un contournement des permissions ni d’un moyen de déjouer tous les moteurs FIM.<sup>[[10]](#references)</sup>

Lors de la validation d’un capteur, modifiez le même fichier canari par plusieurs voies : `write` classique, `mmap` + `msync`, `truncate`, `sendfile`/`copy_file_range`, remplacement atomique et `io_uring`. Vérifiez non seulement que la dérive du hachage final est détectée, mais aussi si l’événement conserve le processus responsable, le conteneur/cgroup, le chemin visible dans l’espace de noms, l’inode et la paire de renommage. L’absence d’un événement en temps réel, suivie d’une divergence lors d’une analyse périodique, doit être considérée comme une **perte de télémétrie**, et non comme une modification inexpliquée ordinaire.<sup>[[10]](#references)[[11]](#references)</sup>

Pour la surveillance basée sur eBPF, privilégiez les points d’application courants du noyau plutôt qu’une liste de sondes aux points d’entrée des appels système. Par exemple, la règle d’accès aux fichiers de Tetragon utilise `security_file_permission` pour couvrir les E/S ordinaires, `sendfile`, `copy_file_range`, AIO et `io_uring` ; elle couvre séparément les mappages mémoire avec `security_mmap_file` et les changements de taille avec `security_path_truncate`. Cela montre également pourquoi un seul hook assure rarement une couverture complète.<sup>[[11]](#references)</sup>

### Windows

Sous Windows, le FIM est plus efficace lorsqu’on combine les **journaux de modifications** avec une **télémétrie riche en signaux sur les processus et les fichiers** :<sup>[[6]](#references)[[7]](#references)</sup>

- Le **journal USN NTFS** fournit un journal persistant des modifications de fichiers par volume.
- L’**événement Sysmon ID 11** est utile pour détecter la création ou l’écrasement de fichiers.
- L’**événement Sysmon ID 2** aide à détecter le **timestomping**.
- L’**événement Sysmon ID 15** est utile pour détecter les **flux de données alternatifs nommés (ADS)** , tels que `Zone.Identifier` ou des flux contenant des charges utiles dissimulées.

Exemples rapides de triage du journal USN :<sup>[[7]](#references)</sup>

```cmd
fsutil usn queryjournal C:
fsutil usn readjournal C:
fsutil usn readdata C:\Windows\Temp\sample.bin
```

Pour approfondir les méthodes anti-forensiques liées à la **manipulation des horodatages**, à l’**abus des ADS** et à l’**altération du journal USN**, consultez [Techniques anti-forensiques](anti-forensic-techniques.md).

### <span class="translation-source-anchor" id="containers"></span>Conteneurs

La surveillance de l’intégrité des fichiers (FIM) dans les conteneurs passe souvent à côté du véritable chemin d’écriture. Avec `overlay2` de Docker, le système de fichiers du conteneur combine des couches d’image en lecture seule `lowerdir` et une **couche supérieure** inscriptible (`upperdir`/`diff`), et les écritures dans les fichiers de l’image sont copiées dans cette couche supérieure.<sup>[[8]](#references)</sup> Par conséquent :

- La surveillance des chemins **à l’intérieur** d’un conteneur éphémère peut ne pas détecter les modifications après la recréation du conteneur.
- Il est souvent plus utile de surveiller le **chemin hôte** qui héberge la couche inscriptible ou le volume pertinent monté en bind.
- La FIM appliquée aux couches d’image diffère de celle appliquée au système de fichiers du conteneur en cours d’exécution.

Pour comparer des instantanés pendant une enquête, consultez [Analyse des modifications apportées aux conteneurs et aux images Docker](docker-forensics.md#container-modification).

## <span class="translation-source-anchor" id="attacker-oriented-hunting-notes"></span>Notes de chasse aux menaces axées sur les attaquants

- Suivez les **définitions de services** et les **planificateurs de tâches** aussi soigneusement que les binaires. Les attaquants assurent souvent leur persistance en modifiant un fichier d’unité, une entrée cron ou un fichier XML de tâche plutôt qu’en corrigeant `/bin/sshd`.
- Une empreinte de contenu ne suffit pas à elle seule. De nombreuses compromissions se manifestent d’abord par une **dérive du propriétaire, du mode, des attributs étendus ou des ACL**.
- Si vous soupçonnez une intrusion bien implantée, faites les deux : une **FIM en temps réel** pour détecter les activités récentes et une **comparaison avec une base de référence hors ligne** à partir d’un support de confiance.
- Si l’attaquant dispose des privilèges root ou d’une exécution au niveau du noyau, considérez l’agent FIM et sa base de données comme non fiables. Dans la mesure du possible, stockez les journaux et les bases de référence à distance ou sur un support en lecture seule.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Outils

- [AIDE](https://aide.github.io/)
- [osquery](https://osquery.io/)
- [Wazuh, surveillance de l’intégrité des fichiers / Syscheck](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html).<sup>[[3]](#references)</sup>
- [Module d’intégrité des fichiers Elastic Auditbeat](https://www.elastic.co/docs/reference/beats/auditbeat/auditbeat-module-file_integrity)
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Surveillance de l’intégrité des fichiers avec osquery](https://osquery.readthedocs.io/en/stable/deployment/file-integrity-monitoring/)
- [2] [Tracer Linux : cas d’utilisation de la surveillance de l’intégrité des fichiers (Elastic)](https://www.elastic.co/blog/tracing-linux-file-integrity-monitoring-use-case)
- [3] [Surveillance de l’intégrité des fichiers Wazuh (Syscheck et mode whodata)](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [4] [Manuel d’AIDE, version 0.16.2](https://aide.github.io/doc/)
- [5] [Page de manuel Linux inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)
- [6] [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [7] [fsutil usn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/fsutil-usn)
- [8] [Pilote de stockage OverlayFS](https://docs.docker.com/engine/storage/drivers/overlayfs-driver/)
- [9] [Paramètres avancés de Wazuh FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html)
- [10] [io_uring : un rootkit contourne les outils de sécurité Linux (ARMO)](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/)
- [11] [Accès aux fichiers : couvrir les accès synchrones, asynchrones, mappés et les chemins de troncature (Tetragon)](https://tetragon.io/docs/use-cases/filename-access/)

{{#include ../../banners/hacktricks-training.md}}
