# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Renforcement de l’inférence LLM auto-hébergée

{{#include ../banners/hacktricks-training.md}}

L’exécution d’un serveur LLM local pour des données confidentielles présente une surface d’attaque différente de celle des API hébergées dans le cloud : les points de terminaison d’inférence et de débogage peuvent divulguer des invites, la pile de services expose généralement un proxy inverse, et les nœuds de périphériques GPU donnent accès à de vastes surfaces `ioctl()`. Si vous évaluez ou déployez un service d’inférence sur site, examinez au minimum les points suivants.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Fuite d’invites via les points de terminaison de débogage et de surveillance

Considérez l’API d’inférence comme un **service sensible partagé entre plusieurs utilisateurs**. Les routes de débogage ou de surveillance peuvent exposer le contenu des invites, l’état des emplacements, les métadonnées du modèle ou des informations sur la file d’attente interne.<sup>[[1]](#references)</sup>

Dans la version actuelle de `llama.cpp`, `GET /slots` est activé par défaut, mais renvoie normalement les métriques de traitement et les paramètres d’échantillonnage, et non les invites complètes.<sup>[[2]](#references)[[5]](#references)</sup> Définir `LLAMA_SERVER_SLOTS_DEBUG` sur une valeur non nulle expose à nouveau les invites et le texte généré dans les réponses des emplacements.<sup>[[6]](#references)</sup> Dans les déploiements partagés, laissez cette variable non définie ou à zéro ; une réponse accessible de `/slots` ne prouve pas à elle seule que les invites sont divulguées.<sup>[[6]](#references)[[1]](#references)</sup>

Pour le fingerprinting en boîte noire et les tests des moteurs de modèles exposés et des services d’IA associés, consultez [Services d’IA auto-hébergés exposés](AI-Exposed-Self-Hosted-AI-Services.md).

- Placez un proxy inverse devant le serveur d’inférence et **refusez tout par défaut**.
- N’autorisez explicitement que les combinaisons exactes de méthodes HTTP et de chemins requises par le client ou l’interface utilisateur.
- Désactivez les points de terminaison d’introspection dans le backend lui-même dans la mesure du possible, par exemple avec `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Liez le proxy inverse à `127.0.0.1` et rendez-le accessible via un transport authentifié, comme la redirection de port local SSH, au lieu de le publier sur le réseau local.

Exemple de liste d’autorisation avec nginx :

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Conteneurs sans privilèges, sans réseau et avec sockets UNIX

Si le démon d’inférence permet d’écouter sur un socket UNIX, privilégiez cette option à TCP et exécutez le conteneur dans un **espace de noms réseau isolé, sans connectivité réseau**.<sup>[[9]](#references)</sup>

L’exemple CUDA nécessite une spécification CDI NVIDIA générée et des autorisations sur les périphériques de l’hôte pour l’utilisateur associé au conteneur. Sélectionnez explicitement un seul GPU plutôt que de déléguer l’ensemble des GPU.<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` supprime l’exposition TCP/IP entrante et sortante et évite les auxiliaires en mode utilisateur dont les conteneurs sans privilèges auraient autrement besoin.
- Un socket UNIX permet d’utiliser les permissions et ACL POSIX sur le chemin du socket comme première couche de contrôle d’accès.
- `--userns=keep-id` et Podman sans privilèges réduisent l’impact d’une évasion du conteneur, car l’utilisateur root du conteneur n’est pas l’utilisateur root de l’hôte.
- Le montage des modèles en lecture seule réduit le risque de falsification des modèles depuis l’intérieur du conteneur.

Pour les déploiements persistants, les mêmes restrictions peuvent être définies sous forme d’unités Podman Quadlet. Si l’accès au GPU est délégué via l’interface CDI (Container Device Interface), limitez autant que possible la spécification de périphérique CDI plutôt que d’exposer tous les nœuds d’accélérateurs.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Réduction au minimum des nœuds de périphériques GPU

Pour l’inférence accélérée par GPU, les fichiers `/dev/nvidia*` constituent des surfaces d’attaque locales de grande valeur, car ils exposent de vastes gestionnaires `ioctl()` du pilote et des chemins potentiellement partagés de gestion de la mémoire GPU.<sup>[[1]](#references)</sup>

- Ne laissez pas `/dev/nvidia*` accessible en écriture à tous.
- Utilisez `NVreg_DeviceFileUID/GID/Mode` et des ACL pour les utilisateurs mappés pour `/dev/nvidia[0-9]*` et `/dev/nvidiactl`, mais définissez séparément les permissions sur `/dev/nvidia-uvm` et `/dev/nvidia-uvm-tools`, car le chemin de création de `nvidia-modprobe` ne lit pas ces paramètres du module.<sup>[[8]](#references)[[1]](#references)</sup>
- Mettez sur liste noire les modules inutiles tels que `nvidia_drm`, `nvidia_modeset` et `nvidia_peermem` sur les hôtes d’inférence sans interface graphique.
- Préchargez uniquement les modules nécessaires au démarrage, plutôt que de laisser l’environnement d’exécution les charger opportunément avec `modprobe` au lancement de l’inférence.

Exemple de fichier `/etc/modprobe.d/nvidia-devices.conf` pour les principaux nœuds de périphérique NVIDIA :<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Ne supposez pas que les paramètres du module ci-dessus renforcent la sécurité des nœuds UVM. Définissez séparément leur mode et les ACL pour les utilisateurs mappés au moyen d’une règle ou d’un service de création de périphériques, puis vérifiez les permissions effectives après les rechargements du pilote et les redémarrages.<sup>[[8]](#references)[[1]](#references)</sup>

Un point important à vérifier est **`/dev/nvidia-uvm`**. Même si la charge de travail n’utilise pas explicitement `cudaMallocManaged()`, les environnements d’exécution CUDA récents peuvent tout de même nécessiter `nvidia-uvm`. Comme ce périphérique est partagé et gère la mémoire virtuelle du GPU, considérez-le comme une surface d’exposition de données entre locataires. Si le backend d’inférence le prend en charge, un backend Vulkan peut constituer un compromis intéressant, car il peut éviter d’exposer `nvidia-uvm` au conteneur.<sup>[[1]](#references)</sup>

Pour en savoir plus sur les limites des espaces de noms et de l’accès aux périphériques, consultez [la sécurité des conteneurs](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Confinement LSM des processus de travail d’inférence

AppArmor/SELinux/seccomp doivent être utilisés comme défense en profondeur autour du processus d’inférence :<sup>[[1]](#references)</sup>

- N’autorisez que les bibliothèques partagées, les chemins des modèles, le répertoire des sockets et les nœuds de périphériques GPU réellement nécessaires.
- Refusez explicitement les capacités à haut risque telles que `sys_admin`, `sys_module`, `sys_rawio` et `sys_ptrace`.
- Laissez le répertoire du modèle en lecture seule et limitez les chemins accessibles en écriture aux seuls répertoires des sockets et du cache de l’environnement d’exécution.
- Surveillez les journaux de refus, car ils fournissent des données de télémétrie utiles à la détection lorsque le serveur de modèles ou une charge utile après exploitation tente de sortir du comportement attendu.

Exemple de règles AppArmor pour un processus de travail utilisant un GPU :

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Synacktiv - Analyse approfondie du déploiement d’un serveur LLM local à privilèges réduits](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [Fichier README du serveur llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlets Podman : podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Spécification de l’interface des périphériques de conteneurs (CDI) de la CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — activer par défaut la surveillance des slots avec une réponse limitée aux métriques](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — sérialisation des slots et contrôle en mode débogage](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — prise en charge de CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — initialisation des permissions des nœuds de périphérique et création d’UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Exécution de Podman — espaces de noms réseau et accès aux périphériques](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
