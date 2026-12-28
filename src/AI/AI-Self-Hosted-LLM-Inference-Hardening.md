# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Renforcement de l’inférence LLM auto-hébergée

{{#include ../banners/hacktricks-training.md}}

L’exécution d’un serveur LLM local pour des données confidentielles présente une surface d’attaque différente de celle des API hébergées dans le cloud : les points de terminaison d’inférence et de débogage peuvent divulguer des invites, la pile de services expose généralement un proxy inverse, et les nœuds de périphériques GPU donnent accès à de vastes surfaces `ioctl()`. Si vous évaluez ou déployez un service d’inférence sur site, examinez au minimum les points suivants.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Fuite d’invites via les points de terminaison de débogage et de surveillance

Traitez l’API d’inférence comme un **service sensible multi-utilisateur**. Les routes de débogage ou de surveillance peuvent exposer le contenu des invites, l’état des emplacements, les métadonnées du modèle ou des informations sur les files d’attente internes. Dans `llama.cpp`, le point de terminaison `/slots` est particulièrement sensible, car il expose l’état de chaque emplacement et est uniquement destiné à l’inspection et à la gestion des emplacements.<sup>[[1]](#references)</sup>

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

Si le démon d’inférence peut écouter sur un socket UNIX, privilégiez cette option à TCP et exécutez le conteneur avec **aucune pile réseau** :<sup>[[1]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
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
- Limitez l’accès à `nvidia`, `nvidiactl` et `nvidia-uvm` à l’aide de `NVreg_DeviceFileUID/GID/Mode`, de règles udev et d’ACL, afin que seul l’UID mappé du conteneur puisse les ouvrir.
- Mettez sur liste noire les modules inutiles tels que `nvidia_drm`, `nvidia_modeset` et `nvidia_peermem` sur les hôtes d’inférence sans interface graphique.
- Préchargez uniquement les modules nécessaires au démarrage, plutôt que de laisser l’environnement d’exécution les charger opportunément avec `modprobe` au lancement de l’inférence.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Un point important à vérifier est **`/dev/nvidia-uvm`**. Même si la charge de travail n’utilise pas explicitement `cudaMallocManaged()`, les environnements d’exécution CUDA récents peuvent tout de même nécessiter `nvidia-uvm`. Comme ce périphérique est partagé et gère la mémoire virtuelle du GPU, considérez-le comme une surface d’exposition de données entre locataires. Si le backend d’inférence le prend en charge, un backend Vulkan peut constituer un compromis intéressant, car il peut éviter d’exposer `nvidia-uvm` au conteneur.<sup>[[1]](#references)</sup>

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

{{#include ../banners/hacktricks-training.md}}
