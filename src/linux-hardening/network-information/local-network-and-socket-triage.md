# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Triage du réseau local et des sockets

{{#include ../../banners/hacktricks-training.md}}

Après avoir obtenu un shell sur un hôte Linux, les cibles réseau les plus utiles ne sont souvent pas exposées à l’extérieur. Les services accessibles uniquement via la boucle locale, les réseaux veth, les sockets Unix, les écouteurs temporaires, les captures de paquets et les règles de pare-feu locales peuvent exposer des identifiants ou des surfaces d’attaque accessibles uniquement en local.

Cette page porte sur des techniques pratiques de post-exploitation locale, et non sur les tests d’intrusion réseau à distance en général. Consultez [Informations réseau](./) pour les workflows associés.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Énumération de la boucle locale et des services locaux

Commencez par identifier les services en écoute, leurs adresses de liaison et le processus qui les détient, lorsque les permissions le permettent.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Motifs importants :

- `127.0.0.1:<port>` ou `[::1]:<port>` : accessibles uniquement depuis l’hôte par défaut.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>` : accessible sur toutes les interfaces IPv4, sauf filtrage.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` ou `192.168.0.0/16` sur `veth*`, `docker*`, `br-*`, `cni*` : probablement des réseaux de conteneurs ou de lab local.<sup>[[23]](#references)[[24]](#references)</sup>
- Sockets Unix dans `/run`, `/var/run`, `/tmp` ou des répertoires d’application : interfaces IPC locales.<sup>[[5]](#references)</sup>

Pour le problème historique d’analyse du socket [snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), examinez le démon en cours d’exécution, son socket d’API local et la révision du paquet ou du snap installé en les comparant au correctif de cette distribution. Le bogue concernait la validation par snapd de l’adresse du socket d’un pair, et non `snap-confine` ; un fichier `snap-confine` set-user-ID ou une chaîne de version amont ne suffit pas à établir l’exposition. Ubuntu a fourni des correctifs dans des versions de paquets propres à chaque version de la distribution, et snapd a pu être actualisé depuis un snap indépendamment du paquet de la distribution. Confirmez la version réellement exécutée et l’accessibilité du socket local avant d’évaluer la frontière de l’API privilégiée. L’énumération passive ne doit ni envoyer de requête de socket conçue spécialement ni installer de snap.

Un écouteur sur la boucle locale lancé via [`socat` avec `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) peut transmettre les entrées du client local à un programme distinct. Avant de considérer un service personnalisé appartenant à root comme une piste d’escalade de privilèges, recoupez la commande de l’écouteur, le chemin de l’exécutable, l’identité effective du processus enfant, l’accessibilité locale et l’authentification. Une faille de sûreté mémoire ou un chemin dangereux entre les entrées et une commande nécessite des éléments propres au binaire et à sa version ; le numéro de port, le processus `socat` ou le propriétaire root ne suffisent pas à l’établir. L’énumération passive doit s’arrêter aux métadonnées des processus, des sockets et des fichiers, sans envoyer d’entrée au service.

Un maître Salt local peut écouter sur les ports TCP 4505 et 4506, y compris sur la boucle locale ou sur un port hôte publié par un conteneur. Les [notes de version 3000.2 de Salt](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) décrivent une faille permettant l’accès à des méthodes sans authentification, CVE-2020-11651, corrigée dans les versions amont 2019.2.4 et 3000.2. Avant de considérer ce service comme une piste d’escalade, recoupez l’écouteur avec le processus `salt-master` réel, l’interface accessible, le paquet installé et les correctifs du fournisseur, ainsi que son identité effective dans le conteneur ou sur l’hôte ; un port ou une version amont ne constitue pas une preuve. Si un maître s’exécute dans un conteneur, l’impact sur les privilèges root de l’hôte constitue une frontière distincte : vérifiez qu’un socket d’API du runtime de l’hôte utilisable est monté et accessible depuis ce conteneur. Pour déterminer l’exposition, l’énumération passive ne doit ni interroger le serveur de requêtes Salt ni créer de conteneur. Consultez la [documentation des ports de Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) et le [triage de l’API d’exécution](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Cartographiez les ports locaux à l’aide de sondes légères.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Utilisez `nmap` localement lorsqu’il est disponible.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Services activés par socket et accès réseau hérité

Un écouteur géré par systemd peut démarrer un service actuellement inactif à la première connexion. N’écartez pas un point de terminaison simplement parce que son démon est absent de `ps`.<sup>[[29]](#references)</sup>

Associez les adresses des sockets aux unités qu’elles activent. `--all` inclut les unités socket inactives ; corrélez donc la liste avec `ActiveState` et les écouteurs actifs. La commande du gestionnaire utilisateur couvre le gestionnaire de l’utilisateur actuel, et non les sockets de tous les utilisateurs.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Remplacez `app.socket` par une unité découverte et suivez sa cible `ACTIVATES`/`Triggers`. Avec `Accept=yes`, examinez le modèle `app@.service` correspondant et toute instance active, au lieu de supposer qu’il s’agit de `app.service`.<sup>[[29]](#references)</sup> Lisez les deux fichiers d’unité et leurs fichiers complémentaires avec `cat`, puis comparez les propriétés chargées avec `show` : les fichiers modifiés sans rechargement du gestionnaire peuvent différer de la configuration chargée.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Recherchez les contrôles appliqués à la mauvaise frontière :

- **`PrivateNetwork=yes` sur le service :** les sockets d’activation proviennent normalement de l’espace de noms réseau de l’hôte et restent utilisables par le service isolé. Effectuez le test depuis l’espace de noms du socket, et non depuis la boucle locale privée du service ; vérifiez si l’unité socket elle-même sélectionne un autre espace de noms.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` sur le service :** cela n’interdit pas l’utilisation d’un socket TCP hérité. Cette restriction concerne la création de sockets, pas l’utilisation des descripteurs issus de l’activation par socket.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` uniquement sur le service :** sa liste de contrôle des accès IP ne filtre pas les descripteurs reçus par activation par socket. Examinez les listes d’autorisation et de refus propres à l’unité socket ainsi que celles de ses tranches parentes avant de conclure que le point de terminaison est bloqué. Ces filtres IP ne s’appliquent pas aux sockets Unix.<sup>[[32]](#references)</sup>

Après avoir identifié un écouteur HTTP, testez son accessibilité avec le compte ayant servi de point d’appui, sans modifier les unités ni les règles du pare-feu. La requête peut activer le service.<sup>[[29]](#references)</sup> Désactivez l’utilisation d’un proxy pour ce test direct et limitez sa durée.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Une réponse établit l’accessibilité, mais ne donne pas l’autorisation d’effectuer des opérations d’API privilégiées. Poursuivez avec [l’interaction avec un socket Unix](#unix-socket-interaction-and-command-injection) ou [l’injection de commandes via un socket](socket-command-injection.md), selon le cas. Les [unités service/socket modifiables](../interesting-files-permissions/write-to-root.md#service--socket-files) constituent une autre voie d’élévation de privilèges.

Ubuntu 24.04 LTS est un exemple concret de configuration d’écouteur générée : son générateur de sockets SSH déduit les paramètres de port et d’adresse de la configuration du démon SSH. Examinez les fichiers complémentaires des sockets et les écouteurs chargés plutôt que de vous fier uniquement au fichier de configuration du démon.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Sous-réseaux veth et de conteneurs cachés

Les environnements conteneurisés ou de laboratoire exposent souvent des services uniquement sur un pont réseau ou un sous-réseau veth. Énumérez les interfaces et les routes avant de supposer qu’un service est inaccessible.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Repérez les sous-réseaux locaux probables.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Sondez avec précaution un sous-réseau découvert.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Cette technique est utile lorsqu’un panneau Web, un point de terminaison de débogage ou un service auxiliaire est masqué aux analyses externes, mais accessible depuis l’hôte compromis ou le réseau du conteneur.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Jetons de service Notebook entre différents utilisateurs

Un service Notebook en boucle locale peut s’authentifier à l’aide d’un jeton de démarrage affiché dans la sortie de son processus. Si cette sortie est redirigée vers un journal lisible par un autre compte local, le jeton peut franchir une frontière entre utilisateurs et permettre l’exécution de code avec le compte du serveur Notebook. Avant de considérer un chemin de journal comme une piste d’élévation de privilèges, recoupez le propriétaire du processus à l’écoute, la destination et les permissions du journal, la configuration actuelle du jeton et les contrôles d’accès à Notebook. Répertoriez les métadonnées des journaux lors de l’énumération passive ; n’affichez pas les jetons et ne vous connectez pas au service dans le seul but de classifier l’hôte.

Un service Jupyter Lab peut également exposer son jeton dans un `ExecStart` systemd lisible ou dans la ligne de commande du processus en cours (`ps auxww`), et pas seulement dans les journaux de démarrage. Dans l’exemple rapporté, `User=analyst` et `--ServerApp.token` indiquaient à la fois l’identifiant et le compte associé à un écouteur sur `127.0.0.1:8888`. Avec un accès à l’hôte, le jeton et `ssh -L 8888:127.0.0.1:8888 user@host` ont permis d’accéder au Terminal de Jupyter Lab en tant qu’utilisateur du service. Vérifiez ensemble l’utilisateur effectif de l’unité, les arguments du processus, l’écouteur et la validité du jeton ; la liaison à l’interface de boucle locale ne constitue pas à elle seule une frontière d’autorisation.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Pivot local avec socat ou SSH

Si un service est lié à l’interface de boucle locale, exposez-le via un canal autorisé plutôt que de modifier le service lui-même.

Transférez un service HTTP local uniquement à l’aide de SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Faites transiter un port local avec `socat` si vous disposez déjà d’un accès shell.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Transférez un socket Unix vers TCP pour des tests locaux.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Cela n’exploite rien en soi. Cela rend une surface locale accessible depuis vos outils afin que vous puissiez interagir avec elle comme avec un service ordinaire.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Récupération de bannières et protocoles simples

Tous les services ne sont pas HTTP. De nombreux services locaux divulguent suffisamment d’informations dans une bannière ou via un protocole à une seule ligne.

Sondes de base.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Vérification HTTP sans navigateur.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Pour TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

L’objectif est d’identifier le protocole, le mécanisme d’authentification, la version et de déterminer si le service fait confiance aux clients locaux.

Pour un écouteur aiohttp, examinez sa configuration des routes statiques ainsi que sa version. CVE-2024-23334 concerne aiohttp antérieur à la version 3.9.2 lorsqu’une route statique active `follow_symlinks=True` : les requêtes vers cette route peuvent lire des fichiers situés en dehors de la racine statique. Si le service s’exécute en tant que root, il peut exposer des fichiers lisibles par root, à condition que la route soit accessible. Une bannière de version ou une liaison en boucle locale ne suffit pas à établir la configuration vulnérable ou l’accès aux fichiers.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Capture du trafic en boucle locale

Le trafic local peut révéler des en-têtes, des jetons Bearer, des identifiants d’authentification Basic ou des secrets propres à l’application.<sup>[[17]](#references)[[25]](#references)</sup> Effectuez des captures uniquement dans des environnements autorisés.

Capturez le trafic HTTP en boucle locale.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Capturez le trafic d’un service local spécifique.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Décodez l’authentification Basic à partir d’un en-tête capturé ou journalisé.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Chaînes utiles à rechercher dans les captures texte :

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Journalisation des clés TLS

Si vous pouvez contrôler l’environnement du processus client dans un labo, `SSLKEYLOGFILE` peut rendre les sessions TLS déchiffrables dans Wireshark ou avec des outils compatibles.<sup>[[19]](#references)[[20]](#references)</sup> C’est utile pour comprendre le trafic HTTPS local sans attaquer TLS lui-même.

Lancez un client avec la journalisation des clés activée.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Capturez le trafic en même temps.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Chargez ensuite `/tmp/tls.pcap` et `/tmp/sslkeys.log` dans Wireshark. Cela ne fonctionne que si la bibliothèque cliente prend en charge la journalisation des clés de type NSS et que vous pouvez définir l’environnement avant l’établissement de la connexion.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interaction avec les sockets Unix et injection de commandes

Les sockets Unix sont des points de terminaison IPC locaux.<sup>[[5]](#references)</sup> Ils peuvent exposer des API HTTP, des protocoles personnalisés ou des gestionnaires de commandes non sécurisés.<sup>[[12]](#references)[[14]](#references)</sup>

Un socket appartenant à root avec un droit d’écriture pour le groupe constitue une frontière d’autorisation, et non une vulnérabilité en soi. Comparez son groupe et son mode avec ceux du compte actuel, identifiez le processus en écoute et examinez ce que ce processus accepte des clients avant d’évaluer le risque. En particulier, un service privilégié qui exécute le PHP soumis peut franchir une seconde frontière s’il fait également confiance à un chemin `php.ini` choisi par l’appelant ou lui permet de modifier `disable_functions` ou `open_basedir` ; examinez la configuration effective et le processus de validation du service. Le [guide de configuration PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) explique ces directives. Les seules métadonnées du socket ne permettent pas d’établir l’exécution de code.

Recherchez les sockets.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interagissez avec HTTP via un socket Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interagissez avec un socket brut.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Si des données de socket contrôlées par l’utilisateur sont transmises à un shell ou à un utilitaire privilégié, cela peut entraîner une injection de commandes.<sup>[[26]](#references)</sup> Pour un exemple ciblé, consultez [Injection de commandes via un socket](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Examen de nftables et modification autorisée des règles

Les règles du pare-feu local peuvent expliquer pourquoi un service est visible localement mais bloqué à distance, ou pourquoi un port élevé semble inaccessible depuis une interface.<sup>[[22]](#references)</sup>

Examinez les règles.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Recherchez les règles qui bloquent le trafic vers un port cible.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Dans un laboratoire autorisé, supprimez une règle de blocage précise à l’aide de son identifiant.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Préférez supprimer la règle exacte à l’aide de son identifiant plutôt que de vider des tables entières. La méthode consiste à identifier le filtre précis à l’origine du comportement et à ne modifier que cette règle.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Flux de travail rapide

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Donnez la priorité aux services accessibles uniquement en local, exécutés avec des privilèges élevés, exposant des fonctions d’administration ou de débogage, ou faisant confiance aux clients du loopback ou du réseau de conteneurs.



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [ss(8) — page de manuel Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — page de manuel Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — page de manuel Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291 : architecture d’adressage de la version 6 du protocole IP](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — page de manuel Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Redirections (manuel de référence de Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [Invocation de timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Techniques d’analyse des ports (guide de référence Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Découverte des hôtes (guide de référence Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Spécification des ports et ordre de balayage (guide de référence Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — page de manuel Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — page de manuel Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — page de manuel OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — documentation OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — page de manuel Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617 : le mécanisme d’authentification HTTP « Basic »](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [Invocation de base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Documentation OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki Wireshark](https://wiki.wireshark.org/tls)
- [21] [Guide de l’utilisateur Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Manuel de nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Attribution d’adresses pour les réseaux privés (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — page de manuel Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Cadre d’autorisation OAuth 2.0 : utilisation des jetons porteurs (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78 : neutralisation incorrecte des éléments spéciaux utilisés dans une commande du système d’exploitation](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Avis du responsable d’aiohttp : traversée de routes statiques avec follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB : DevHub — jeton Jupyter exposé par systemd et les arguments du processus](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — configuration d’unité de socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — examiner les unités, les sockets et les propriétés chargées](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — espaces de noms réseau et restrictions des familles d’adresses](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — listes d’accès IP des sockets et des services](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu : SSHd utilise désormais l’activation par socket](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit : paramètre RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
