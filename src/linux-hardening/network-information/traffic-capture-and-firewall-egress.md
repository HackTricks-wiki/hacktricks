# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Capture du trafic, pare-feu et triage des flux sortants

{{#include ../../banners/hacktricks-training.md}}

Après avoir repéré les [services en écoute locaux et les sockets Unix](local-network-and-socket-triage.md), examinez les interfaces qui transportent leur trafic ainsi que les règles de pare-feu ou de proxy qui influent sur leur accessibilité. Un service limité à la boucle locale peut transporter des en-têtes HTTP sensibles même s’il n’est pas accessible depuis un autre hôte.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Vérifier les autorisations de capture et choisir une interface

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` peut disposer des capacités nécessaires à la capture de paquets même si l’utilisateur actuel n’a pas accès à sudo. Vérifiez les capacités réelles de l’exécutable et les autorisations de groupe. Capturez uniquement l’interface nécessaire, pendant la durée utile et avec le filtre approprié ; une capture peut contenir des identifiants ou des données personnelles.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` reconstitue les flux TCP en clair ; `tshark` peut filtrer une capture et en extraire des champs. Pour le trafic TLS, le déchiffrement nécessite les clés du point de terminaison ou un client compatible configuré avec `SSLKEYLOGFILE` avant la connexion. La [page de triage du réseau local](local-network-and-socket-triage.md#tls-key-logging) présente cette procédure. Ne considérez pas une capture chiffrée comme du texte en clair lisible.

Les artefacts d’incident stockés peuvent modifier cette évaluation. Un [core dump Linux est une image de la mémoire d’un processus](https://man7.org/linux/man-pages/man5/core.5.html), qui peut conserver une clé de session ; si un dump lisible et une capture de paquets proviennent du même processus et de la même session, un analyste peut être en mesure de déchiffrer ce trafic. Commencez par inventorier les chemins et les autorisations des artefacts, puis vérifiez séparément l’identité du processus, l’heure de capture, le protocole et le format de la clé. Un trafic déchiffré ou une archive récupérée constitue une piste de divulgation, pas la preuve qu’un autre compte y a accès : tout fragment de clé SSH doit encore être reconstitué, associé à la clé publique correspondante et accepté par la politique SSH de ce compte. Évitez d’inclure le contenu des dumps mémoire ou les charges utiles des captures dans des résultats d’énumération largement diffusés.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Identifier les couches du pare-feu

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` et `iptables` peuvent être exposés par des interfaces propres à la distribution, telles qu’UFW ou firewalld. Consultez les règles actives et la configuration persistante de l’interface ; une règle visible sous une forme donnée peut avoir été générée par un autre outil. Examinez l’interface, la direction, la source, la destination, le protocole, le port et l’état de la connexion avant d’attribuer le blocage d’un service à une règle particulière. Pour un exemple ciblé, consultez la [revue des règles nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes).

Pour la référence des règles, consultez [les chaînes iptables, le filtrage et la persistance](iptables-and-suricata.md#iptables). Pour l’installation d’IDS/IPS, la configuration en ligne et les signatures, consultez [la configuration et les règles de Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Tester les flux sortants et le comportement du proxy

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Distinguez les échecs DNS des échecs TCP, TLS ou du proxy. Testez la destination et le protocole précis pertinents pour l’évaluation ; l’accessibilité par ICMP ne signifie pas que TCP ou UDP est autorisé. Si un proxy est configuré, comparez la requête censée passer par le proxy à une requête visant la même cible et soumise aux règles `no_proxy` applicables. Une redirection de port locale peut également rendre un service de boucle locale accessible ailleurs ; examinez donc les services en écoute actifs et les tunnels SSH lorsque la configuration du pare-feu ne concorde pas avec l’exposition observée.
{{#include ../../banners/hacktricks-training.md}}
