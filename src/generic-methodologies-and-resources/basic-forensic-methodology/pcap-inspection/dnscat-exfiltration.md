# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Analyse de PCAP DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Si vous disposez d’un PCAP contenant des données **exfiltrées par DNSCat** (sans chiffrement), vous pourrez peut-être récupérer le contenu exfiltré.

Pour la tâche distincte consistant à configurer un tunnel de commande et de contrôle DNSCat2, consultez [Le tunneling DNS avec DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Le décodage ci-dessous s’applique au trafic capturé non chiffré.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Décoder les requêtes client non chiffrées

Le [compte rendu de BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) a récupéré un PNG en décodant les étiquettes de requête, en ignorant les métadonnées de protocole et en supprimant les retransmissions. La comparaison des charges utiles adjacentes était un raccourci propre à cette capture, et non une réassemblage général du flux.<sup>[[2]](#references)</sup>

Pour un paquet **`MSG` non chiffré (`message_type = 0x01`)**, les 9 premiers octets décodés correspondent à `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) et `ack` (2), tous les champs multioctets étant en ordre réseau. Seuls les octets qui suivent cet en-tête constituent les données du flux. N'appliquez pas cette disposition à `SYN`, `FIN` ni aux corps chiffrés.<sup>[[1]](#references)[[4]](#references)</sup>

Commencez par isoler le trafic d'un seul client en suivant le [processus de filtrage Wireshark](wireshark-tricks.md#filters), puis indiquez ci-dessous le chemin de la capture et le domaine du tunnel. L'exemple Python 3 produit un **inventaire des blocs** séparé par des tabulations, conserve les charges utiles binaires sous forme hexadécimale et sélectionne les requêtes avec `DNS.qr == 0` plutôt que de déduire la direction de l'absence d'enregistrements de réponse.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3 : examiner les blocs MSG non chiffrés sans supprimer les retransmissions</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

Cet exemple suppose des messages DNS complets et la forme de requête `<encoded-data>.<domain>`. Les requêtes en mode direct peuvent plutôt utiliser `dnscat.<encoded-data>`. L'extraction des seules requêtes ne permet pas de récupérer les données serveur-client contenues dans les réponses DNS, dont l'encadrement dépend du type d'enregistrement.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Réassembler avant l'extraction

Des charges utiles identiques peuvent être valides à différents décalages dans le flux ; une déduplication basée uniquement sur le contenu peut donc corrompre un fichier récupéré.<sup>[[6]](#references)</sup> Utilisez plutôt les champs de session et de séquence du protocole :<sup>[[1]](#references)[[8]](#references)</sup>

- Gardez séparés chaque couple de points de terminaison/domaine, la durée de vie de chaque session et chaque direction. Utilisez l'échange `SYN` pour déterminer les numéros de séquence initiaux et les options de session.
- Placez les octets de charge utile à leurs décalages de séquence. Incrémentez la séquence attendue de la longueur de la charge utile, modulo 65536. Tenez compte du rebouclage au lieu de trier numériquement toutes les valeurs sur 16 bits, et marquez les plages manquantes au lieu de concaténer les données de part et d'autre des lacunes.
- Comparez les plages d'octets qui se chevauchent pour repérer les retransmissions. Conservez les contenus identiques situés à des décalages différents. Le `packet_id` aléatoire sert à éviter la mise en cache DNS, et non à ordonner ou dédupliquer le flux.
- Utilisez le `ack` de la direction opposée pour vérifier quels octets ont été acquittés. Distinguez les lacunes de capture des octets dont la livraison a été confirmée.

Lorsque le `SYN` du client comporte `OPT_COMMAND` (`0x20`), les données du flux réassemblé contiennent des paquets de commande : une longueur de 4 octets en ordre gros-boutiste (sans le champ de longueur), un `packed_id` de 2 octets, un `command_id` de 2 octets, puis des champs propres à la commande. Une commande peut s'étendre sur plusieurs paquets `MSG`. Une réponse `COMMAND_DOWNLOAD` (`0x0003`) transporte les octets du fichier après cet en-tête de commande ; analysez donc la longueur de la commande après le réassemblage du flux au lieu de retirer un autre en-tête fixe de chaque paquet DNS.<sup>[[7]](#references)</sup>

Pour les flux de console bruts ou d'autres artefacts intégrés, n'effectuez l'[extraction de fichiers](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) qu'après avoir reconstitué le flux. L'échantillon BSidesSF contenait une signature PNG après des métadonnées d'application supplémentaires, et non immédiatement après chaque en-tête DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Décodeur orienté texte

Le dépôt [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) fournit un utilitaire Python 3 qui extrait le texte lisible des noms de requête DNS pour un domaine donné. Il ignore les blocs dont le décodage UTF-8 échoue, filtre les caractères non imprimables et déduplique selon le contenu textuel. Par conséquent, **il ne s’agit pas d’un décodeur de flux binaire ou sensible aux séquences sans perte**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Documentation du protocole dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Compte rendu d’analyse forensique d’un PCAP DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Décodeur DNScat](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Analyseur et sérialiseur de paquets dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Référence de la couche DNS de Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [CTF BSidesSF – Guide DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Protocole de commande dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Gestion des sessions et bouclage des numéros de séquence de dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
