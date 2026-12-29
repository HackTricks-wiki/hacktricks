# <span class="translation-source-anchor" id="pcap-inspection"></span>Examen d’un fichier PCAP

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** et **PCAPNG** sont des formats de capture distincts ; **PCAPNG est un successeur flexible et extensible de PCAP**, mais sa prise en charge varie selon les outils. Si un outil ne peut pas lire les fichiers PCAPNG, convertissez-les au format PCAP avec Wireshark ou un autre outil compatible.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Outils en ligne pour les fichiers PCAP

- Si l’en-tête de votre fichier PCAP est **endommagé**, vous devriez essayer de le **réparer** à l’aide de : [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Extrayez des **informations** et recherchez des **logiciels malveillants** dans un fichier pcap avec [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Recherchez une **activité malveillante** avec [**www.virustotal.com**](https://www.virustotal.com) et [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Analyse complète d’un fichier PCAP depuis le navigateur dans** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Analyse complète de pcap/PCAPNG depuis le navigateur avec analyse locale** dans [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Extraire des informations

Les outils suivants sont utiles pour extraire des statistiques, des fichiers, etc.

### Wireshark

> [!TIP]
> **Si vous comptez analyser un fichier PCAP, vous devez absolument savoir utiliser Wireshark**

Vous trouverez quelques astuces pour Wireshark dans :


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Analyse de fichiers PCAP depuis le navigateur.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Framework Xplico

[**Xplico**](https://github.com/xplico/xplico) est un outil d’investigation réseau pour les systèmes de type Unix qui décode les fichiers PCAP et peut extraire les courriels via POP/IMAP/SMTP, le contenu HTTP, les appels VoIP SIP, les données FTP et les données TFTP.<sup>[[6]](#references)</sup>

**Installer**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Lancer**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Accédez à _**127.0.0.1:9876**_ avec les identifiants _**xplico:xplico**_

Créez ensuite un **nouveau dossier**, créez une **nouvelle session** dans ce dossier et **téléversez le fichier PCAP** .

### NetworkMiner

Comme Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) analyse le trafic PCAP pour en extraire des artefacts tels que des fichiers, des images, des courriels et des mots de passe, et regroupe les informations sur les hôtes ; sa version gratuite est principalement destinée à Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Vous pouvez télécharger [**NetWitness Investigator ici**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(il fonctionne sous Windows)**.\
L’éditeur décrit ce logiciel gratuit comme un outil interactif d’analyse des sessions réseau destiné au triage des activités malveillantes et propose actuellement d’y accéder par l’intermédiaire d’un formulaire de contact.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Les modules documentés de BruteShark peuvent extraire les identifiants de HTTP, FTP, Telnet, IMAP et SMTP, exporter les hachages d’authentification Kerberos, NTLM, CRAM-MD5 et HTTP-Digest pour Hashcat, cartographier les nœuds et les utilisateurs du réseau, extraire les requêtes DNS, reconstruire les sessions TCP/UDP et récupérer des fichiers.<sup>[[9]](#references)</sup>

### Capinfos

`capinfos`, l’outil de Wireshark, affiche par défaut un long rapport sur un fichier de capture.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` recherche des expressions régulières dans les charges utiles des paquets et accepte les filtres BPF ; `-I` lit un fichier de capture compatible avec pcap.<sup>[[11]](#references)</sup> L’exemple combine ces fonctionnalités pour rechercher une requête HTTP dans le trafic sélectionné.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Extraction de fichiers

L’utilisation de techniques courantes d’extraction de fichiers peut s’avérer utile pour récupérer des fichiers et des informations à partir du fichier pcap :


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Capture d’identifiants

Vous pouvez utiliser [PCredz](https://github.com/lgandx/PCredz) pour extraire des identifiants d’un fichier PCAP enregistré ou d’une interface en direct.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Recherche d’exploits et de logiciels malveillants

### Suricata

**Installation et configuration**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Vérification du fichier pcap**

L’option `-r` de Suricata relit un fichier PCAP en mode hors ligne ; dans cet exemple, `-k none` désactive la vérification des sommes de contrôle, `-v` augmente la verbosité des journaux et `-l` définit le répertoire des journaux.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Pour la configuration de l’interface en direct, la configuration IPS en ligne et la syntaxe des signatures, consultez [Installation et règles Suricata](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Le workflow PCAP hors ligne ci-dessus reste ici.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) traite les flux HTTP issus de fichiers PCAP, décompresse éventuellement les flux gzip, analyse les fichiers extraits avec YARA, écrit le fichier `report.txt` et peut enregistrer les fichiers correspondants dans un répertoire.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analyse des malwares

Vérifiez si vous pouvez trouver une empreinte d’un logiciel malveillant connu :


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Pour des journaux structurés plutôt qu’un PCAP, utilisez [Zeek et l’analyse des connexions avec RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) et [l’analyse des journaux DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Autres astuces d’analyse de fichiers pcap

Pour une capture contenant une **exfiltration DNSCat non chiffrée**, consultez [Décodage des requêtes DNSCat et récupération du flux](dnscat-exfiltration.md). La configuration du tunnel DNSCat est une tâche distincte.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Guide de l’utilisateur de Wireshark : ouvrir des fichiers de capture](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - service en ligne de réparation des fichiers pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Présentation de l’API VirusTotal v3](https://docs.virustotal.com/reference/overview)
- [4] [Analyse hybride](https://www.hybrid-analysis.com/)
- [5] [Analyseur PCAP A-Packets](https://apackets.com/)
- [6] [Xplico - À propos](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Version gratuite de NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Dépôt BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Manuel de `capinfos` de Wireshark](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Documentation de ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Dépôt PCredz](https://github.com/lgandx/PCredz)
- [13] [Options de ligne de commande de Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Dépôt YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Documentation de Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Annonce de l’API de téléversement PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
