# <span class="translation-source-anchor" id="pcap-inspection"></span>Examen d’un fichier PCAP

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** et **PCAPNG** sont des formats de capture distincts ; **PCAPNG est un successeur flexible et extensible de PCAP**, mais sa prise en charge varie selon les outils. Si un outil ne peut pas lire le format PCAPNG, convertissez-le au format PCAP avec Wireshark ou un autre outil compatible.<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Outils en ligne pour les fichiers PCAP

- Si l’en-tête de votre fichier PCAP est **endommagé**, vous devriez essayer de le **réparer** à l’aide de : [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Extrayez des **informations** et recherchez des **logiciels malveillants** dans un fichier PCAP avec [**PacketTotal**](https://packettotal.com).<sup>[[19]](#references)</sup>
- Recherchez une **activité malveillante** avec [**www.virustotal.com**](https://www.virustotal.com) et [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Analyse complète d’un fichier PCAP depuis le navigateur dans** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>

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

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) traite les flux HTTP issus de fichiers PCAP, décompresse éventuellement les flux gzip, analyse les fichiers extraits avec YARA, écrit le fichier `report.txt` et peut enregistrer les fichiers correspondants dans un répertoire.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Analyse des malwares

Vérifiez si vous pouvez trouver une empreinte d’un logiciel malveillant connu :


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html) est un analyseur passif du trafic réseau et libre, utilisé comme système de surveillance de la sécurité réseau (NSM) et pour des analyses plus générales du trafic, notamment la mesure des performances et le dépannage.<sup>[[15]](#references)</sup>

Zeek génère des journaux structurés plutôt que des fichiers PCAP ; utilisez donc des outils d’analyse de journaux tels que `zeek-cut` pour les examiner.<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>Informations sur les connexions

Les exemples ci-dessous utilisent `zeek-cut` pour sélectionner des champs nommés dans les journaux TSV, puis des outils Unix standard pour classer et compter les connexions ; RITA peut également ingérer les journaux Zeek afin d’analyser les connexions de longue durée, les balises et les tunnels DNS.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

### <span class="translation-source-anchor" id="dns-info"></span>Informations DNS

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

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
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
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
- [15] [Qu’est-ce que Zeek ?](https://docs.zeek.org/en/master/about/what.html)
- [16] [Tutoriel sur les journaux Zeek](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [Dépôt RITA](https://github.com/activecm/rita)
- [18] [Documentation de `editcap` de Wireshark](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [Annonce de l’API de téléversement de PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
