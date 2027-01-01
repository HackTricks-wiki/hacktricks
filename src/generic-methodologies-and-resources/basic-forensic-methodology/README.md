# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Méthodologie de base en criminalistique numérique

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Choisir selon le type de preuve

Utilisez la section **Informatique légale** dans la navigation du livre, ou choisissez un point de départ correspondant aux preuves dont vous disposez. Les sections ci-dessous renvoient également vers des artefacts propres à chaque plateforme et vers l’analyse des logiciels malveillants.

| Preuve ou tâche | Commencer ici |
| --- | --- |
| Appareil ou image disque à acquérir | [Acquisition et vérification d’images](image-acquisition-and-mount.md#acquisition) |
| Image à monter pour examen | [Montage d’images et gestion des systèmes de fichiers hostiles](image-acquisition-and-mount.md#mount) |
| Acquisition de la mémoire du système en cours d’exécution | [Points d’entrée de l’acquisition de mémoire par plateforme](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Image mémoire | [Analyse de vidages mémoire et Volatility](memory-dump-analysis/README.md#volatility) |
| Petit vidage sur incident | [Examen des rapports d’incident Minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Capture réseau | [Examen de fichiers PCAP et extraction d’informations](pcap-inspection/README.md#extract-information) |
| Journaux Zeek | [Analyse des journaux de connexion et DNS de Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Système de fichiers, application ou éléments de preuve du Registre Windows | [Catalogue des artefacts Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Journaux des événements Windows (EVTX) | [Emplacements des journaux, visionneuses et analyse des événements](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Journaux et historiques du système et de l’authentification Linux | [Fichiers journaux et artefacts d’historique Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Journaux systemd ou enregistrements d’audit Linux | [Conservation du journal, inspection hors ligne et filtrage](linux-log-analysis.md#systemd-journal-triage-journalctl) ; [attribution par auditd et recherches par clé](linux-log-analysis.md#audit-framework-triage-auditd) |
| Modifications de fichiers ou dérive de la référence | [Surveillance de l’intégrité des fichiers (FIM) et comparaison à la référence](file-integrity-monitoring.md#baseline) |
| Artefact d’application récupéré ou de format de fichier | [Examen spécifique aux logiciels et aux types de fichiers](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Créer et monter une image


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Analyse des malwares

Ce n’est **pas nécessairement la première étape à effectuer une fois l’image obtenue**. Mais vous pouvez utiliser ces techniques d’analyse de logiciels malveillants de manière indépendante si vous disposez d’un fichier, d’une image de système de fichiers, d’une image mémoire, d’un fichier PCAP… Il est donc utile de **garder ces actions à l’esprit** :


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Examiner une image

si l’on vous fournit une **image forensique** d’un appareil, vous pouvez commencer par **analyser les partitions et le système de fichiers** utilisés et **récupérer** les **fichiers potentiellement intéressants** (y compris ceux qui ont été supprimés). Découvrez comment dans :


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Selon les systèmes d’exploitation utilisés, et même la plateforme, il faut rechercher différents artefacts intéressants :


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Pour l’acquisition de données depuis un appareil Android verrouillé et la création d’images mémoire, consultez [l’analyse forensique d’Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Examen approfondi de types de fichiers et de logiciels spécifiques

Si vous avez un **fichier** très **suspect**, alors **selon le type de fichier et le logiciel** qui l’a créé, plusieurs **astuces** peuvent être utiles.\
Consultez la page suivante pour découvrir quelques astuces intéressantes :


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Pour une image, un fichier audio, un document ou un autre fichier récupéré susceptible de dissimuler des données, utilisez le [flux de travail de triage en stéganographie](../../stego/workflow/README.md#quick-triage-checklist) avant l’extraction propre à chaque format.

Je tiens à mentionner tout particulièrement la page :


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Examen d’un vidage mémoire


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Examen d’un fichier PCAP


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Techniques d’anti-analyse forensique**

Gardez à l’esprit la possibilité de recourir à des techniques d’anti-analyse forensique :


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Surveillance de l’intégrité des fichiers et bases de référence


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Références

{{#include ../../banners/hacktricks-training.md}}
