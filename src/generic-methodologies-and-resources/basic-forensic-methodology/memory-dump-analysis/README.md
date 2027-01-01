# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Analyse de vidage mémoire

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Choisir selon les preuves ou la tâche

Choisissez une voie d’analyse pour les éléments de preuve dont vous disposez déjà, ou consultez les liens d’acquisition propres à la plateforme. Les prérequis et les limites de la collecte sont indiqués pour chaque procédure.

| Preuve ou tâche | Commencer ici |
| --- | --- |
| Image mémoire système acquise | [Présentation de Volatility](#volatility) et [Symboles et profils de système d’exploitation](volatility-cheatsheet.md#os-profiles) |
| Petit vidage sur incident | [Examen des rapports d’incident Minidump](#mini-dump-crash-report) |
| Acquérir la mémoire d’un système Linux en cours d’exécution | [Acquisition avec LiME, en-têtes de noyau correspondants et formats de sortie](../linux-forensics.md#memory-dump) |
| Acquérir la mémoire physique d’un appareil Android | [Acquisition avec LiME et prérequis liés à l’appareil et au noyau](../android-forensics.md#memory) |
| Acquérir la mémoire physique d’un ancien Mac Intel pris en charge | [Procédure osxpmem et limitations des versions modernes de macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Capturer le vidage mémoire d’un processus macOS | [Vidage de processus avec LLDB et prérequis d’attachement](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Capturer ou examiner un instantané du tas/de la mémoire virtuelle sous macOS | [Capture `.memgraph`, examen hors ligne et triage différentiel](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility est un framework open source d’analyse de vidages mémoire**. Cet outil Python analyse les vidages provenant de sources externes ou de machines virtuelles VMware, et identifie des données telles que les processus et les mots de passe en fonction du profil du système d’exploitation concerné. Il peut être étendu à l’aide de modules d’extension, ce qui le rend très polyvalent pour les investigations forensiques.<sup>[[1]](#references)[[2]](#references)</sup>

[**Consultez ici un aide-mémoire**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Rapport de plantage mini dump

Lorsque le dump est de petite taille (quelques Ko, voire quelques Mo), il peut s’agir d’un rapport de plantage mini dump plutôt que d’un dump mémoire complet.<sup>[[3]](#references)</sup>

![Volatility - Rapport de plantage mini dump : petit fichier dump identifié comme un rapport de plantage Mini DuMP](<../../../images/image (532).png>)

Si Visual Studio est installé, vous pouvez ouvrir ce fichier pour afficher des informations de base telles que le nom du processus, l’architecture, les détails de l’exception et les modules chargés :<sup>[[4]](#references)</sup>

![Volatility - Rapport de plantage mini dump : si Visual Studio est installé, vous pouvez ouvrir ce fichier et consulter quelques informations de base, comme le nom du processus, l’architecture, les informations sur l’exception et...](<../../../images/image (263).png>)

Vous pouvez également examiner l’exception et consulter le désassemblage du module.<sup>[[4]](#references)</sup>

![Panneau Actions de Visual Studio pour un minidump, avec des options pour déboguer en mode natif et définir les chemins des symboles](<../../../images/image (142).png>)

![Désassemblage par Visual Studio des instructions de l’exception du minidump](<../../../images/image (610).png>)

Quoi qu’il en soit, Visual Studio n’est pas le meilleur outil pour effectuer une analyse approfondie du dump.

Vous devriez l’**ouvrir** avec **IDA** ou **Radare** pour l’examiner en **profondeur**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Éléments PCAP associés

Commencez par **rechercher** des **logiciels malveillants** dans le pcap. Utilisez les **outils** mentionnés dans [**Analyse des logiciels malveillants**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Framework Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Utilisation de Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Fichiers Minidump](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Utiliser des fichiers dump dans le débogueur Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
