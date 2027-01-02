# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Sécurité macOS et élévation de privilèges

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Les bases de macOS

Si macOS ne vous est pas familier, commencez par les bases et les références sur la réponse aux incidents, l’analyse des logiciels malveillants et les commandes répertoriées ci-dessous.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Fichiers et **autorisations spéciaux de macOS :**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- **Utilisateurs** courants de macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- L’**architecture** du **noyau**


{{#ref}}
mac-os-architecture/
{{#endref}}

- **Services réseau et protocoles courants de macOS**


{{#ref}}
macos-protocols.md
{{#endref}}

- **macOS open source :** [Apple Open Source](https://opensource.apple.com/) renvoie aux composants du système d’exploitation publiés via son [catalogue des versions](https://opensource.apple.com/releases/). Utilisez les liens GitHub du catalogue pour consulter le code source, plutôt que les anciennes URL `/source/...`.<sup>[[6]](#references)</sup>
  - Sélectionnez le tag de la version de macOS dans [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS), puis suivez le sous-module épinglé du composant pour examiner le code source publié pour cette version, au lieu de supposer que la branche `main` du composant lui correspond.<sup>[[7]](#references)</sup>
  - Pour des composants individuels comme [dyld](https://github.com/apple-oss-distributions/dyld), utilisez les **Tags** pour sélectionner une version et télécharger son archive **tar.gz** ou **zip** (par exemple, l’[archive du code source de dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Voir aussi l’[architecture du noyau XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM macOS

Dans les environnements d’entreprise, les systèmes macOS sont souvent gérés à l’aide de la gestion des appareils mobiles (MDM). Du point de vue d’un attaquant, il est donc utile de comprendre le fonctionnement du MDM :


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS – inspection, débogage et fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Protections de sécurité de macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Surface d’attaque

### <span class="translation-source-anchor" id="file-permissions"></span>Autorisations des fichiers

Si un **processus exécuté en tant que root écrit** dans un fichier contrôlable par un utilisateur, celui-ci pourrait exploiter cette situation pour **élever ses privilèges**.\
Cela peut se produire dans les situations suivantes :

- Le fichier utilisé a déjà été créé par un utilisateur (il lui appartient)
- Le fichier utilisé est accessible en écriture par l’utilisateur grâce à un groupe
- Le fichier utilisé se trouve dans un répertoire appartenant à l’utilisateur (celui-ci pourrait créer le fichier)
- Le fichier utilisé se trouve dans un répertoire appartenant à root, mais l’utilisateur peut y écrire grâce à un groupe (il pourrait créer le fichier)

Pouvoir **créer un fichier** qui va être **utilisé par root** permet à un utilisateur de **tirer parti de son contenu** , voire de créer des **liens symboliques ou physiques** pointant vers un autre emplacement.

Pour ce type de vulnérabilité, n’oubliez pas de **vérifier les installateurs `.pkg` vulnérables** :


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Gestionnaires d’extensions de fichiers et de schémas d’URL des applications

Les applications inattendues enregistrées pour des extensions de fichier ou des schémas d’URL peuvent offrir des surfaces d’attaque intéressantes ou permettre le détournement de gestionnaires.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Élévation de privilèges TCC / SIP sur macOS

Dans macOS, **les applications et les binaires peuvent disposer d’autorisations** leur permettant d’accéder à des dossiers ou à des réglages, ce qui leur confère davantage de privilèges qu’à d’autres.

Par conséquent, un attaquant souhaitant compromettre avec succès une machine macOS devra **élever ses privilèges TCC** (voire **contourner SIP**, selon ses besoins).

Ces privilèges sont généralement accordés au moyen des **autorisations** de signature de code ou via un accès approuvé par l’utilisateur et consigné dans les **bases de données TCC**. Certains privilèges peuvent également être hérités d’un processus parent, selon la chaîne de protection et d’exécution.<sup>[[5]](#references)</sup>

Suivez ces liens pour découvrir comment [**élever les privilèges TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**contourner TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), et comprendre comment [**SIP a été contourné**](macos-security-protections/macos-sip.md#sip-bypasses) par le passé.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Élévation de privilèges traditionnelle sur macOS

Du point de vue d’une équipe rouge, l’élévation des privilèges jusqu’à root est un autre objectif important. La page suivante présente les approches courantes :


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Conformité macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Réponse aux incidents sous OS X : scripts et analyse](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [L’art des logiciels malveillants sur Mac, vol. 1 - Analyse](https://taomm.org/)
- [3] [NicolasGrimonpont/Aide-mémoire - Commandes et outils de sécurité pour macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - Ressources sur la sécurité de macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - Sécurité locale de macOS : échapper au bac à sable et contourner TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source - Versions](https://opensource.apple.com/releases/)
- [7] [Apple Open Source - Distribution de macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Code source ouvert d’Apple - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Documentation GitHub - Téléchargement des archives du code source](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
