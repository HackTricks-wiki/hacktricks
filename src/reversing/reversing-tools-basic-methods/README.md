# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Outils de rétro-ingénierie et méthodes de base

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Outils de rétro-ingénierie basés sur ImGui

Software:

- ReverseKit : [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Automatisation de WinDbg en mode utilisateur

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Analyse des macros de documents Office

Pour les documents Office suspects, examinez [le code superflu des macros VBA et les contrôles UserForm masqués](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Flux de contrôle piloté par les exceptions Windows

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Débogage du noyau Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Décompilateur Wasm / compilateur Wat

Online:

- Utilisez [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) pour **décompiler** du wasm (binaire) en wat (texte clair)
- Utilisez [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) pour **compiler** du wat en wasm
- Vous pouvez également essayer [web-wasmdec](https://wwwg.github.io/web-wasmdec/) pour la décompilation.

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Bytecode mis en cache de Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Charges utiles virtualisées et machines virtuelles personnalisées

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Décompilateur .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek est un décompilateur qui **décompile et examine plusieurs formats**, notamment les **bibliothèques** (.dll), les **fichiers de métadonnées Windows** (.winmd) et les **exécutables** (.exe). Une fois décompilé, un assembly peut être enregistré en tant que projet Visual Studio (.csproj).

L'avantage, c'est que si le code source perdu doit être restauré à partir d'un assembly hérité, cette opération peut faire gagner du temps. De plus, dotPeek offre une navigation pratique dans le code décompilé, ce qui en fait l'un des outils parfaits pour **l'analyse d'algorithmes Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Grâce à son modèle de modules complémentaires complet et à son API qui permet d'adapter l'outil à vos besoins exacts, .NET Reflector fait gagner du temps et simplifie le développement. Voici un aperçu des nombreux services de rétro-ingénierie fournis par cet outil :

- Donne un aperçu de la circulation des données dans une bibliothèque ou un composant
- Donne un aperçu de l'implémentation et de l'utilisation des langages et frameworks .NET
- Repère les fonctionnalités non documentées et non exposées afin de tirer davantage parti des API et technologies utilisées.
- Repère les dépendances et les différents assemblys
- Localise précisément les erreurs dans votre code, les composants tiers et les bibliothèques.
- Permet de déboguer le code source de tout le code .NET avec lequel vous travaillez.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) et [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Extension ILSpy pour Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode) : vous pouvez l’utiliser sur n’importe quel système d’exploitation (vous pouvez l’installer directement depuis VSCode, sans avoir besoin de télécharger le dépôt Git. Cliquez sur **Extensions** et **recherchez ILSpy**).\
Si vous devez **décompiler**, **modifier** et **recompiler** à nouveau, vous pouvez utiliser [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) ou un fork activement maintenu de celui-ci, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Clic droit -> Modifier la méthode** pour changer quelque chose dans une fonction).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Inspection managée sans exécution avec REA

**REA** peut inspecter les métadonnées PE/CLI et le CIL sans charger l’assembly. Commencez par identifier l’artefact, puis inspectez les membres et les limites natives déclarées ; cette méthode est utile pour examiner les appels suspects avant d’utiliser un décompilateur ou d’exécuter le programme.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Pour comparer les versions, `compare_managed_members` utilise l’identité brute du CIL et des signatures ainsi que des empreintes d’instructions décodées, plutôt que de considérer les jetons de métadonnées comme stables d’une compilation à l’autre. Une déclaration P/Invoke ne prouve pas que du code natif a été exécuté ; `verify_managed_native_boundaries` nécessite une exportation native ou une preuve de fonction correspondante pour vérifier cette limite. Conservez le condensat de l’artefact, le MVID et les correspondances non résolues avec le résultat.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Journalisation avec DNSpy

Pour que **DNSpy consigne des informations dans un fichier**, vous pouvez utiliser cet extrait de code :

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Débogage avec DNSpy

Pour déboguer du code avec DNSpy, vous devez :

Tout d’abord, modifiez les **attributs de l’assembly** liés au **débogage** :

![Journalisation avec DNSpy - Débogage avec DNSpy : tout d’abord, modifiez les attributs de l’assembly liés au débogage](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Puis cliquez sur **Compiler** :

![Journalisation avec DNSpy - Débogage avec DNSpy : puis cliquez sur Compiler](<../../images/image (314) (1).png>)

Enregistrez ensuite le nouveau fichier via _**Fichier >> Enregistrer le module...**_ :

![Journalisation avec DNSpy - Débogage avec DNSpy : enregistrez ensuite le nouveau fichier via Fichier Enregistrer le module](<../../images/image (602).png>)

C’est nécessaire, car si vous ne le faites pas, plusieurs **optimisations** seront appliquées au code à l’**exécution** ; il se peut alors qu’un **point d’arrêt ne soit jamais atteint** ou que certaines **variables n’existent pas** pendant le débogage.

Ensuite, si votre application .NET est **exécutée** par **IIS** , vous pouvez la **redémarrer** avec :

```
iisreset /noforce
```

Ensuite, pour démarrer le débogage, fermez tous les fichiers ouverts et, dans l’**onglet Débogage** , sélectionnez **Attacher au processus...** :

![DNSpy Logging - Débogage avec DNSpy : Ensuite, pour commencer le débogage, fermez tous les fichiers ouverts et, dans l’onglet Debug, sélectionnez Attach to Process](<../../images/image (318).png>)

Sélectionnez ensuite **w3wp.exe** pour le joindre au **serveur IIS** , puis cliquez sur **Attach** :

![DNSpy Logging - Débogage avec DNSpy : Sélectionnez ensuite w3wp.exe pour le joindre au serveur IIS, puis cliquez sur Attach](<../../images/image (113).png>)

Maintenant que nous déboguons le processus, il est temps de l’arrêter et de charger tous les modules. Cliquez d’abord sur _Debug >> Break All_ , puis sur _**Debug >> Windows >> Modules**_ :

![DNSpy Logging - Débogage avec DNSpy : Maintenant que nous déboguons le processus, il est temps de l’arrêter et de charger tous les modules. Cliquez d’abord sur Debug Break All, puis sur Debug Windows Modules](<../../images/image (132).png>)

![DNSpy Logging - Débogage avec DNSpy : Maintenant que nous déboguons le processus, il est temps de l’arrêter et de charger tous les modules. Cliquez d’abord sur Debug Break All, puis sur Debug Windows Modules](<../../images/image (834).png>)

Cliquez sur n’importe quel module dans **Modules** et sélectionnez **Open All Modules** :

![DNSpy Logging - Débogage avec DNSpy : Cliquez sur n’importe quel module dans Modules et sélectionnez Open All Modules](<../../images/image (922).png>)

Faites un clic droit sur n’importe quel module dans **Assembly Explorer** , puis cliquez sur **Sort Assemblies** :

![DNSpy Logging - Débogage avec DNSpy : Faites un clic droit sur n’importe quel module dans Assembly Explorer, puis cliquez sur Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Décompilateur Java

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Débogage des DLL

### <span class="translation-source-anchor" id="using-ida"></span>Utilisation d’IDA

- **Charger rundll32** (64 bits dans C:\Windows\System32\rundll32.exe et 32 bits dans C:\Windows\SysWOW64\rundll32.exe)
- Sélectionnez le débogueur **Windbg**
- Sélectionnez « **Suspend on library load/unload** »

![Débogage des DLL - Utilisation d’IDA : Sélectionnez « Suspend on library load/unload »](<../../images/image (868).png>)

- Configurez les **paramètres** de l’exécution en indiquant le **chemin de la DLL** et la fonction que vous souhaitez appeler :

![Débogage des DLL - Utilisation d’IDA : Configurez les paramètres de l’exécution en indiquant le chemin de la DLL et la fonction que vous souhaitez appeler](<../../images/image (704).png>)

Ensuite, lorsque vous démarrez le débogage, **l’exécution s’arrête au chargement de chaque DLL** ; ainsi, lorsque rundll32 chargera votre DLL, l’exécution s’arrêtera.

Cette méthode s’arrête lors des événements de chargement de module, mais atteindre le point d’entrée de la DLL chargée est moins direct qu’avec le flux de travail x64dbg ci-dessous.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Utilisation de x64dbg/x32dbg

- **Charger rundll32** (64 bits dans C:\Windows\System32\rundll32.exe et 32 bits dans C:\Windows\SysWOW64\rundll32.exe)
- **Modifier la ligne de commande** ( _File --> Change Command Line_ ) et indiquez le chemin de la DLL ainsi que la fonction que vous souhaitez appeler, par exemple : « C:\Windows\SysWOW64\rundll32.exe » « Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll »,DLLMain
- Modifiez _Options --> Settings_ et sélectionnez « **DLL Entry** ».
- Puis **lancez l’exécution** : le débogueur s’arrêtera à chaque point d’entrée de DLL. À un moment donné, vous **vous arrêterez dans le point d’entrée de votre DLL**. De là, recherchez simplement les endroits où vous souhaitez placer un point d’arrêt.

Notez que, lorsque l’exécution s’arrête pour quelque raison que ce soit dans win64dbg, vous pouvez voir **dans quel code vous vous trouvez** en regardant **en haut de la fenêtre de win64dbg** :

![Utilisation d’IDA - Utilisation de x64dbg/x32dbg : Notez que, lorsque l’exécution s’arrête pour quelque raison que ce soit dans win64dbg, vous pouvez voir dans quel code vous vous trouvez en regardant en haut de la fenêtre de win64dbg](<../../images/image (842).png>)

Cet indicateur confirme que l’exécution s’est arrêtée à l’intérieur de la DLL que vous souhaitez déboguer.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Applications graphiques / jeux vidéo

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) est un programme utile pour trouver où sont stockées les valeurs importantes dans la mémoire d’un jeu en cours d’exécution et les modifier. Plus d’informations :


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) est une interface et un outil de rétro-ingénierie pour le débogueur GNU (GDB), axé sur les jeux. Il peut toutefois être utilisé pour toutes sortes de tâches liées à la rétro-ingénierie.

[**Decompiler Explorer**](https://dogbolt.org/) est une interface Web donnant accès à plusieurs décompilateurs. Ce service Web vous permet de comparer les résultats de différents décompilateurs sur de petits exécutables.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Déchiffrement des fichiers PCK Godot et récupération de projets

Pour un jeu Godot distribué, localisez son fichier PCK dans un fichier autonome `.pck`, un paquet ajouté à un exécutable ou intégré à celui-ci, ou le répertoire `assets` d’un APK. [gore](https://github.com/figurophobia/gore) peut inspecter et extraire le paquet, tandis que la reconstruction complète des scripts et des ressources nécessite GDRE Tools (`gore setup` l’installe, ou utilisez `--gdre`). Pour ce processus, l’outil prend en charge les formats PCK de Godot 4.x, versions v2 à v4 ; il détecte les en-têtes v1, mais nécessite une clé fournie pour la version v1.<sup>[[25]](#references)</sup>

La récupération automatique de clé nécessite une table de fichiers chiffrée ; si seuls les contenus des fichiers sont chiffrés, fournissez plutôt une clé connue. Un échec de la récupération ne permet pas de conclure que le paquet n’est pas chiffré.<sup>[[28]](#references)</sup>

La recherche de clé n’est **pas** une attaque par force brute de l’espace des clés AES-256. Une table de fichiers chiffrée révèle le MD5 de son texte en clair, la longueur du texte en clair, le vecteur d’initialisation et le texte chiffré AES-256-CFB.<sup>[[27]](#references)</sup> `gore` teste des fenêtres de 32 octets de l’exécutable du jeu ou des fichiers voisins comme clés candidates. Il filtre les clés candidates selon la longueur et le préfixe plausibles des chemins déchiffrés, puis confirme les résultats de l’analyse binaire en déchiffrant la table entière et en vérifiant son MD5.<sup>[[26]](#references)[[28]](#references)</sup> Il recherche d’abord dans les sections de données initialisées PE/ELF, puis effectue une analyse complète du fichier si nécessaire ; `--scan` ajoute d’autres fichiers candidats.<sup>[[28]](#references)</sup>

Si aucune clé intégrée n’est trouvée, une courte liste de mots de passe prédéfinie est essayée ; `--wordlist` permet de fournir d’autres candidats. Chaque mot de passe est testé sous la forme de clé dérivée du mot de passe utilisée par le moteur, comme valeur littérale complétée par des zéros ou comme clé de 64 caractères hexadécimaux. Contrairement aux résultats de l’analyse binaire, les résultats de la liste de mots de passe ne sont soumis, dans cette implémentation, qu’au filtre de structure des chemins. Vérifiez-les en ouvrant le paquet et en validant les ressources extraites.<sup>[[26]](#references)[[28]](#references)</sup>

Une fois le fichier du jeu disponible localement, choisissez l’étape nécessaire à l’analyse. `recover` fait appel à GDRE pour reconstruire un projet ouvrable, tandis que `extract` se contente de décompresser les fichiers bruts. `key` affiche une clé candidate à utiliser avec un autre outil.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Investigation native étayée par des preuves avec REA

**REA** expose les analyses de Hopper, Ghidra et IDA via CLI et MCP. Il nécessite Node.js 22.x (au moins 22.19), 24.x (au moins 24.11) ou 26+, ainsi que npm. Configurez d’abord un fournisseur natif existant ; vérifiez `rea providers --json` et sélectionnez explicitement un fournisseur lorsque plusieurs prennent en charge la cible. Remplacez `0x1000` ci-dessous par le nom ou l’adresse d’une fonction observée dans l’inventaire.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Commencez par une chaîne de caractéristiques ou un symbole, suivez les références et les appelants, puis examinez le dossier de la fonction sélectionnée et son pseudocode avec `rea decompile`. REA associe une session au fournisseur sélectionné au lieu de le remplacer silencieusement après un échec. Pour des requêtes reproductibles, `--snapshot PATH` réutilise uniquement les octets d’artefact, le fournisseur, les paramètres, l’opération et les arguments correspondants ; un instantané est un cache local, pas une base de données de fournisseur enregistrée. Conservez les éléments de preuve renvoyés et les inconnues explicites, au lieu de considérer les chemins inférés ou le texte du décompilateur comme du code source d’origine.<sup>[[16]](#references)[[18]](#references)</sup>

Pour les points d’entrée JavaScript/Electron qui mènent à des modules complémentaires natifs, consultez [Applications de bureau Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Analyse scriptée avec IDA et Ghidra via un pont TCP local

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) s’exécute dans une base de données IDA ou un programme CodeBrowser Ghidra **déjà ouvert** et permet à un script distinct d’interroger et de modifier cette base de données d’analyse. Exécutez `ID_Server.py` depuis la CLI Python d’IDA (`import ID_Server`) ou `Ghidra_Server.py` depuis le gestionnaire de scripts de Ghidra. IDA se lie à `127.0.0.1` à partir du port `5073` et parcourt les ports supérieurs. Le script Ghidra actuel démarre sur le port `5093` et en essaie dix jusqu’au port `5102` ; sa socket Java se lie à l’adresse générique, et pas uniquement à l’interface de bouclage. Vérifiez le port affiché par l’instance avant de vous connecter. Contrairement à un analyseur sans interface graphique, ce pont fonctionne sur le programme actuellement ouvert dans cette instance de l’interface graphique.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Envoyez **une commande terminée par un saut de ligne par connexion** et lisez la réponse, elle aussi terminée par un saut de ligne. Le résultat est généralement au format JSON. Par exemple, après avoir trouvé une API importée pertinente pour un chemin d’entrée, `IMPORTXREF` trouve ses sites d’appel ; `DECOMP_XREF` décompile ensuite par lots les appelants d’une adresse sélectionnée. `FUNC` examine une fonction, tandis que `PCODE` renvoie la représentation intermédiaire du décompilateur. Utilisez l’adresse de la base de données active, et non une adresse copiée depuis un binaire dont la base de chargement est différente. L’exemple ci-dessous utilise le port par défaut d’IDA ; pour Ghidra, utilisez le port affiché par son script.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Le même canal peut **modifier la base de données d’analyse** : `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` et `PATCH` modifient les noms, les types, les définitions de structures, les limites des fonctions ou les octets enregistrés. `PATCH` est une modification de la base de données, **et non** la preuve d’une modification du processus en cours d’exécution. Aucun des deux écouteurs ne documente d’authentification. IDA est limité à l’interface de bouclage, mais Ghidra peut être accessible via les interfaces réseau ; limitez l’accès à l’écouteur Ghidra lorsque vous l’utilisez. `QUIT` arrête l’un ou l’autre écouteur, et IDA expose également `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM et MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Codes shell

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Déboguer un shellcode avec BlobRunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) alloue le **shellcode**, affiche son **adresse mémoire** et met l’exécution en pause.\
Attachez un débogueur tel qu’IDA ou x64dbg, définissez un point d’arrêt à l’adresse affichée, puis reprenez l’exécution pour déboguer le shellcode.

La page GitHub des versions contient des archives ZIP avec les versions compilées : [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Vous trouverez une version légèrement modifiée de BlobRunner dans le lien suivant. Pour le compiler, il suffit de **créer un projet C/C++ dans Visual Studio Code, de copier-coller le code et de le compiler**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Déboguer un shellcode avec jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) fonctionne de manière similaire à BlobRunner. Il alloue le shellcode et entre dans une boucle infinie. Attachez le débogueur, reprenez l’exécution pendant **2 à 5 secondes**, mettez-la en pause dans cette boucle, puis avancez jusqu’à l’appel suivant, qui transfère l’exécution vers le shellcode alloué.

![Débogueur en pause dans la boucle infinie de jmp2it, juste avant l’appel au shellcode alloué](<../../images/image (509).png>)

Vous pouvez télécharger une version compilée de [jmp2it sur la page des versions](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Déboguer un shellcode avec Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) est l’interface graphique de radare. Avec Cutter, vous pouvez émuler le shellcode et l’inspecter dynamiquement.

Notez que Cutter permet de « Ouvrir un fichier » et d’« Ouvrir un shellcode ». Dans mon cas, lorsque j’ai ouvert le shellcode en tant que fichier, il l’a désassemblé correctement, mais lorsque je l’ai ouvert en tant que shellcode, ce n’était pas le cas :

![Cutter affichant des résultats d’analyse différents lors de l’ouverture des mêmes octets en tant que fichier ou en tant que shellcode](<../../images/image (562).png>)

Pour démarrer l’émulation à l’endroit souhaité, définissez-y un point d’arrêt ; apparemment, Cutter démarrera automatiquement l’émulation à partir de cet endroit :

![Définition d’un point d’arrêt à l’entrée souhaitée du shellcode avant de lancer l’émulation dans Cutter](<../../images/image (589).png>)

![Émulateur Cutter en pause au point d’arrêt sélectionné dans le shellcode](<../../images/image (387).png>)

Vous pouvez, par exemple, afficher la pile dans un dump hexadécimal :

![Affichage de la pile du shellcode émulé dans le dump hexadécimal de Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Désobfusquer le shellcode et récupérer les fonctions exécutées

Vous devriez essayer [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Il vous indiquera notamment **quelles fonctions** le shellcode utilise et s’il se **décode** en mémoire.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg dispose également d’un lanceur graphique qui permet de sélectionner les options souhaitées et d’exécuter le shellcode

![Lanceur graphique de scDbg permettant de sélectionner les options d’émulation et de traçage du shellcode](<../../images/image (258).png>)

L’option **Create Dump** permet de vider le shellcode final si celui-ci est modifié dynamiquement en mémoire (utile pour télécharger le shellcode décodé). L’option **start offset** peut être utile pour démarrer le shellcode à un décalage précis. L’option **Debug Shell** permet de déboguer le shellcode à l’aide du terminal scDbg (je trouve toutefois que les options expliquées précédemment sont plus adaptées à cet usage, car elles permettent d’utiliser Ida ou x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Désassemblage avec CyberChef

Importez votre fichier shellcode comme entrée et utilisez la recette suivante pour le décompiler : [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Déobfuscation de l’obfuscation MBA

L’obfuscation **Mixed Boolean-Arithmetic (MBA)** dissimule des expressions simples comme `x + y` derrière des formules mêlant des opérateurs arithmétiques (`+`, `-`, `*`) et des opérateurs bit à bit (`&`, `|`, `^`, `~`, décalages). L’essentiel est que ces identités ne sont généralement valides qu’en **arithmétique modulaire à largeur fixe** : les retenues et les dépassements de capacité comptent donc.

```c
(x ^ y) + 2 * (x & y) == x + y
```

Si vous simplifiez ce type d’expression avec des outils d’algèbre génériques, vous risquez facilement d’obtenir un résultat erroné, car la sémantique de la largeur des bits a été ignorée.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Procédure pratique

1. **Conservez la largeur d’origine** indiquée par le code/IR décompilé ou relevé (`8/16/32/64` bits).
2. **Classez l’expression** avant d’essayer de la simplifier :
   - **Linéaire** : sommes pondérées d’atomes bit à bit
   - **Semi-linéaire** : expression linéaire avec des masques constants, tels que `x & 0xFF`
   - **Polynomiale** : présence de produits
   - **Mixte** : produits et logique bit à bit entremêlés, souvent avec des sous-expressions répétées
3. **Vérifiez chaque réécriture candidate** par des tests aléatoires ou une preuve SMT. Si l’équivalence ne peut pas être prouvée, conservez l’expression d’origine au lieu de faire des suppositions.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Contourner le flux de contrôle aplati avec une tranche d’exécution ciblée

Il est souvent inutile de reconstituer le graphe complet du flux de contrôle. En présence d’un aplatissement du flux de contrôle, de prédicats opaques, de grands répartiteurs ou de code riche en MBA, suivez les références depuis les blocs chiffrés et les tampons de sortie jusqu’à la routine la plus petite qui les transforme. Reproduisez ensuite uniquement cette tranche du flux de données, ou exécutez-la indépendamment ; le répartiteur n’est pas nécessaire si l’état pertinent peut être initialisé directement.<sup>[[7]](#references)</sup>

Voici une procédure pratique :<sup>[[7]](#references)</sup>

1. Inventoriez les sections exécutables et de données, les relocalisations et les références croisées. Extrayez les tables candidates de `.rodata` en préservant l’ordre des octets et la largeur des éléments.
2. Identifiez la dernière routine qui écrit le texte en clair ou le tampon de sortie. Consignez ses entrées, les tables référencées, les appels importés et l’état global requis.
3. Ne transposez que ces opérations dans un modèle Python à largeur fixe. Si cette portion dépend encore d’un trop grand nombre d’éléments d’état, exécutez la routine avec Unicorn, QEMU ou un débogueur et interceptez les imports non pertinents au lieu d’émuler tout le programme.
4. Vérifiez que l’extracteur dérive réellement sa sortie du binaire fourni : supprimez les solutions de repli silencieuses, recherchez les réponses intégrées et exécutez-le sur des versions inédites comportant des chaînes, clés, identifiants, dispositions et graines d’obfuscation différents.

Voici quelques commandes utiles pour une première passe :<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Détecter les expressions MBA qui dissimulent des constantes

Une expression d’octet qui semble dépendre de l’entrée peut en réalité annuler complètement cette dépendance. Après avoir extrait ses tables, évaluez l’expression sur tout le domaine 8 bits ; un ensemble de sorties réduit à un seul élément prouve que cet octet est constant, sans qu’il soit nécessaire de récupérer la machine à états environnante.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Conservez le masque final, car l’addition d’origine entraîne un débordement à la largeur d’un octet. Pour un domaine plus large, demandez à un solveur SMT si `f(x1) != f(x2)` est satisfaisable pour deux entrées symboliques de même largeur : `unsat` prouve l’invariance, tandis que `sat` fournit un contre-exemple et signifie que l’entrée ne peut pas être éliminée.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Reconnaître le décodage lié à l’environnement

Les contrôles anti-analyse ne provoquent pas nécessairement de branchement ni de plantage. Un décodeur peut intégrer le résultat d’un capteur à un bit de clé, à une constante de prédicat opaque ou à l’état d’un répartiteur aplati, poursuivre normalement et produire un texte en clair plausible, mais erroné, dans un émulateur. Par conséquent, corriger uniquement les branches d’échec visibles ne suffit pas ; suivez les dépendances de données entre les sondes de l’environnement et l’état du décodeur, puis comparez la même portion sur l’appareil authentique et l’émulateur, et vérifiez comment le forçage de chaque résultat de capteur modifie le tampon final.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) est un simplificateur MBA pratique pour l’analyse de logiciels malveillants et la rétro-ingénierie de binaires protégés. Il classe l’expression et l’oriente vers des chaînes de traitement spécialisées, plutôt que d’appliquer une passe de réécriture générique à tout.<sup>[[2]](#references)</sup>

Utilisation rapide :

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Cas d’utilisation :

- **MBA linéaire** : CoBRA évalue l’expression sur des entrées booléennes, en déduit une signature et met en concurrence plusieurs méthodes de récupération, comme la recherche de motifs, la conversion ANF et l’interpolation des coefficients.
- **MBA semi-linéaire** : les atomes masqués par des constantes sont reconstruits au moyen d’une reconstruction par partitionnement des bits afin que les régions masquées restent correctes.
- **MBA polynomial/mixte** : les produits sont décomposés en noyaux et les sous-expressions répétées peuvent être extraites dans des variables temporaires avant la simplification de la relation externe.

Exemple d’identité mixte qu’il vaut souvent la peine d’essayer de retrouver :

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Cela peut se réduire à :

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Notes de rétro-ingénierie

- Privilégiez l’exécution de CoBRA sur des **expressions IR relevées** ou sur la sortie du décompilateur, une fois le calcul exact isolé.
- Utilisez explicitement `--bitwidth` lorsque l’expression provient d’opérations arithmétiques masquées ou de registres étroits.
- Si vous avez besoin d’une démonstration plus solide, consultez les notes locales sur Z3 ici :


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA est également fourni sous forme de **plug-in de passe LLVM** (`libCobraPass.so`), utile pour normaliser un IR LLVM riche en MBA avant les passes d’analyse ultérieures.
- Les résidus mixtes non pris en charge sensibles aux retenues doivent être considérés comme un signal indiquant qu’il faut conserver l’expression d’origine et raisonner manuellement sur le chemin des retenues.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Récupération de l’aplatissement du flot de contrôle à état XOR

Un aplatisseur de type OLLVM peut conserver l’état du bloc de base courant dans deux registres de 64 bits et le reconstruire avec XOR au niveau d’un répartiteur. Chaque bloc d’origine écrit la paire correspondant à son état suivant et revient au répartiteur par un saut. Un bloc conditionnel peut utiliser `CMOVcc` pour remplacer une moitié de la paire en fonction des indicateurs du processeur ; suivre uniquement les instructions de branchement visibles ne permet donc pas de repérer les deux successeurs. Contrairement à un répartiteur à saut indirect, cette structure peut n’utiliser que des retours directs.<sup>[[19]](#references)[[20]](#references)</sup>

Pour récupérer le graphe, repérez l’arbre de comparaison du répartiteur et les deux registres d’état, associez chaque état XOR comparé à son bloc cible, puis remontez les écritures qui atteignent la paire de registres dans chaque bloc d’origine. Pour les écritures conditionnelles, tenez compte de l’instruction qui définit les indicateurs et des deux résultats possibles de `CMOVcc`. Réécrivez la sortie du répartiteur de chaque bloc pour la faire pointer vers son successeur direct déterminé ou sa branche conditionnelle ; le répartiteur devient alors inaccessible sans qu’il soit nécessaire de corriger le binaire. Cette approche porte sur l’ensemble du CFG ; si seul un décodeur vous intéresse, le [flux de travail d’analyse ciblée d’une tranche d’exécution](#bypass-flattened-control-flow-with-a-narrow-execution-slice) ci-dessus peut être plus rapide.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) automatise cette structure dans Binary Ninja. Copiez `plugins/DispatchThis` dans le répertoire des plug-ins utilisateur de Binary Ninja, puis redémarrez. Pour la fonction concernée, ouvrez les **paramètres de fonction** et sélectionnez `OLLVM_XOR_64` ; si l’analyse ne démarre pas, utilisez **Analyse → Réanalyser toutes les fonctions**. Ce mode réécrit les arêtes de flot de contrôle MLIL, et non les octets du fichier, et ne nécessite ni Z3 ni le résolveur de sauts indirects. Il a été testé avec Binary Ninja 5.3.9757+ ; il ne supprime pas les écritures d’état mortes dans chaque bloc. Ne les confondez donc pas avec des transitions encore actives.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Cet obfuscateur remplace les opérations du programme par des séquences d’instructions fondées sur `mov` et utilise la gestion des signaux et des exceptions pour modifier le flot de contrôle. Pour en savoir plus :

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Pour les binaires pris en charge, [demovfuscator](https://github.com/kirschju/demovfuscator) peut déobfusquer le résultat. Il a plusieurs dépendances.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

Et [installer keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Si vous participez à un **CTF, cette astuce pour trouver le flag** pourrait vous être très utile : [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Pour trouver le **point d’entrée** , recherchez les fonctions par `::main`, comme dans :

![Trouver un point d’entrée Rust dans Ghidra en recherchant les noms de fonction contenant double deux-points et main](<../../images/image (1080).png>)

Dans ce cas, le binaire s’appelait authenticator : il est donc assez évident que c’est la fonction main intéressante.\
À partir du **nom** des **fonctions** appelées, recherchez-les sur **Internet** pour découvrir leurs **entrées** et leurs **sorties**.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Récupérer les chaînes Rust d’un micrologiciel ELF

Dans les binaires **ELF Rust** , de nombreuses chaînes statiques ne sont pas référencées par des pointeurs terminés par NUL, comme en C. Une disposition courante de `rustc` consiste en un **tuple pointeur/longueur** dans **`.data.rel.ro`** pointant vers le bloc de chaînes proprement dit, stocké dans **`.rodata`** :

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Cela signifie que `strings` ou l’analyse par défaut de Ghidra peuvent fusionner des chaînes adjacentes ou ne pas détecter du tout les références croisées.<sup>[[3]](#references)</sup>

Workflow rapide :

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Récupérez l’adresse virtuelle et la taille de **`.rodata`**.
2. Parcourez **`.data.rel.ro`** mot par mot.
3. Considérez toute valeur comprise dans la plage d’adresses de `.rodata` comme un pointeur potentiel vers une chaîne.
4. Considérez le mot suivant comme la longueur potentielle.
5. Appliquez des filtres de validation (par exemple, conservez les longueurs comprises entre **4** et **100** octets).
6. Lisez exactement `length` octets depuis `.rodata`, au lieu de parcourir les données jusqu’à `0x00`.

Logique minimale de l’extracteur :

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Cette méthode est particulièrement utile pour l’analyse inverse de micrologiciels, car les chaînes Rust récupérées révèlent souvent les **routes HTTP, les noms RPC, les messages de journalisation, les assertions, les noms de fichiers, les clés de configuration, les gestionnaires de commandes et la logique liée à l’authentification**.

Si Ghidra ne détecte pas ces chaînes, exécutez un script ou un plug-in personnalisé qui applique la même heuristique et crée des données de type chaîne aux offsets référencés dans `.rodata`. Les outils publiés `rust-strings` et `RustStrings.py` de Pen Test Partners sont de bonnes références pour adapter cette approche à d’autres **tailles de mot, ordres des octets et dispositions de sections**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Pour les binaires compilés avec Delphi, vous pouvez utiliser [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Si vous devez analyser un binaire Delphi, je vous conseille d’utiliser le plug-in IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Appuyez sur **Alt+F7** dans IDA pour charger un plug-in Python, puis sélectionnez le fichier du plug-in.

Ce plug-in exécutera le binaire et résoudra dynamiquement les noms de fonction au début du débogage. Une fois le débogage lancé, appuyez de nouveau sur le bouton Start (le bouton vert ou F9) : un point d’arrêt sera déclenché au début du code réel.

Si vous appuyez sur un bouton dans l’application graphique, le débogueur peut s’arrêter dans la fonction appelée par ce bouton.

## Golang

Pour les binaires Go classiques, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) peut récupérer les structures d’exécution et améliorer les noms des fonctions dans IDA. Chargez son plug-in Python avec **Alt+F7**.

Si vous devez rétroconcevoir un binaire Golang, je vous suggère d’utiliser le plug-in IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Dans IDA, appuyez sur **Alt+F7** pour charger un plug-in Python, puis sélectionnez le fichier du plug-in.

Cela permettra de résoudre les noms des fonctions.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Récupérer les métadonnées sans la table des symboles

Un exécutable Go dépouillé de ses symboles nécessite toujours des métadonnées d’exécution pour associer les compteurs de programme aux fonctions. [GoReSym](https://github.com/mandiant/GoReSym) localise et analyse des structures telles que `pclntab` et `moduledata` à l’aide de code dérivé de l’environnement d’exécution de Go. Cela permet de récupérer les limites des fonctions, leurs noms, les chemins source, les types et les détails de compilation sans dépendre de la table des symboles conventionnelle.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Un obfuscateur peut laisser ces structures exploitables tout en remplaçant les noms récupérés. Garble, par exemple, hache les identifiants et les chemins des paquets, et supprime les informations de compilation, de module et de débogage.<sup>[[12]](#references)</sup> Le jeton de paquet obfusqué doit rester cohérent entre les fonctions de ce paquet. Regroupez les fonctions en fonction du jeton récurrent, déduisez un paquet à partir de ses fonctions appelées, de ses chaînes et de ses API, puis attribuez cette étiquette de paquet à l’ensemble du groupe.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Récupérer les noms Garble avec GoResolver

[GoResolver](https://github.com/volexity/GoResolver) combine l’extraction des symboles d’exécution avec la génération de références non obfusquées et la comparaison des graphes de flot de contrôle (CFG). Procédez comme suit :<sup>[[10]](#references)[[13]](#references)</sup>

1. **Identifiez la version du compilateur.** Commencez par rechercher `BuildInfo` et les chaînes de version intégrées. Si l’obfuscateur les a supprimées, comparez des parties de l’environnement d’exécution Go intégré avec des environnements d’exécution de référence correspondant à différentes versions. Dans les tests de Volexity, environ `2%` de l’environnement d’exécution suffisaient à distinguer les versions majeures de Go. Considérez cela comme une optimisation empirique, et non comme un seuil universel.<sup>[[13]](#references)</sup>
2. **Créez des références de comparaison.** Générez des binaires non obfusqués pour la version de Go identifiée, l’architecture cible et les bibliothèques probables. Une chaîne d’outils identique réduit les différences entre les CFG générés par le compilateur.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Comparez les fonctions.** GoGrapher compare les CFG des fonctions et produit des scores normalisés de `0.0` à `1.0`. La comparaison des blocs de base repose sur une comparaison pondérée des instructions similaires. Les correspondances très fiables associent les fonctions dont les noms ont été randomisés à leur implémentation non obfusquée. Les correspondances moins fiables peuvent tout de même permettre d’identifier un paquet ou un module.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Validez et importez.** Confirmez les noms proposés à l’aide des relations d’appel, des constantes, des chaînes et des effets de bord, puis importez le rapport JSON avec le plug-in GoResolver pour IDA ou Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Installez la chaîne d’outils et exécutez l’extracteur et l’outil de correspondance de graphes combinés :<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Le seuil par défaut pour les correspondances significatives est `0.9`. Les options `--extract` et `--graph` permettent d’isoler chaque étape, tandis que l’exécution par défaut lance les deux, car les métadonnées d’exécution récupérées et les éléments probants du CFG se complètent.<sup>[[10]](#references)</sup> Les scores CFG sont heuristiques : l’inlining, les options de compilation, l’architecture et les différences de version des bibliothèques peuvent modifier la structure du graphe. Conservez donc les fonctions non résolues plutôt que de leur imposer des noms avec un faible niveau de confiance.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Récupération de la table des chaînes Go

Les binaires Go placent les octets des chaînes de tous les packages liés dans une seule table contiguë. Les entrées ne sont pas terminées par un octet NUL et les structures d’exécution n’exposent ni la base ni la taille de la table. Cependant, le compilateur trie les entrées d’abord par longueur, puis par ordre alphabétique, quels que soient le système d’exploitation et l’architecture. Après avoir trouvé une entrée, un analyste peut donc parcourir les entrées adjacentes et utiliser les références croisées de données pour associer les chaînes au code.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) automatise ce processus dans IDA Pro et Ghidra. Laissez d’abord l’analyse automatique se terminer, car le plug-in s’appuie sur les références croisées des segments de données. Son point d’ancrage par défaut est la chaîne d’exécution `entersyscall`. Il peut ensuite parcourir la table dans les deux sens, définir les chaînes récupérées dans la base de données et exporter un mappage JSON des chaînes vers les fonctions qui les référencent.<sup>[[14]](#references)</sup>

Filtrez le rapport selon le package de la fonction qui référence la chaîne afin de séparer le code de l’application ou du logiciel malveillant du bruit provenant des bibliothèques liées. Cette technique ne permet pas de récupérer les littéraux détruits par une obfuscation, telle que la transformation `-literals` de Garble. Elle peut néanmoins organiser les chaînes d’exécution qui ne sont pas obfusquées.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Récupération des types d’exécution Go

Go intègre des informations sur les types d’exécution utilisées par des fonctionnalités telles que le ramasse-miettes. Lorsque les informations de compilation sont supprimées ou que le désassembleur n’analyse pas ces métadonnées, les instructions peuvent sembler charger des adresses de données arbitraires et la région cible reste sans type. La récupération des métadonnées transforme ces adresses en références de types lisibles et facilite la compréhension des fonctionnalités des packages.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) peut extraire les symboles et analyser les types d’exécution pour générer un rapport JSON. La CLI actuelle utilise la sous-commande `resolve` :<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

L’option `-y`/`--types` active l’analyse des types. Importez le rapport à l’aide du plug-in IDA Pro ou Ghidra de GoResolver pour définir les types récupérés et appliquer leurs références dans la base de données d’analyse. Dans le format de rapport introduit avec cette fonctionnalité, si `-y` est omise, les champs d’adresse RTTI et de types récupérés restent nuls.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver prend en charge les échantillons PE, ELF et Mach-O pour x86, AMD64, ARM et ARM64. Le même processus s’applique donc aux binaires Go pour Windows, Linux et macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Python compilé

Cette page explique comment récupérer le code Python à partir d’un binaire Python compilé au format ELF/EXE :


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA - console portable Game Boy Advance

Si vous obtenez le **binaire** d’un jeu GBA, vous pouvez utiliser différents outils pour l’**émuler** et le **déboguer** :

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Téléchargez la version de débogage_) - Contient un débogueur avec interface
- [**mgba** ](https://mgba.io)- Contient un débogueur en ligne de commande
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Extension Ghidra
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Extension Ghidra

Dans [**no$gba**](https://problemkaputt.de/gba.htm), sous _**Options --> Emulation Setup --> Controls**_ , vous pouvez voir comment appuyer sur les **boutons** de la Game Boy Advance

![Configuration des commandes de no$gba montrant les correspondances des boutons de la Game Boy Advance](<../../images/image (581).png>)

Lorsqu’on appuie sur une touche, chaque **touche a une valeur** qui permet de l’identifier :

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Dans ce type de programme, l’aspect intéressant est donc **la façon dont le programme traite la saisie de l’utilisateur**. À l’adresse **0x4000130** , vous trouverez la fonction courante : **KEYINPUT**.

![Vue de Ghidra d’un binaire GBA faisant référence à KEYINPUT à l’adresse 0x4000130](<../../images/image (447).png>)

Dans l’image précédente, vous pouvez voir que la fonction est appelée depuis **FUN_080015a8** (adresses : _0x080015fa_ et _0x080017ac_).

Dans cette fonction, après quelques opérations d’initialisation (sans importance) :

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

On trouve ce code :

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Le dernier if vérifie que **`uVar4`** se trouve parmi les **dernières touches** et qu’il ne s’agit pas de la touche actuelle ; cela correspond aussi au relâchement d’un bouton (la touche actuelle est stockée dans **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

Dans le code précédent, vous pouvez voir que nous comparons **uVar1** (l’emplacement où se trouve la **valeur du bouton enfoncé** ) à certaines valeurs :

- Tout d’abord, elle est comparée à la **valeur 4** (bouton **SELECT** ) : dans le défi, ce bouton efface l’écran.
- Ensuite, la valeur est comparée à **8** (le bouton **START** ) ; dans ce défi, cette branche vérifie si le code saisi est valide.
  - Dans ce cas, la variable **`DAT_030000d8`** est comparée à 0xf3 et, si la valeur est identique, du code est exécuté.
- Dans tous les autres cas, un compteur (`DAT_030000d4`) est vérifié et incrémenté.\
 Tant que le compteur est inférieur à 8, les valeurs des touches enfoncées sont accumulées dans `DAT_030000d8`.

Ainsi, dans ce défi, connaissant les valeurs des boutons, il fallait **appuyer sur une combinaison de moins de 8 boutons dont la somme donne 0xf3.**

**Référence pour ce tutoriel :** [solution archivée du défi Nostalgia](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Cours

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Déobfuscation binaire)

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Simplifier l’obfuscation MBA avec CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Dépôt CoBRA de Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Décodage des chaînes Rust - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - chaînes Rust](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - tutoriel de rétro-ingénierie GBA (archivé)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Vaincre la rétro-ingénierie assistée par l’IA, ou du moins essayer](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Une méthode de comparaison des graphes de flot de contrôle fondée sur la mise en correspondance des blocs de base](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Dépôt GoResolver de Volexity](https://github.com/volexity/GoResolver)
- [11] [GoGrapher de Volexity](https://github.com/volexity/GoGrapher)
- [12] [Mécanisme d’obfuscation Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver : utiliser la similarité des graphes de flot de contrôle pour déobfusquer automatiquement les binaires Golang](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Dépôt GoStringExtractor de Volexity](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em : mises à jour des outils Golang de Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA : rétro-ingénierie de tout](https://github.com/morluto/rea)
- [17] [Analyse de code managé avec REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Guide de REA CLI et Evidence](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis : workflow de délinéarisation du flot de contrôle de Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire : intrusion exploitant la vulnérabilité zero-day de PaperCut MF, chargeur Java, shell web et AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README d’IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implémentation du serveur bridge d’IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implémentation du serveur bridge de Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) se lie à l’adresse générique](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore : boîte à outils de rétro-ingénierie de Godot](https://github.com/figurophobia/gore)
- [26] [implémentation de récupération de clé de gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [format de blob chiffré de gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [implémentation des commandes et de la récupération de gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
