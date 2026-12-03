# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) est un programme utile pour trouver où les valeurs importantes sont enregistrées dans la mémoire d’un jeu en cours d’exécution et les modifier.\
Lorsque vous le téléchargez et l’exécutez, un **tutoriel** vous est **présenté** pour vous apprendre à utiliser l’outil. Si vous souhaitez apprendre à utiliser l’outil, il est fortement recommandé de le suivre jusqu’au bout.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Que recherchez-vous ?

![Cheat Engine - Que recherchez-vous ? : Que recherchez-vous ?](<../../images/image (762).png>)

Cet outil est très utile pour trouver **où une valeur** (généralement un nombre) **est stockée dans la mémoire** d’un programme.\
Les **nombres sont généralement** stockés au format **4 octets** , mais vous pouvez également les trouver aux formats **double** ou **float** , ou chercher quelque chose de **différent d’un nombre**. Pour cette raison, vous devez vous assurer de **sélectionner** ce que vous souhaitez **rechercher** :

![Cheat Engine - Que recherchez-vous ? : Les nombres sont généralement stockés au format 4 octets, mais vous pouvez également les trouver aux formats double ou float, ou chercher quelque chose...](<../../images/image (324).png>)

Vous pouvez également indiquer **différents** types de **recherches** :

![Cheat Engine - Que recherchez-vous ? : Vous pouvez également indiquer différents types de recherches](<../../images/image (311).png>)

Vous pouvez également cocher la case pour **arrêter le jeu pendant l’analyse de la mémoire** :

![Cheat Engine - Que recherchez-vous ? : Vous pouvez également cocher la case pour arrêter le jeu pendant l’analyse de la mémoire](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Raccourcis clavier

Dans _**Modifier --> Paramètres --> Raccourcis clavier**_ , vous pouvez définir différents **raccourcis clavier** pour divers usages, comme **mettre en pause** le **jeu** (ce qui est très utile si vous souhaitez à un moment donné analyser la mémoire). D’autres options sont disponibles :

![Que recherchez-vous ? - Raccourcis clavier : Dans Modifier -- Paramètres -- Raccourcis clavier, vous pouvez définir différents raccourcis clavier pour divers usages, comme mettre en pause le jeu (ce qui est très utile si vous souhaitez à un moment donné...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Modifier la valeur

Une fois que vous avez **trouvé** où se trouve la **valeur** que vous **recherchez** (nous y reviendrons dans les étapes suivantes), vous pouvez la **modifier** en double-cliquant dessus, puis en double-cliquant sur sa valeur :

![Raccourcis clavier - Modifier la valeur : Une fois que vous avez trouvé où se trouve la valeur que vous recherchez (nous y reviendrons dans les étapes suivantes), vous pouvez la modifier en double-cliquant dessus, puis en double-cliquant...](<../../images/image (563).png>)

Enfin, **cochez la case** pour appliquer la modification à la mémoire :

![Raccourcis clavier - Modifier la valeur : Enfin, cochez la case pour appliquer la modification à la mémoire](<../../images/image (385).png>)

La **modification** de la **mémoire** sera **appliquée** immédiatement (notez que tant que le jeu n’utilisera pas à nouveau cette valeur, celle-ci **ne sera pas mise à jour dans le jeu**).

## <span class="translation-source-anchor" id="searching-the-value"></span>Rechercher la valeur

Ainsi, supposons qu’il y ait une valeur importante (comme la vie de votre personnage) que vous souhaitez augmenter et que vous recherchiez cette valeur en mémoire.

### <span class="translation-source-anchor" id="through-a-known-change"></span>Avec un changement connu

Supposons que vous recherchiez la valeur 100 : vous **effectuez un balayage** pour la trouver et obtenez de nombreuses correspondances :

![Rechercher une valeur — Avec un changement connu : supposons que vous recherchiez la valeur 100 : vous effectuez un balayage pour la trouver et obtenez de nombreuses correspondances](<../../images/image (108).png>)

Ensuite, faites quelque chose pour que la **valeur change**, puis **mettez** le jeu en pause et **effectuez** un **nouveau balayage** :

![Rechercher une valeur — Avec un changement connu : ensuite, faites quelque chose pour que la valeur change, puis mettez le jeu en pause et effectuez un nouveau balayage](<../../images/image (684).png>)

Cheat Engine recherchera les **valeurs** qui **sont passées de 100 à la nouvelle valeur**. Félicitations, vous avez **trouvé** l’**adresse** de la valeur recherchée ; vous pouvez maintenant la modifier.\
_S’il vous reste plusieurs valeurs, modifiez à nouveau cette valeur, puis effectuez un autre « nouveau balayage » pour filtrer les adresses._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Valeur inconnue, changement connu

Si, dans cette situation, vous **ne connaissez pas la valeur** , mais savez **comment la faire changer** (et même de combien), vous pouvez rechercher le nombre correspondant.

Commencez donc par effectuer un balayage de type « **Valeur initiale inconnue** » :

![Avec un changement connu — Valeur inconnue, changement connu : commencez donc par effectuer un balayage de type « Valeur initiale inconnue »](<../../images/image (890).png>)

Faites ensuite changer la valeur, indiquez **comment** la **valeur** a **changé** (dans mon cas, elle a diminué de 1), puis effectuez un **nouveau balayage** :

![Avec un changement connu — Valeur inconnue, changement connu : faites ensuite changer la valeur, indiquez comment la valeur a changé (dans mon cas, elle a diminué de 1), puis effectuez un nouveau balayage](<../../images/image (371).png>)

Toutes les **valeurs qui ont été modifiées de la manière sélectionnée** s’afficheront :

![Avec un changement connu — Valeur inconnue, changement connu : toutes les valeurs qui ont été modifiées de la manière sélectionnée s’afficheront](<../../images/image (569).png>)

Une fois votre valeur trouvée, vous pouvez la modifier.

Notez qu’il existe **de nombreux changements possibles** et que vous pouvez répéter ces **étapes autant de fois que vous le souhaitez** pour filtrer les résultats :

![Avec un changement connu — Valeur inconnue, changement connu : notez qu’il existe de nombreux changements possibles et que vous pouvez répéter ces étapes autant de fois que vous le souhaitez pour filtrer les résultats](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Adresse mémoire aléatoire — Trouver le code

Jusqu’ici, nous avons appris à trouver une adresse qui stocke une valeur, mais il est fort probable que **cette adresse se trouve à un emplacement différent en mémoire lors des différentes exécutions du jeu**. Voyons donc comment retrouver cette adresse à chaque fois.

À l’aide de l’une des astuces mentionnées, trouvez l’adresse où votre jeu stocke actuellement la valeur importante. Ensuite (en mettant le jeu en pause si vous le souhaitez), faites un **clic droit** sur l’**adresse** trouvée et sélectionnez « **Découvrir ce qui accède à cette adresse** » ou « **Découvrir ce qui écrit à cette adresse** » :

![Valeur inconnue, changement connu — Adresse mémoire aléatoire — Trouver le code : à l’aide de l’une des astuces mentionnées, trouvez l’adresse où votre jeu stocke actuellement la valeur importante. Ensuite…](<../../images/image (1067).png>)

La **première option** est utile pour savoir quelles **parties** du **code** **utilisent** cette **adresse** (ce qui est utile pour d’autres choses, comme **savoir où vous pouvez modifier le code** du jeu).\
La **deuxième option** est plus **précise** et sera plus utile dans ce cas, car nous voulons savoir **à partir d’où cette valeur est écrite**.

Une fois l’une de ces options sélectionnée, le **débogueur** sera **rattaché** au programme et une nouvelle **fenêtre vide** apparaîtra. Maintenant, **jouez** au **jeu** et **modifiez** cette **valeur** (sans redémarrer le jeu). La **fenêtre** devrait se **remplir** des **adresses** qui **modifient** la **valeur** :

![Valeur inconnue, variation connue - Adresse mémoire aléatoire - Trouver le code : une fois l’une de ces options sélectionnée, le débogueur sera rattaché au programme et une nouvelle fenêtre vide apparaîtra...](<../../images/image (91).png>)

Maintenant que vous avez trouvé l’adresse qui modifie la valeur, vous pouvez **modifier le code à votre guise** (Cheat Engine vous permet de le remplacer très rapidement par des NOP) :

![Valeur inconnue, variation connue - Adresse mémoire aléatoire - Trouver le code : maintenant que vous avez trouvé l’adresse qui modifie la valeur, vous pouvez modifier le code à votre guise (Cheat Engine...](<../../images/image (1057).png>)

Vous pouvez donc maintenant le modifier afin que le code n’affecte pas votre nombre, ou qu’il l’affecte toujours de manière positive.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Adresse mémoire aléatoire - Trouver le pointeur

En suivant les étapes précédentes, trouvez l’emplacement de la valeur qui vous intéresse. Ensuite, en utilisant « **Déterminer ce qui écrit à cette adresse** », identifiez l’adresse qui écrit cette valeur, puis double-cliquez dessus pour afficher le désassemblage :

![Adresse mémoire aléatoire - Trouver le code - Adresse mémoire aléatoire - Trouver le pointeur : en suivant les étapes précédentes, trouvez l’emplacement de la valeur qui vous intéresse. Ensuite, en utilisant « Déterminer...](<../../images/image (1039).png>)

Effectuez ensuite une nouvelle recherche **du code hexadécimal entre « \[] »** (la valeur de $edx dans ce cas) :

![Adresse mémoire aléatoire - Trouver le code - Adresse mémoire aléatoire - Trouver le pointeur : effectuez ensuite une nouvelle recherche du code hexadécimal entre « () » (la valeur de $edx dans ce cas)](<../../images/image (994).png>)

(_S’il y en a plusieurs, il faut généralement choisir l’adresse la plus petite_)\
Nous avons maintenant tro**uvé le pointeur qui modifiera la valeur qui nous intéresse**.

Cliquez sur « **Ajouter une adresse manuellement** » :

![Adresse mémoire aléatoire - Trouver le code - Adresse mémoire aléatoire - Trouver le pointeur : cliquez sur « Ajouter une adresse manuellement »](<../../images/image (990).png>)

Cliquez ensuite sur la case « Pointer » et ajoutez l’adresse trouvée dans la zone de texte (dans cet exemple, l’adresse trouvée dans l’image précédente était « Tutorial-i386.exe »+2426B0) :

![Adresse mémoire aléatoire - Trouver le code - Adresse mémoire aléatoire - Trouver le pointeur : cliquez ensuite sur la case « Pointer » et ajoutez l’adresse trouvée dans la zone de texte (dans cet exemple,...](<../../images/image (392).png>)

(Remarquez que la première « Adresse » est automatiquement renseignée à partir de l’adresse du pointeur que vous avez saisie.)

Cliquez sur OK : un nouveau pointeur sera créé :

![Adresse mémoire aléatoire - Trouver le code - Adresse mémoire aléatoire - Trouver le pointeur : cliquez sur OK : un nouveau pointeur sera créé](<../../images/image (308).png>)

Désormais, chaque fois que vous modifierez cette valeur, vous **modifierez la valeur importante, même si l’adresse mémoire où elle se trouve est différente.**

### <span class="translation-source-anchor" id="code-injection"></span>Injection de code

L’injection de code est une technique qui consiste à injecter du code dans le processus cible, puis à rediriger l’exécution pour qu’elle passe par le code que vous avez écrit (par exemple, vous attribuer des points au lieu de vous en retirer).

Imaginons que vous ayez trouvé l’adresse de l’instruction qui retire 1 point de vie à votre joueur :

![Adresse mémoire aléatoire - Recherche du pointeur - Injection de code : Imaginons que vous ayez trouvé l’adresse de l’instruction qui retire 1 point de vie à votre joueur](<../../images/image (203).png>)

Cliquez sur Afficher le désassembleur pour obtenir le **code désassemblé**.\
Cliquez ensuite sur **CTRL+a** pour ouvrir la fenêtre Auto Assemble, puis sélectionnez _**Template --> Code Injection**_

![Adresse mémoire aléatoire - Recherche du pointeur - Injection de code : Cliquez ensuite sur CTRL+a pour ouvrir la fenêtre Auto Assemble, puis sélectionnez Template -- Code Injection](<../../images/image (902).png>)

Renseignez **l’adresse de l’instruction que vous souhaitez modifier** (ce champ est généralement rempli automatiquement) :

![Adresse mémoire aléatoire - Recherche du pointeur - Injection de code : Renseignez l’adresse de l’instruction que vous souhaitez modifier (ce champ est généralement rempli automatiquement)](<../../images/image (744).png>)

Un modèle sera généré :

![Adresse mémoire aléatoire - Recherche du pointeur - Injection de code : Un modèle sera généré](<../../images/image (944).png>)

Insérez donc votre nouveau code assembleur dans la section « **newmem** » et supprimez le code d’origine de « **originalcode** » si vous ne souhaitez pas qu’il soit exécuté. Dans cet exemple, le code injecté ajoutera 2 points au lieu d’en retirer 1 :

![Adresse mémoire aléatoire - Recherche du pointeur - Injection de code : Insérez donc votre nouveau code assembleur dans la section « newmem » et supprimez le code d’origine de « originalcode » si vous...](<../../images/image (521).png>)

**Cliquez sur Exécuter, et votre code devrait être injecté dans le programme, modifiant ainsi le comportement de cette fonctionnalité!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Injection de code résistante aux relocalisations avec des signatures AOB

Un script qui intercepte `game.exe+123456` peut cesser de fonctionner après l’ASLR ou une mise à jour logicielle. Une **signature AOB (Array of Bytes)** repère plutôt l’instruction à partir du code machine qui l’entoure. Utilisez `aobscanmodule` pour limiter la recherche à un module. La signature doit être suffisamment longue pour ne renvoyer qu’une seule correspondance. Utilisez des jokers pour les octets de relocalisation, les adresses et les autres octets susceptibles de changer. Ne remplacez pas par des jokers toute l’instruction que vous devez restaurer.<sup>[[4]](#references)</sup>

Dans Memory View, sélectionnez l’instruction et utilisez **Tools → Auto Assemble → Template → AOB Injection**. Le bloc `[DISABLE]` généré est important. Il doit restaurer chaque octet écrasé et libérer l’allocation.<sup>[[4]](#references)</sup>

<details>
<summary>Squelette minimal d’injection AOB x64</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Avant d’activer le script, vérifiez les points suivants :

1. L’AOB renvoie **une seule** adresse. Si plusieurs adresses sont renvoyées, ajoutez des instructions stables de part et d’autre.
2. Le saut remplace des instructions complètes. Ne scindez jamais une instruction.
3. La zone allouée doit être accessible depuis le saut généré. Sur x64, une allocation éloignée peut nécessiter un saut de 14 octets.
4. Le code injecté préserve les registres, les indicateurs et l’alignement de la pile attendus par la fonction d’origine.
5. Le bloc de désactivation restaure exactement les octets d’origine. Testez plusieurs fois l’activation et la désactivation avant d’enregistrer la table.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Méthode fiable pour les pointeurs

Un pointeur trouvé lors d’une exécution n’est qu’un candidat. Créez des cartes de pointeurs lors de plusieurs nouvelles exécutions et relancez l’analyse en les utilisant toutes. Redémarrez la cible entre les captures afin que l’ASLR et les allocations du tas changent. Privilégiez les chemins dont la base est un module ou un autre symbole stable. Écartez les chemins qui ne fonctionnent qu’avec une seule sauvegarde, un seul niveau ou une seule instance d’objet.

Le filtre **le pointeur doit se terminer par des décalages spécifiques** et son option d’écart peuvent conserver des chemins utiles lorsqu’un champ voisin change d’emplacement entre les versions. La version 7.5 a également ajouté ce réglage de l’écart. Il s’agit d’un filtre, et non d’une preuve de stabilité d’une chaîne de pointeurs.<sup>[[1]](#references)</sup>

Lorsqu’une structure se déplace trop souvent pour l’analyse des pointeurs, interceptez l’instruction qui y accède. Capturez le pointeur de l’objet actif depuis un registre dans un symbole alloué. Cette méthode est souvent plus fiable pour les listes d’entités et les objets gérés.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Tracer le code au lieu d’analyser les valeurs

Utilisez **Rechercher ce qui écrit à cette adresse** lorsque la valeur est modifiée directement. Utilisez **Rechercher ce qui accède à cette adresse** lorsque vous avez besoin de l’objet propriétaire ou que l’écriture passe par des données copiées. Déclenchez une seule action dans la cible. Comparez ensuite le nombre d’occurrences et l’état des registres.

**Ultimap 2** utilise Intel Processor Trace sur les processeurs Intel compatibles. Il enregistre le flux de contrôle exécuté avec moins d’interruptions que le pas-à-pas de chaque instruction. Filtrez le code exécuté pendant l’action intéressante et éliminez celui qui a également été exécuté lors d’une capture au repos. Intel PT n’est pas une fonctionnalité furtive. La cible peut toujours détecter le traçage, les changements de timing ou Cheat Engine lui-même.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 a également ajouté une interface Intel PT fournie par Windows. L’ancien mode Ultimap reposant sur DBVM et le mode Intel PT ont des exigences matérielles et système différentes. Ne supposez pas qu’un processeur compatible avec DBVM prend en charge Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Choix du débogueur et des points d’arrêt

Choisissez le débogueur le moins intrusif qui fonctionne :

- **Débogueur Windows** est simple, mais génère des événements de débogage ordinaires. Les vérifications anti-débogage peuvent le détecter.
- **Débogueur VEH** gère les points d’arrêt au moyen d’un gestionnaire d’exceptions vectoriel. Il évite certaines vérifications anti-débogage élémentaires, mais n’est pas invisible.
- Les **points d’arrêt matériels** ne modifient pas les octets de l’instruction, mais x86/x64 ne fournit qu’un petit nombre de registres de débogage.
- Les **points d’arrêt logiciels** remplacent un octet par `INT3`. Ils sont faciles à détecter et peuvent entrer en conflit avec les vérifications d’intégrité.
- Le débogueur **DBVM** déplace certaines opérations sous le système d’exploitation invité. Il dispose de privilèges bien plus élevés et peut faire planter l’hôte s’il est mal configuré.

Cheat Engine 7.5 peut utiliser un saut d’un octet reposant sur un gestionnaire d’exceptions et `INT3` lorsqu’il n’y a pas assez de place pour un saut relatif normal. Traitez-le comme un point d’arrêt logiciel. Vérifiez le déroulement des exceptions et ne supposez pas que cela contourne les contrôles anti-altération.<sup>[[1]](#references)</sup>

DBVM est un hyperviseur, pas un interrupteur général d’invisibilité. Utilisez-le uniquement dans un environnement de test jetable. N’exposez pas son interface de contrôle à du code non fiable. Les systèmes anti-triche au niveau du noyau et les produits de protection des terminaux peuvent toujours détecter le pilote, l’état de l’hyperviseur ou la mémoire modifiée.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Environnements d’exécution gérés et fonctionnalités récentes des versions 7.6/7.7

Pour les cibles Mono, IL2CPP, .NET et Java, privilégiez les métadonnées d’exécution plutôt que les recherches à l’aveugle lorsqu’elles sont disponibles. Ouvrez **Mono → Activer les fonctionnalités Mono** ou la fenêtre d’informations correspondante de l’environnement d’exécution. Repérez d’abord la classe, le champ ou la méthode. Utilisez ensuite le désassemblage natif lorsque la méthode gérée est compilée à la volée (JIT).

La version 7.6 a ajouté `AOBSCANEX` pour les signatures limitées à la mémoire exécutable, une interface de débogage `gdbserver`, l’inspection des métadonnées Java, une énumération IL2CPP plus rapide et une option d’analyse des pointeurs qui ignore l’octet supérieur du pointeur utilisé par le balisage mémoire ARM. La version 7.7 a ajouté des compilations natives pour Linux, `HOOK`/`UNHOOK`, `aobscanfunction`, une meilleure recherche des méthodes génériques Mono, une prise en charge améliorée des structures PDB et une analyse élémentaire des structures d’Unreal Engine.<sup>[[3]](#references)</sup>

Ces ajouts permettent un flux de travail utile :

1. Résolvez une méthode gérée ou un champ statique à partir des métadonnées.
2. Suivez ou désassemblez le code natif généré pour cette méthode.
3. Utilisez `AOBSCANEX` ou `aobscanfunction` pour repérer une signature exécutable stable.
4. Générez un hook réversible. Conservez les instructions d’origine et validez le chemin de désactivation.
5. Vérifiez à nouveau la signature après chaque mise à jour de la cible. Une correspondance réussie ne garantit pas que la logique environnante conserve le même sens.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Cibles distantes avec `ceserver`

`ceserver` met à la disposition de l’interface graphique de Cheat Engine l’énumération des processus, l’accès à la mémoire et le débogage. Les compilations officielles prennent en charge Linux et Android. Exécutez la version correspondant à l’architecture de la cible et connectez-vous par l’onglet **Réseau** . Sur Android, la redirection du port par défaut évite de l’exposer sur le réseau :<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Le pont tiers `frida-ceserver` peut fournir une interface compatible avec Cheat Engine pour les cibles iOS. Il ne s’agit pas du `ceserver` officiel, et les opérations prises en charge peuvent différer.<sup>[[2]](#references)</sup>

Partez du principe que le protocole accorde un accès de niveau débogueur. Limitez l’écoute à l’interface de bouclage ou placez-la derrière un tunnel SSH/ADB. N’exposez jamais le port TCP 52736 à un réseau non fiable. Arrêtez le serveur à la fin de la session.

## <span class="translation-source-anchor" id="operational-safety"></span>Sécurité opérationnelle

Ne vous connectez qu’à des logiciels dont vous êtes propriétaire ou que vous êtes autorisé à tester. N’exécutez pas Cheat Engine à côté d’un jeu en ligne ou d’un système de production. Les écritures en mémoire, le code injecté, les pilotes et DBVM peuvent faire planter ou corrompre la cible.<sup>[[3]](#references)</sup>

Téléchargez les compilations depuis le site officiel ou compilez le code source publié. Les produits de sécurité classent souvent les éditeurs mémoire, les débogueurs et leurs pilotes parmi les outils de piratage. Ne désactivez pas globalement la protection de l’hôte. Utilisez une machine virtuelle ou un hôte de laboratoire dédié et vérifiez l’artefact avant de l’exécuter.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Notes de version de Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Pont frida-ceserver pour les cibles distantes](https://github.com/gmh5225/frida-ceserver)
- [3] [Actualités officielles de la version de Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki de Cheat Engine : AOB de l’Auto Assembler](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
