# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Exploitation des conditions de concurrence dans le noyau via les chemins lents du gestionnaire d’objets

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Pourquoi élargir la fenêtre de concurrence est important

De nombreuses élévations de privilèges locales dans le noyau Windows suivent le schéma classique `check_state(); NtOpenX("name"); privileged_action();`. Sur le matériel moderne, la résolution d’un nom court par un `NtOpenEvent`/`NtOpenSection` à froid prend environ 2 µs, ne laissant presque pas le temps de modifier l’état vérifié avant l’exécution de l’action privilégiée. En forçant délibérément la recherche dans l’espace de noms du gestionnaire d’objets (OMNS) à l’étape 2 à prendre des dizaines de microsecondes, l’attaquant dispose de suffisamment de temps pour remporter systématiquement des courses autrement aléatoires, sans avoir à effectuer des milliers de tentatives.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Les mécanismes internes de recherche du gestionnaire d’objets en bref

* **Structure de l’OMNS** – Les noms tels que `\BaseNamedObjects\Foo` sont résolus répertoire par répertoire. Pour chaque composant, le noyau doit trouver et ouvrir un *répertoire d’objets* , puis comparer des chaînes Unicode. Des liens symboliques (par exemple, des lettres de lecteur) peuvent être parcourus en chemin.
* **Limite de UNICODE_STRING** – Les chemins de l’OM sont stockés dans une `UNICODE_STRING` dont `Length` est une valeur de 16 bits. La limite absolue est de 65 535 octets (32 767 points de code UTF-16). Avec des préfixes comme `\BaseNamedObjects\`, l’attaquant contrôle encore environ 32 000 caractères.
* **Prérequis de l’attaquant** – Tout utilisateur peut créer des objets dans des répertoires accessibles en écriture, comme `\BaseNamedObjects`. Lorsque le code vulnérable utilise un nom situé dans ce répertoire ou suit un lien symbolique qui y aboutit, l’attaquant contrôle les performances de la recherche sans disposer de privilèges particuliers.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Primitive de ralentissement n° 1 – Un composant unique de longueur maximale

Le coût de résolution d’un composant est à peu près proportionnel à sa longueur, car le noyau doit comparer les chaînes Unicode à chaque entrée du répertoire parent. La création d’un événement dont le nom fait 32 ko augmente immédiatement la latence de `NtOpenEvent`, qui passe d’environ 2 µs à 35 µs sous Windows 11 24H2 (plateforme de test Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Remarques pratiques*

- La limite de longueur peut être atteinte avec n’importe quel objet nommé du noyau (événements, sections, sémaphores…).
- Des liens symboliques ou des points d’analyse syntaxique peuvent rediriger un nom « victime » court vers ce composant géant, de sorte que le ralentissement s’applique de manière transparente.
- Comme tout se trouve dans des espaces de noms accessibles en écriture aux utilisateurs, la charge utile fonctionne avec un niveau d’intégrité utilisateur standard.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Primitive de ralentissement n° 2 – Répertoires récursifs profonds

Une variante plus agressive alloue une chaîne de milliers de répertoires (`\BaseNamedObjects\A\A\...\X`). Chaque étape déclenche la logique de résolution des répertoires (vérifications des ACL, recherches dans les tables de hachage, comptage des références) ; la latence par niveau est donc supérieure à celle d’une simple comparaison de chaînes. Avec environ 16 000 niveaux (limités par la même taille de `UNICODE_STRING`), les temps mesurés dépassent le seuil de 35 µs atteint avec des composants uniques longs.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Alternez les caractères à chaque niveau (`A/B/C/...`) si le répertoire parent commence à refuser les doublons.
* Conservez un tableau de handles afin de pouvoir supprimer proprement la chaîne après l’exploitation et éviter d’encombrer l’espace de noms.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Primitive de ralentissement n° 3 – Répertoires fantômes, collisions de hachage et nouvelles analyses syntaxiques des liens symboliques (des minutes au lieu de microsecondes)

Les répertoires d’objets prennent en charge les **répertoires fantômes** (recherches de secours) et les tables de hachage à compartiments pour leurs entrées. Exploitez les deux, ainsi que la limite de 64 nouvelles analyses syntaxiques des liens symboliques, pour multiplier le ralentissement sans dépasser la longueur de `UNICODE_STRING` :

1. Créez deux répertoires sous `\BaseNamedObjects`, par exemple `A` (miroir) et `A\A` (cible). Créez le second en utilisant le premier comme répertoire miroir (`NtCreateDirectoryObjectEx`), afin que les recherches infructueuses dans `A` se poursuivent dans `A\A`.
2. Remplissez chaque répertoire de milliers de **noms en collision** qui aboutissent dans le même compartiment de hachage (par exemple, en faisant varier les chiffres finaux tout en conservant la même valeur `RtlHashUnicodeString`). Les recherches se dégradent alors en parcours linéaires O(n) au sein d’un seul répertoire.
3. Construisez une chaîne d’environ 63 **liens symboliques du gestionnaire d’objets** qui renvoient à plusieurs reprises vers le long suffixe `A\A\…`, jusqu’à épuiser le budget de reparse. Chaque reparse relance l’analyse depuis le début, multipliant le coût des collisions.
4. La recherche du composant final (`...\\0`) prend alors **plusieurs minutes** sous Windows 11 lorsque chaque répertoire contient 16 000 collisions, ce qui garantit pratiquement la réussite d’une course pour les LPE noyau à tentative unique.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Pourquoi c’est important* : un ralentissement de plusieurs minutes transforme les LPE par course à tentative unique en exploits déterministes.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Notes du nouveau test de 2025 et outils prêts à l’emploi

- James Forshaw a republié cette technique avec des mesures actualisées sous Windows 11 24H2 (ARM64). Les ouvertures de référence restent à environ 2 µs ; un composant de 32 kB porte cette durée à environ 35 µs, et les chaînes combinant répertoire miroir, collisions et 63 reparses atteignent toujours environ 3 minutes, confirmant que ces primitives fonctionnent encore sur les versions actuelles. Le code source et le banc de mesure des performances se trouvent dans la publication Project Zero mise à jour.<sup>[[1]](#references)</sup>
- Vous pouvez automatiser la configuration à l’aide du paquet public `symboliclink-testing-tools` : `CreateObjectDirectory.exe` pour créer la paire miroir/cible et `NativeSymlink.exe` en boucle pour générer la chaîne de 63 sauts. Cela évite d’écrire manuellement des wrappers `NtCreate*` et garantit la cohérence des ACL.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Mesurer votre fenêtre de course

Intégrez un petit banc de mesure à votre exploit pour évaluer la durée de la fenêtre sur le matériel de la victime. L’extrait ci-dessous ouvre l’objet cible `iterations` fois et renvoie le coût moyen par ouverture à l’aide de `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Les résultats alimentent directement votre stratégie d’orchestration de la course (par exemple, le nombre de threads de travail nécessaires, les intervalles de veille et le moment auquel vous devez modifier l’état partagé).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Déroulement de l’exploitation

1. **Repérez l’ouverture vulnérable** – Suivez le chemin d’exécution du noyau (à l’aide des symboles, d’ETW, du traçage par hyperviseur ou de la rétro-ingénierie) jusqu’à trouver un appel `NtOpen*`/`ObOpenObjectByName` qui parcourt un nom contrôlé par l’attaquant ou un lien symbolique dans un répertoire accessible en écriture à l’utilisateur.
2. **Remplacez ce nom par un chemin lent**
   - Créez le composant long ou la chaîne de répertoires sous `\BaseNamedObjects` (ou sous une autre racine OM accessible en écriture).
   - Créez un lien symbolique afin que le nom attendu par le noyau pointe désormais vers le chemin lent. Vous pouvez rediriger la recherche de répertoire du pilote vulnérable vers votre structure sans toucher à la cible d’origine.
3. **Déclenchez la course**
   - Le thread A (victime) exécute le code vulnérable et reste bloqué pendant la recherche lente.
   - Le thread B (attaquant) modifie l’état protégé (par exemple, en remplaçant un handle de fichier, en réécrivant un lien symbolique ou en modifiant les paramètres de sécurité de l’objet) pendant que le thread A est occupé.
   - Lorsque le thread A reprend et effectue l’action privilégiée, il observe un état périmé et exécute l’opération contrôlée par l’attaquant.
4. **Nettoyez** – Supprimez la chaîne de répertoires et les liens symboliques pour ne pas laisser de traces suspectes ni perturber les utilisateurs légitimes d’IPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Chaîne appliquée : espaces réservés modifiables Cloud Files + commutation de chemin du gestionnaire d’objets

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), publié comme moyen de contourner RoguePlanet (CVE-2026-50656), illustre un schéma d’exploitation plus général : faire en sorte qu’un scanner doté de privilèges classe une représentation d’un fichier logique, puis en modifier à la fois les octets et la résolution de l’espace de noms avant que la mesure corrective ne l’utilise. La preuve de concept combine une attaque TOCTOU lors de l’hydratation de Cloud Files, un mécanisme de repli vers un répertoire fantôme du gestionnaire d’objets, la capture d’un nom généré par CLFS et un lien vers un partage administratif local afin de transformer le nettoyage par Defender en écriture d’une DLL protégée.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Substituer du contenu lors de l’hydratation de Cloud Files

Enregistrer un répertoire accessible en écriture par l’attaquant comme racine de synchronisation Cloud Files, connecter un rappel `CF_CALLBACK_TYPE_FETCH_DATA` et créer un espace réservé dont la taille annoncée correspond à un déclencheur de détection déterministe, comme l’archive ZIP EICAR. Le premier chargement renvoie le déclencheur et modifie l’état du rappel ; les chargements suivants renvoient la charge utile. Une fois que le scanner a classé la première représentation, récupérer la clé de transfert et relancer l’hydratation avec des métadonnées correspondant à la taille de la charge utile, puis forcer l’hydratation jusqu’à la fin du fichier.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

La frontière de sécurité échoue si l’analyse, le verdict et la mesure corrective ne se réfèrent qu’à un chemin ou à l’identité de l’espace réservé : ni l’un ni l’autre ne garantit que l’hydratation ultérieure renverra les octets qui ont été inspectés.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Modifier un chemin invariant au moyen d’un mécanisme de repli vers un répertoire fantôme

Créer un répertoire cible du gestionnaire d’objets et un second répertoire avec `NtCreateDirectoryObjectEx`, en passant le handle de la cible comme répertoire fantôme/de repli. Placer une entrée `WD_SCAN` de même nom dans les deux couches de résolution : l’entrée visible pointe vers le répertoire de travail normal, tandis que l’entrée de repli pointe vers `\CLFS\??\<working-directory>`. Fournir à Defender uniquement le chemin invariant ci-dessous ; supprimer le lien visible pendant l’opération fait résoudre la même chaîne vers l’entrée adossée à CLFS.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Cela diffère de l’utilisation de répertoires fantômes dans le seul but de ralentir la recherche : l’attaquant modifie la **signification** d’un chemin précédemment accepté sans en changer la chaîne.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Capturer le nom généré et installer un lien propre au nom de fichier

Surveiller le répertoire de travail avec `ReadDirectoryChangesW`. À la première notification `FILE_ACTION_ADDED`, supprimer le lien visible `WD_SCAN` pour activer la résolution de repli. Capturer le deuxième nom de fichier généré, ouvrir le fichier lié à CLFS et verrouiller la plage `0..MAXLONGLONG` avec `LockFileEx`. Pendant que l’opération privilégiée est bloquée, remplacer `WD_SCAN` dans le répertoire visible par un véritable répertoire du gestionnaire d’objets et créer un lien symbolique enfant dont le nom est dérivé du nom de fichier observé (la preuve de concept en retire les quatre derniers caractères). Le faire pointer vers la destination protégée via SMB local :<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Le processus non privilégié ne peut pas écrire lui-même dans cette destination, mais le contexte SYSTEM de Defender peut parcourir le partage administratif en boucle locale. L’observation du nom généré, combinée à un lien du gestionnaire d’objets spécifique au nom de fichier, évite d’avoir à prédire à l’avance l’artefact de remédiation.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Stabiliser la course au nettoyage et déclencher un chargeur privilégié

Avant l’analyse, la preuve de concept stocke un PE valide (`ntdll.dll`) dans le flux de données alternatif NTFS `:stream` de l’espace réservé. Une fois la redirection effectuée et le fichier de base protégé créé, ouvrir `phoneinfo.dll:stream` avec des droits d’exécution et conserver une correspondance `PAGE_EXECUTE_READ | SEC_IMAGE` active pendant la reprise du nettoyage ; les objets fichier/section actifs limitent la suppression ou le remplacement lors de la dernière course. L’hydratation relancée renvoie alors la DLL de charge utile au lieu d’EICAR ; le fichier de base protégé contient donc du code contrôlé par l’attaquant.<sup>[[4]](#references)</sup>

Une écriture protégée est alors convertie en exécution sous SYSTEM en plaçant un fichier `Report.wer` spécialement conçu dans `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...`, puis en invoquant `\Microsoft\Windows\Windows Error Reporting\QueueReporting` via l’API COM du Planificateur de tâches. Dans cette chaîne, le traitement WER privilégié charge le fichier `C:\Windows\System32\phoneinfo.dll` déposé à cet effet ; une connexion par canal nommé sert de signal d’exécution de la charge utile.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Pistes de détection

Les corrélations utiles sont plus précises que n’importe quel nom de fichier temporaire pris isolément et couvrent toutes les transitions d’espace de noms de la chaîne :<sup>[[4]](#references)</sup>

- Un fournisseur Cloud Files nouvellement enregistré, suivi d’une détection EICAR et de `CF_OPERATION_TYPE_RESTART_HYDRATION` sur le même espace réservé.
- Des chemins du Gestionnaire d’objets contenant `WD_TARGET_*`, `WD_SHADOW_*` ou `WD_SCAN`, en particulier un chemin d’analyse sous `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Création d’un fichier CLFS, suivie d’un verrou exclusif sur le fichier entier et d’un accès en boucle locale à `\\127.0.0.1\C$\Windows\System32\*.dll` depuis un processus de sécurité privilégié.
- Création d’une DLL dans System32 accompagnée d’un ADS NTFS, suivie du mappage du flux avec `SEC_IMAGE`.
- Une entrée de file d’attente WER créée par un attaquant, suivie d’une exécution manuelle inhabituelle de `\Microsoft\Windows\Windows Error Reporting\QueueReporting` et du chargement de l’image de la DLL déposée à cet effet.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Chaîne appliquée : bascule de point de montage déclenchée par un oplock lors d’une remédiation privilégiée

Un schéma d’élévation de privilèges locale réutilisable apparaît lorsqu’un analyseur privilégié examine un fichier contrôlé par l’attaquant, puis le corrige en rouvrant le **chemin d’accès** au lieu de poursuivre avec des descripteurs validés. FalconFlank est un exemple public ciblant le processus de suppression des macros Office de CrowdStrike Falcon ; le dépôt affirme avoir été testé sur Windows 11 25H2 et Windows Server 2025 avec la stratégie pertinente activée, mais ne publie aucun CVE, plage de versions concernées, avis du fournisseur ni état des correctifs ; il faut donc considérer l’affirmation propre au produit comme non vérifiée et dépendante de la version.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Déroulement de la course

1. Construisez une arborescence accessible en écriture dont le nom relatif final convient à la destination visée. L’exemple utilise `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, mais écrit d’abord un document de macro OLE — et non une DLL PE — dans `bcrypt.dll`. La détection fondée sur le contenu déclenche la remédiation tandis que le nom de base contrôlé par l’attaquant est conservé pour le chargement latéral ultérieur.<sup>[[5]](#references)</sup>
2. Ouvrez les répertoires avec un partage étendu et `FILE_OPEN_REPARSE_POINT`, puis demandez un oplock RH asynchrone sur le déclencheur avec `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` et `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Attendez l’événement de l’opération asynchrone et utilisez sa fin comme signal pour basculer le chemin. Une notification de rupture d’oplock RH est indicative et ne prouve pas que toutes les opérations conflictuelles sont bloquées ; l’exploitabilité dépend donc toujours de la séquence exacte d’ouverture et de remédiation de la victime.<sup>[[5]](#references)[[7]](#references)</sup>
3. Après la rupture, supprimez le répertoire feuille avec `FileDispositionInformationEx` (classe d’information 64), en utilisant les indicateurs de suppression et de sémantique POSIX, fermez son descripteur, puis appliquez un `IO_REPARSE_TAG_MOUNT_POINT` au parent désormais vide avec `FSCTL_SET_REPARSE_POINT_EX`. Le point de montage redirige le suffixe inchangé vers une arborescence protégée telle que `\\SystemRoot\\System32\\WindowsPowerShell` ; la définition d’un point d’analyse échoue si le répertoire n’est pas vide, ce qui explique l’étape de suppression précédente.<sup>[[5]](#references)[[8]](#references)</sup>
4. Reprenez le processus privilégié. S’il résout de nouveau la chaîne sans vérifier que la chaîne de répertoires et l’objet final sont bien ceux précédemment inspectés, le même chemin logique mène désormais au répertoire protégé choisi par l’attaquant. Dans l’exemple, la réussite est vérifiée en rouvrant `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` en lecture/écriture depuis le processus d’origine ; cela permet de distinguer la primitive d’écriture par confusion de mandataire de l’étape ultérieure d’exécution de code.<sup>[[5]](#references)</sup>
5. Remplacez le fichier obtenu par la véritable DLL et activez un chargeur privilégié. Le PoC utilise `CreateTransaction` + `CreateFileTransacted`, tronque le fichier, mappe le remplacement de la taille de la DLL, copie le PE et valide la transaction ; TxF associe le handle du fichier et les opérations ultérieures fondées sur ce handle à la transaction, mais il s’agit d’un mécanisme de remplacement intervenant après la course, et non de la cause de la défaillance de la frontière de privilèges.<sup>[[5]](#references)[[9]](#references)</sup>
6. Enfin, exécutez une tâche planifiée privilégiée existante dont le programme recherche le nom de fichier adjacent planté. FalconFlank appelle `\\Microsoft\\Windows\\Application Experience\\MareBackup`, attend que la DLL se connecte à `\\??\\pipe\\FALCONFLANK`, puis supprime le fichier planté. Ne présumez pas du jeton obtenu en vous fondant uniquement sur le nom de la tâche : vérifiez le processus lancé, le chemin du module, le niveau d’intégrité et le jeton sur la version testée.<sup>[[5]](#references)</sup>

La question centrale de l’audit n’est donc pas « le service valide-t-il le chemin d’entrée d’origine ? », mais « chaque mutation privilégiée reste-t-elle liée aux mêmes objets fichier et répertoire ouverts qui ont été validés ? » Conserver les handles pendant la vérification et l’utilisation, ouvrir les objets enfants relativement à un handle de répertoire fiable, rejeter les balises de point d’analyse inattendues et revalider l’identité du fichier avant toute mutation permettent de prévenir cette catégorie de bogues de substitution de chemin.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Détection et triage du PoC

Une détection à forte valeur de signal corrèle la transition de l’espace de noms avec le consommateur privilégié : un en-tête OLE sous un nom de DLL dans un arbre temporaire nommé par GUID, une rupture d’oplock, la suppression de type POSIX du répertoire feuille, la création d’un point de montage ciblant un répertoire Windows protégé, ainsi que la création ou la modification du même nom de fichier sous cette destination. Pour l’exemple public, ajoutez `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, l’exécution manuelle de `MareBackup` et le canal nommé `FALCONFLANK` comme indicateurs plus spécifiques ; aucun ne suffit à lui seul.<sup>[[5]](#references)</sup>

Lors de la reproduction du PoC, tenez compte de trois défauts de fiabilité dans le code source publié : il appelle `FlushFileBuffers` avec le pointeur vers le tableau d’octets intégré plutôt qu’avec le handle du fichier, vérifie un `HRESULT` obsolète après `GetFolder`, `GetTask` et `Run`, et utilise des boucles de nouvelle tentative et d’attente sans limite pour la suppression du répertoire, la création du point d’analyse, l’événement d’oplock et la connexion au canal.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Considérations opérationnelles

- **Combiner les primitives** – Vous pouvez utiliser un nom long *à chaque niveau* d’une chaîne de répertoires pour augmenter encore la latence, jusqu’à atteindre la limite de taille de `UNICODE_STRING`.
- **Bogues à déclenchement unique** – L’élargissement de la fenêtre (de quelques dizaines de microsecondes à plusieurs minutes) rend réalistes les bogues à « déclenchement unique » lorsqu’ils sont associés à l’épinglage de l’affinité CPU ou à la préemption assistée par hyperviseur.
- **Effets secondaires** – Le ralentissement ne touche que le chemin malveillant, de sorte que les performances globales du système restent inchangées ; les défenseurs le remarqueront rarement, sauf s’ils surveillent la croissance de l’espace de noms.
- **Nettoyage** – Conservez les handles de chaque répertoire/objet que vous créez afin de pouvoir appeler `NtMakeTemporaryObject`/`NtClose` ensuite. Sinon, des chaînes de répertoires sans limite peuvent persister après les redémarrages.
- **Courses au niveau du système de fichiers** – Si le chemin vulnérable aboutit à NTFS, vous pouvez ajouter un oplock (par exemple, `SetOpLock.exe` du même ensemble d’outils) sur le fichier sous-jacent pendant le ralentissement de l’OM, immobilisant ainsi le consommateur pendant quelques millisecondes supplémentaires sans modifier le graphe OM.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Recommandations de défense

- Le code du noyau qui s’appuie sur des objets nommés doit revalider l’état sensible du point de vue de la sécurité *après* l’ouverture, ou prendre une référence avant la vérification (ce qui élimine la fenêtre TOCTOU).
- Imposez des limites supérieures à la profondeur et à la longueur des chemins OM avant de déréférencer des noms contrôlés par l’utilisateur. Le rejet des noms trop longs contraint les attaquants à revenir à la fenêtre de quelques microsecondes.
- Instrumentez la croissance de l’espace de noms du gestionnaire d’objets (ETW `Microsoft-Windows-Kernel-Object`) afin de détecter les chaînes suspectes composées de milliers de composants sous `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Project Zero – Techniques d’exploitation de Windows : gagner les conditions de concurrence avec les recherches de chemins](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (révision be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (révision 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn – FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Documentation Microsoft - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Comment utiliser NTFS transactionnel](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
