# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Flux de contrôle piloté par les exceptions et anti-débogage sous Windows

{{#include ../banners/hacktricks-training.md}}

Un programme Windows protégé peut utiliser une exception intentionnelle comme branche : l’instruction qui déclenche la faute ne fait qu’entrer dans un gestionnaire qui sélectionne l’adresse suivante du code utilisateur. Cela masque des arêtes à la désassemblage linéaire et déplace l’étape suivante vers la distribution des exceptions.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>La distribution compte

Un débogueur attaché au processus reçoit une exception de **première chance** avant les gestionnaires de l’application. S’il transmet l’événement comme non géré, Windows recherche les gestionnaires du processus ; si l’exception n’a aucun gestionnaire, elle revient au débogueur comme exception de **dernière chance**. Un débogueur qui intercepte un point d’arrêt ou un événement de pas à pas peut donc modifier l’exécution du gestionnaire du programme.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` enregistre un VEH à l’échelle du processus au début de la liste des gestionnaires vectoriels. Il s’exécute avant le SEH basé sur les trames, mais un enregistrement ultérieur avec priorité maximale peut placer un autre gestionnaire avant lui. Renvoyer `EXCEPTION_CONTINUE_SEARCH` laisse l’exception aux autres gestionnaires ; `EXCEPTION_CONTINUE_EXECUTION` reprend à partir du `CONTEXT` enregistré, y compris les modifications de registres effectuées par le gestionnaire.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Le SEH classique sur x86 utilise des enregistrements chaînés à la pile, que `!exchain` permet d’inspecter. Le x64 natif utilise des entrées `RUNTIME_FUNCTION` dans `.pdata` avec des données de déroulement dans `.xdata`, et non cette chaîne x86. N’appliquez pas la [procédure de débordement SEH x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) à un processus x64 natif.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Transformer une faute en arête de flux de contrôle

Par exemple, un diviseur nul peut déclencher intentionnellement `EXCEPTION_INT_DIVIDE_BY_ZERO` au lieu de signaler un bogue. Le gestionnaire doit reconnaître l’exception et l’adresse de la faute, puis définir `ContextRecord->Rip` (ou `Eip` sur x86) sur une continuation valide avant de renvoyer `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Le cœur du gestionnaire ci-dessous suppose que `fault_site` et `continuation` sont des adresses connues dans le même contexte de flux de contrôle. Une implémentation réelle doit préserver la pile et les registres attendus, et ne doit pas reprendre à la même instruction fautive, sans quoi la faute se reproduira.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Le même mécanisme peut intercepter un `INT3`/`__debugbreak()` intentionnel (`EXCEPTION_BREAKPOINT`) et rediriger l’exécution. Ne **faites pas** aveuglément avancer `Rip` pour « ignorer le point d’arrêt » : l’adresse enregistrée et l’ajustement requis dépendent du piège, du codage de l’instruction et du comportement du débogueur. Comparez `ExceptionRecord->ExceptionAddress` au pointeur d’instruction enregistré et désassemblez les octets avant de choisir la continuation.<sup>[[8]](#references)</sup> Le chargeur [Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) est un exemple distinct utilisant un point d’arrêt matériel, qui modifie l’état de retour d’un appel système du chargeur.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Matérialisation de pages déclenchée par une faute

Un VEH peut transformer une faute de page en **chargeur différé**, et pas seulement en saut. Réservez une plage d’image privée dont les pages ne sont pas validées, ou utilisez des pages mappées protégées lorsque cela est pris en charge. Avant d’exécuter l’image, indexez les sites de relocalisation et les thunks de l’IAT en fonction de leur page de destination. En cas de faute dans cette plage, le gestionnaire valide ou rend inscriptible la page touchée, copie les octets de sa section, applique les relocalisations et les importations de cette page, définit sa protection finale et renvoie `EXCEPTION_CONTINUE_EXECUTION`. L’instruction d’origine est réessayée ; ne **pas** faire avancer `Rip` comme dans un gestionnaire qui ignore la faute. Les pages qui n’ont jamais été touchées n’ont pas besoin de contenir la charge utile en mémoire.<sup>[[11]](#references)</sup>

En cas de violation d’accès, `ExceptionRecord->ExceptionAddress` désigne l’**instruction** qui a provoqué la faute, tandis que `ExceptionInformation[1]` désigne l’adresse accédée.<sup>[[10]](#references)</sup> Vérifiez le code d’exception, le nombre de paramètres et la plage de l’adresse accédée avant de matérialiser une page ; sinon, une faute sans rapport peut être confondue avec une requête du chargeur.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` déclenche `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) au premier accès, et Windows efface automatiquement le bit de garde, le réarmement constitue donc une étape distincte, et non un hook continu.<sup>[[12]](#references)</sup> Veillez à ce que le VEH et toutes les métadonnées dont il a besoin restent accessibles pendant le traitement de l’exception.<sup>[[11]](#references)</sup> Sur x64, les données de déroulement de pile peuvent devoir être disponibles avant la première faute ; le chargeur cité matérialise les pages de manière anticipée avant d’appeler `DllMain` afin d’éviter les conditions de concurrence lors de l’initialisation.<sup>[[11]](#references)</sup> Videz le cache d’instructions après avoir écrit le code et avant de l’exécuter.<sup>[[13]](#references)</sup>

Pour reconstituer ce déroulement lors de la rétro-ingénierie, placez un point d’arrêt sur les violations de page de garde et les violations d’accès de première chance, puis examinez l’enregistrement d’exception, puis transmettez l’événement au gestionnaire de l’application avec `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Utilisez `!vprot` sur l’adresse accédée pour examiner la protection actuelle de sa page.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Une fois la page matérialisée par le gestionnaire, exportez ses octets et comparez-les à l’image du fichier.<sup>[[11]](#references)</sup> Un `!vprot` effectué après la faute ne peut pas prouver que la page était protégée par une garde auparavant, car cet état est à usage unique.<sup>[[11]](#references)[[12]](#references)</sup> Réduisez le champ des filtres d’exception ou des points d’arrêt sur le gestionnaire une fois la plage d’image pertinente connue, afin d’éviter les fautes sans rapport.<sup>[[16]](#references)</sup> Voir [Automatisation des exceptions dans WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) pour configurer les filtres.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Le Trap Flag comme mécanisme conditionnel dépendant du débogueur

Le bit `0x100` dans `EFLAGS`/`RFLAGS` est le Trap Flag (TF). Le définir fait déclencher `STATUS_SINGLE_STEP` (`0x80000004`) à la frontière de l’instruction suivante. Une branche VEH ou SEH peut distinguer un événement d’exécution pas à pas transmis à l’application d’un événement intercepté par un débogueur, mais il s’agit d’une **heuristique régie par la politique d’exception du débogueur**, et non d’une preuve fiable de la présence d’un débogueur.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Si le gestionnaire ne souhaite exécuter qu’une seule étape, effacez `0x100` dans `EFlags` du contexte repris avant de continuer. Distinguez également les étapes provoquées par TF des événements de point d’arrêt matériel en vérifiant l’adresse de déclenchement et l’état de débogage ; les deux peuvent apparaître sous la forme `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Pour les paramètres de première et de seconde chance `sxe` de WinDbg, `sxd` et `sxi`, voir [Automatisation des exceptions dans WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Check Point Research - Anti-Debug : exceptions](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Gestion des exceptions du débogueur](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Documentation Microsoft - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Gestion des exceptions vectorisée](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - Gestion des exceptions x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Apprendre – !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Utilisation d’un gestionnaire d’exceptions vectorisé](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Anti-débogage : instructions d’assemblage](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Architecture x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - Enregistrement d’exception](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Chargement d’image déclenché par une défaillance](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Création de pages de garde](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Documentation Microsoft - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Afficher l’enregistrement d’exception)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Apprentissage Microsoft - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - Filtres d’exception sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Continuer en cas d’exception non gérée)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
