# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Injection de processus Windows via les noms de threads et les threads en attente

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) transfère des octets dans un processus en cours d’exécution sans `WriteProcessMemory` ; Waiting Thread Hijacking (WTH) les exécute sur un thread existant sans `SetThreadContext` ni création d’un thread distant.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Ce sont des **primitives d’injection de processus, et non des vulnérabilités d’élévation de privilèges** : l’injecteur doit toujours avoir accès au processus et au thread cibles. Les API de description des threads nécessitent Windows 10 version 1607 ou ultérieure.<sup>[[1]](#references)[[3]](#references)</sup> Consultez [Contournement des antivirus (AV)](av-bypass.md) pour découvrir d’autres méthodes d’injection et d’évasion.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling : copie de la charge utile côté cible

`NtSetInformationThread(ThreadNameInformation)` copie une `UNICODE_STRING` fournie dans le stockage du nom du thread. L’appel à `GetThreadDescription` **dans le processus cible** crée ensuite une copie de ce nom dans le tas en mode utilisateur. Cette méthode sépare le transfert de la charge utile de la copie finale en mémoire : l’injecteur peut lire le **pointeur** renvoyé par le tas, tandis qu’un APC exécutant `RtlMoveMemory` dans le processus cible copie les octets vers leur destination.<sup>[[1]](#references)</sup> La technique originale prend également en charge les APC utilisateur spéciaux ; l’implémentation de WhisperHijack utilise plutôt `NtQueueApcThread` classique sur un thread en attente.<sup>[[1]](#references)[[3]](#references)</sup>

Pour chaque bloc d’au plus `0xFFFE` octets, la preuve de concept suit cet ordre. Un événement à réinitialisation automatique dupliqué signale la fin uniquement après que le processus cible a rempli l’emplacement temporaire ; l’injecteur attend ce signal avant de lire le pointeur. L’événement confirme l’APC du pointeur de tas, et non l’APC de copie qui suit. La preuve de concept alerte le même thread après la mise en file de la copie et s’appuie sur l’ordre des APC plutôt que sur un deuxième signal de fin.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

L’adresse temporaire doit être accessible en écriture dans le processus cible et connue de l’injecteur sans qu’il ait à l’écrire au préalable. La preuve de concept originale utilise `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack propose également `PEB.PostProcessInitRoutine` et utilise par défaut `TEB.TlsSlots[63]` (localisé avec `NtQueryInformationThread(ThreadBasicInformation)`). L’emplacement TLS n’est **pas garanti inutilisé** dans toutes les cibles ; écraser un emplacement actif peut perturber ce thread. Activez exactement une option dans `Main.c`. Les vérifications à la compilation rejettent l’absence de sélection PEB/TEB ou les sélections incompatibles.<sup>[[4]](#references)</sup>

Un appel normal à `RtlInitUnicodeString` s’arrêterait au premier caractère nul intégré. Pour transporter des données binaires, initialisez la longueur de `UNICODE_STRING` à l’aide d’un tampon de remplissage non nul de même taille, remplacez les octets de son `Buffer` par le bloc réel, puis transmettez-le à `NtSetInformationThread`. Ce transfert fondé sur la longueur est différent du passage direct du shellcode à `SetThreadDescription` sous forme de chaîne terminée.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking : retour après une attente dans une file

Énumérez les threads avec `NtQuerySystemInformation(SystemProcessInformation)` et recherchez `ThreadState == Waiting` avec `WaitReason == WrQueue`. Un thread bloqué dans un wrapper d’appel système tel que `NtWaitForWorkViaWorkerFactory` a une adresse de retour de l’appelant sauvegardée à `[Rsp]`. Le remplacement de cet emplacement de pile redirige le `ret` du wrapper vers un stub sans modifier `Rip` via `SetThreadContext`. Le stub doit sauvegarder les indicateurs et les registres, **appeler** une charge utile qui retourne, restaurer l’état, puis effectuer un saut via l’adresse de retour d’origine sauvegardée.<sup>[[2]](#references)[[3]](#references)</sup>

Dans le PoC x64, le stub comporte un emplacement de 8 octets pour l’adresse de retour sauvegardée à `+0x00`, des instructions à `+0x08` et la charge utile à `+0x45`. L’emplacement de pile reçoit `allocation_base + 0x08`, et non l’adresse de l’emplacement de données. `WrQueue` ne constitue à lui seul **pas une preuve** d’attente dans une fabrique de threads : les travaux de recherche d’origine identifient également `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` comme un chemin d’attente sur une file d’attente. Vérifiez la pile d’attente/d’appel réelle et que `[Rsp]` correspond bien à l’emplacement de retour prévu avant de vous fier à cette disposition.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Combiner TNC et WTH sans écritures interprocessus

WhisperHijack illustre le workflow combiné sur un processus natif x64 existant. Son Writer sélectionne un processus/thread candidat, tandis qu’un processus enfant Flipper hérite des handles nécessaires au transfert final. Le handle du processus demande `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **et non** `PROCESS_VM_WRITE` ; le PoC actuel ouvre néanmoins le thread avec `THREAD_ALL_ACCESS`. Les contrôles d’accès et les mesures d’atténuation du processus restent applicables.<sup>[[3]](#references)[[4]](#references)</sup>

Le PoC combiné suit cette séquence ; les APC de copie mémoire s’exécutent dans le processus cible, plutôt que par l’intermédiaire d’un handle disposant de droits d’écriture à distance.<sup>[[4]](#references)</sup>

1. Réservez dans le processus cible des blocs libres alignés sur 64 Ko, puis validez leurs pages de 4 Ko en tant que `PAGE_READWRITE`. Le PoC teste des adresses candidates fixes avec `NtQueryVirtualMemory` ; ces adresses sont des choix d’implémentation, et non une exigence de TNC ou de WTH.
2. Assemblez `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, où le pointeur final est `allocation_base + 0x08`. Transmettez ce tampon à l’aide de la boucle de blocs TNC.
3. Dans Flipper, obtenez le `Rsp` du thread en attente avec `NtGetContextThread(CONTEXT_CONTROL)`. Mettez en file une APC `RtlMoveMemory` exécutée dans le processus cible afin de copier la valeur d’origine de 8 octets à `[Rsp]` vers l’emplacement de données du stub.
4. Rendez la région préparée exécutable avec `NtProtectVirtualMemory`. Ce PoC choisit `PAGE_EXECUTE_READWRITE`, car sa charge utile polymorphe se décode elle-même ; WTH n’exige pas en soi une charge utile auto-modifiante.
5. Mettez en file une autre APC `RtlMoveMemory` exécutée dans le processus cible afin de copier le **pointeur de fin préalablement préparé** dans `[Rsp]`, puis appelez `NtAlertThread`. L’ordre FIFO des APC sauvegarde l’adresse de retour d’origine avant de la remplacer ; le retour du wrapper entre dans le stub et, une fois la charge utile exécutée, reprend l’appelant d’origine.

L’absence de `NtWriteVirtualMemory` ne signifie **pas** qu’il n’y a aucune écriture dans le processus cible : `GetThreadDescription` et `RtlMoveMemory` les effectuent à l’intérieur du processus cible.<sup>[[1]](#references)[[3]](#references)</sup> La remise d’APC utilisateur ordinaires dépend également du traitement de la file d’APC par le thread sélectionné ; un instantané de `WrQueue` et une alerte ne garantissent pas généralement une exécution immédiate.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> L’exemple évite la création d’un thread distant, la suspension et le remplacement direct du contexte, mais reste observable via ses APC et la transition de protection.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Check Point Research – Appel par nom de thread](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Détournement de thread en attente](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – PoC et fichier README de WhisperHijack](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – Implémentation de WhisperHijack dans Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
