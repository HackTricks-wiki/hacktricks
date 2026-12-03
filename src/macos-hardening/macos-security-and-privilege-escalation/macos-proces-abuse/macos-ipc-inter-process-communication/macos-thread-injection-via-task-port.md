# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Injection de thread macOS via le port de tâche

{{#include ../../../../banners/hacktricks-training.md}}

## Code

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Détournement de thread

Au départ, la fonction `task_threads()` est appelée sur le port de tâche afin d’obtenir la liste des threads de la tâche distante. Un thread est sélectionné pour être détourné. Cette approche diffère des méthodes conventionnelles d’injection de code, car la création d’un nouveau thread distant est interdite par la mesure d’atténuation qui bloque `thread_create_running()`.<sup>[[1]](#references)</sup>

Pour contrôler le thread, `thread_suspend()` est appelée afin d’en interrompre l’exécution.<sup>[[1]](#references)</sup>

Les seules opérations autorisées sur le thread distant consistent à l’**arrêter** et à le **redémarrer** , ainsi qu’à **récupérer**/**modifier** les valeurs de ses registres. Les appels de fonction à distance sont lancés en définissant les registres `x0` à `x7` avec les **arguments**, en configurant `pc` pour qu’il pointe vers la fonction souhaitée, puis en reprenant l’exécution du thread. Pour éviter que le thread plante après le retour, il faut détecter ce retour.<sup>[[1]](#references)</sup>

Une stratégie consiste à enregistrer un **gestionnaire d’exceptions** pour le thread distant à l’aide de `thread_set_exception_ports()`, puis à définir le registre `lr` sur une adresse invalide avant l’appel de fonction. Cela déclenche une exception après l’exécution de la fonction, qui envoie un message au port d’exception et permet d’inspecter l’état du thread afin de récupérer la valeur de retour. Autre possibilité, reprise de l’exploit *triple_fetch* d’Ian Beer : `lr` est défini de façon à créer une boucle infinie ; les registres du thread sont ensuite surveillés en continu jusqu’à ce que `pc` pointe vers cette instruction.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Ports Mach pour la communication

L’étape suivante consiste à établir des ports Mach afin de permettre la communication avec le thread distant. Ces ports jouent un rôle essentiel dans le transfert de droits d’envoi/de réception arbitraires entre les tâches.<sup>[[1]](#references)</sup>

Pour permettre une communication bidirectionnelle, deux droits de réception Mach sont créés : l’un dans la tâche locale, l’autre dans la tâche distante. Un droit d’envoi pour chaque port est ensuite transféré à la tâche correspondante, ce qui permet l’échange de messages.<sup>[[1]](#references)</sup>

Pour le port local, le droit de réception est détenu par la tâche locale. Le port est créé avec `mach_port_allocate()`. La difficulté consiste à transférer un droit d’envoi vers ce port dans la tâche distante.<sup>[[1]](#references)</sup>

Une stratégie consiste à utiliser `thread_set_special_port()` pour placer un droit d’envoi vers le port local dans le `THREAD_KERNEL_PORT` du thread distant. Le thread distant reçoit ensuite l’instruction d’appeler `mach_thread_self()` afin de récupérer ce droit d’envoi.<sup>[[1]](#references)</sup>

Pour le port distant, le processus est essentiellement inversé. Le thread distant est chargé de générer un port Mach à l’aide de `mach_reply_port()` (`mach_port_allocate()` ne convient pas en raison de son mécanisme de retour). Une fois le port créé, `mach_port_insert_right()` est appelée dans le thread distant pour établir un droit d’envoi. Ce droit est ensuite stocké dans le noyau à l’aide de `thread_set_special_port()`. De retour dans la tâche locale, `thread_get_special_port()` est utilisé sur le thread distant pour obtenir un droit d’envoi vers le port Mach nouvellement alloué dans la tâche distante.<sup>[[1]](#references)</sup>

Une fois ces étapes terminées, les ports Mach sont établis et la communication bidirectionnelle peut être mise en place.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Primitives de base de lecture/écriture mémoire

Dans cette section, nous nous concentrons sur l’utilisation de la primitive d’exécution pour établir des primitives de base de lecture/écriture mémoire. Ces premières étapes sont essentielles pour mieux contrôler le processus distant, même si les primitives ne serviront pas à grand-chose à ce stade. Elles seront bientôt remplacées par des versions plus avancées.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Lecture et écriture de la mémoire à l’aide de la primitive d’exécution

L’objectif est de lire et d’écrire dans la mémoire à l’aide de fonctions spécifiques. Pour **lire la mémoire** :

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Pour **écrire dans la mémoire** :

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Ces fonctions correspondent à l’assembleur suivant :

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Identification des fonctions adaptées

L’analyse des bibliothèques courantes a révélé des candidates adaptées à ces opérations :<sup>[[1]](#references)</sup>

1. **Lecture de la mémoire — `property_getName()`** (libobjc) :

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Écriture en mémoire — `_xpc_int64_set_value()`** (libxpc) :

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Pour effectuer une écriture de 64 bits à une adresse arbitraire :

```c
_xpc_int64_set_value(address - 0x18, value);
```

Une fois ces primitives établies, tout est prêt pour créer une mémoire partagée, une étape importante dans le contrôle du processus distant.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Configuration de la mémoire partagée

L’objectif est d’établir une mémoire partagée entre les tâches locales et distantes afin de simplifier le transfert de données et de faciliter l’appel de fonctions comportant plusieurs arguments. Cette approche s’appuie sur `libxpc` et son type d’objet `OS_xpc_shmem`, fondé sur les entrées mémoire Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Vue d’ensemble du processus

1. **Allocation de mémoire**
   * Allouer de la mémoire à partager à l’aide de `mach_vm_allocate()`.  
   * Utiliser `xpc_shmem_create()` pour créer un objet `OS_xpc_shmem` pour la région allouée.
2. **Création de mémoire partagée dans le processus distant**
   * Allouer de la mémoire à l’objet `OS_xpc_shmem` dans le processus distant (`remote_malloc`).  
   * Copier l’objet modèle local ; il faut encore corriger le droit d’envoi Mach intégré à l’offset `0x18`.
3. **Correction de l’entrée mémoire Mach**
   * Insérer un droit d’envoi avec `thread_set_special_port()` et remplacer le champ `0x18` par le nom de l’entrée distante.
4. **Finalisation**
   * Validez l’objet distant et mappez-le avec un appel distant à `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Prise de contrôle complète

Une fois l’exécution arbitraire et un canal auxiliaire à mémoire partagée disponibles, vous contrôlez de fait le processus cible :<sup>[[1]](#references)</sup>

* **Lecture/écriture arbitraire en mémoire** — utilisez `memcpy()` entre les régions locales et partagées.  
* **Appels de fonctions avec plus de 8 arguments** — placez les arguments supplémentaires sur la pile, conformément à la convention d’appel arm64.  
* **Transfert de ports Mach** — transmettez des droits dans des messages Mach via les ports établis.  
* **Transfert de descripteurs de fichier** — tirez parti des fileports (voir *triple_fetch*).

Tout cela est encapsulé dans la bibliothèque [`threadexec`](https://github.com/bazad/threadexec) pour faciliter sa réutilisation.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Particularités d’Apple Silicon (arm64e)

Sur les appareils Apple Silicon (arm64e), les **codes d’authentification de pointeur (PAC)** protègent toutes les adresses de retour et de nombreux pointeurs de fonction. Les techniques de détournement de thread qui *réutilisent du code existant* continuent de fonctionner, car les valeurs d’origine dans `lr`/`pc` portent déjà des signatures PAC valides. Des problèmes surviennent lorsque vous tentez de sauter vers une mémoire contrôlée par un attaquant :

1. Allouez de la mémoire exécutable dans la cible (`mach_vm_allocate` distant + `mprotect(PROT_EXEC)`).
2. Copiez votre charge utile.
3. Dans le processus *distant* , signez le pointeur :

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Définissez `pc = ptr` dans l’état du thread détourné.

Sinon, respectez les exigences PAC en enchaînant des gadgets/fonctions existants (ROP traditionnelle).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Détection et renforcement de la sécurité avec EndpointSecurity

Le framework **EndpointSecurity (ES)** expose des événements du noyau qui permettent aux défenseurs d’observer ou de bloquer les tentatives d’injection de thread :

* `ES_EVENT_TYPE_AUTH_GET_TASK` – déclenché lorsqu’un processus demande le port de tâche d’un autre processus (p. ex. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – émis chaque fois qu’un thread est créé dans une tâche *différente* .<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (ajouté dans macOS 14 Sonoma) – signale la modification des registres d’un thread existant.

Client Swift minimal qui affiche les événements de thread distant :

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Interrogation avec **osquery** ≥ 5.8 :

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Considérations relatives au runtime renforcé

Distribuer votre application **sans** l’entitlement `com.apple.security.get-task-allow` empêche les attaquants non root d’obtenir son port de tâche. La protection de l’intégrité du système (SIP) bloque toujours l’accès à de nombreux binaires Apple, mais les logiciels tiers doivent explicitement s’y soustraire.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Outils publics récents (2023-2025)

| Outil | Année | Remarques |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Preuve de concept compacte démontrant le détournement de thread tenant compte de PAC sur Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Assistant EndpointSecurity utilisé par plusieurs fournisseurs d’EDR pour détecter les événements `REMOTE_THREAD_CREATE` |

> La lecture du code source de ces projets permet de comprendre les changements d’API introduits dans macOS 13/14 et de rester compatible avec Intel et Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Contourner les restrictions des binaires de la plateforme avec task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine — GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Documentation pour les développeurs Apple](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
