# <span class="translation-source-anchor" id="macos-keychain"></span>Portachiavi macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Portachiavi principali

- Il **portachiavi utente** (`~/Library/Keychains/login.keychain-db`), usato per memorizzare **credenziali specifiche dell’utente** come password delle applicazioni, password Internet, certificati generati dall’utente, password di rete e chiavi pubbliche/private generate dall’utente.
- Il **portachiavi di sistema** (`/Library/Keychains/System.keychain`), che memorizza **credenziali a livello di sistema** come password Wi-Fi, certificati radice di sistema, chiavi private di sistema e password delle applicazioni di sistema.<sup>[[1]](#references)</sup>
  - È possibile trovare altri componenti, come i certificati, in `/System/Library/Keychains/*`
- Il **portachiavi di protezione dei dati** specifico dell’utente appare come **Elementi locali** o **iCloud** in Accesso Portachiavi. È distinto da `login.keychain-db` e include sia elementi solo locali sia elementi sincronizzabili; `security` è principalmente uno strumento per portachiavi basati su file, quindi un risultato breve di `dump-keychain` non esclude la presenza di credenziali qui.<sup>[[5]](#references)</sup>
- In **iOS** esiste un solo **portachiavi** , situato in `/private/var/Keychains/`. Questa cartella contiene anche database per il `TrustStore`, le autorità di certificazione (`caissuercache`) e le voci OSCP (`ocspache`).
  - Le app sono limitate nel portachiavi alla propria area privata, in base al loro identificatore applicativo.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Accesso alle password del portachiavi

Una copia di un portachiavi **basato su file** non è in chiaro. Per decrittare offline i suoi elementi protetti è necessaria la password del portachiavi o materiale chiave equivalente; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) è progettato per questo formato.<sup>[[1]](#references)</sup> È diverso da una lettura in tempo reale in una sessione utente sbloccata, in cui i controlli di accesso agli elementi possono consentire la lettura o richiedere una conferma, senza dover inserire di nuovo la password di accesso. Il portachiavi di protezione dei dati utilizza un modello diverso di protezione e gruppi di accesso.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Protezioni delle voci del portachiavi

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL dei portachiavi basati su file

Le regole ACL di `SecAccess` e dell’elenco delle partizioni riportate di seguito descrivono i portachiavi **basati su file** . Gli elementi del portachiavi di protezione dei dati utilizzano invece gruppi di accesso basati sulla firma del codice e condizioni `SecAccessControl` facoltative; non dedurre la loro accessibilità da un dump ACL basato su file.<sup>[[5]](#references)</sup>

Ogni voce di un portachiavi basato su file è regolata da **elenchi di controllo degli accessi (ACL)** , che stabiliscono chi può eseguire varie azioni sulla voce, tra cui:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: consente al titolare di ottenere il testo in chiaro del segreto.
- **`kSecACLAuthorizationExportWrapped`**: consente al titolare di ottenere il testo in chiaro cifrato con un’altra password fornita.
- **`kSecACLAuthorizationAny`**: consente al titolare di eseguire qualsiasi azione.

Le ACL sono inoltre accompagnate da un **elenco di applicazioni attendibili** che possono eseguire queste azioni senza richiedere conferma. Può trattarsi di:<sup>[[1]](#references)</sup>

- **N`il`** (non è richiesta alcuna autorizzazione, **tutti sono considerati attendibili**)
- Un elenco **vuoto** (**nessuno** è considerato attendibile)
- **Elenco** di **applicazioni** specifiche.

Inoltre, la voce potrebbe contenere la chiave **`kSecACLAuthorizationPartitionID`,** usata per identificare **teamid, apple** e **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Se è specificato **teamid** , l'applicazione deve avere lo **stesso teamid** per **accedere al valore** della voce **senza** una **richiesta di conferma**.
- Se è specificato **apple** , l'app deve essere **firmata** da **Apple**.
- Se è indicato **cdhash** , l'**app** deve avere lo specifico **cdhash**.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Creare una voce del portachiavi basata su file

Quando viene creata una **nuova** **voce** usando **`Keychain Access.app`**, si applicano le regole seguenti:<sup>[[1]](#references)</sup>

- Tutte le app possono cifrare.
- **Nessuna app** può esportare/decifrare (senza chiedere conferma all'utente).
- Tutte le app possono vedere il controllo d'integrità.
- Nessuna app può modificare le ACL.
- Il **partitionID** è impostato su **`apple`**.

Quando un'**applicazione crea una voce nel portachiavi**, le regole sono leggermente diverse:<sup>[[1]](#references)</sup>

- Tutte le app possono cifrare.
- Solo l'**applicazione che ha creato la voce** (o qualsiasi altra app aggiunta esplicitamente) può esportare/decifrare (senza chiedere conferma all'utente).
- Tutte le app possono vedere il controllo d'integrità.
- Nessuna app può modificare le ACL.
- Il **partitionID** è impostato su **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Accesso al portachiavi

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` imposta l'elenco delle partizioni dell'elemento, mentre `-k` fornisce la password attuale del portachiavi, necessaria per apportare la modifica; l'opzione che richiede la password è deprecata.<sup>[[4]](#references)</sup> Un aggiornamento riuscito non garantisce che una lettura successiva avvenga senza richieste di conferma: un prototipo disabilitato osservato ha comunque attivato una richiesta di conferma quando ha interrogato l'elemento tramite `Security.framework`. Un ID di partizione corrispondente è solo una parte dei controlli ACL e delle applicazioni attendibili descritti sopra: verifica quindi il percorso di lettura effettivo.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> L'**enumerazione e l'estrazione dei segreti dal portachiavi** che **non genererà una richiesta di conferma** possono essere eseguite con lo strumento [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Altri endpoint API sono disponibili nel codice sorgente [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Elenca e ottieni **informazioni** su ogni voce del portachiavi utilizzando il **Security Framework** , oppure puoi anche consultare lo strumento CLI open source di Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Alcuni esempi di API:<sup>[[1]](#references)</sup>

- L’API **`SecItemCopyMatching`** fornisce informazioni su ogni voce e consente di impostare alcuni attributi:
  - **`kSecReturnData`**: se è true, tenterà di decrittografare i dati (impostalo su false per evitare possibili finestre pop-up)
  - **`kSecReturnRef`**: ottiene un riferimento a un oggetto chiave, certificato o identità; gli elementi password non hanno questa rappresentazione come oggetto. Usa `kSecReturnPersistentRef` per identificare una password in una query mirata successiva.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: ottiene i metadati delle voci
  - **`kSecMatchLimit`**: numero di risultati da restituire
  - **`kSecClass`**: tipo di voce del portachiavi

Ottieni le **ACL** di ogni voce:<sup>[[1]](#references)</sup>

- Con l’API **`SecAccessCopyACLList`** puoi ottenere l’**ACL dell’elemento del portachiavi**. Restituisce un elenco di ACL (come `kSecACLAuthorizationExportClear` e le altre menzionate in precedenza), in cui ogni voce include:<sup>[[1]](#references)[[2]](#references)</sup>
  - Descrizione
  - **Elenco delle applicazioni attendibili**. Può essere:
    - Un’app: /Applications/Slack.app
    - Un binario: /usr/libexec/airportd
    - Un gruppo: group://AirPort

Esporta i dati:<sup>[[1]](#references)</sup>

- L’API **`SecKeychainItemCopyContent`** recupera il testo in chiaro
- L’API **`SecItemExport`** esporta le chiavi e i certificati, ma potrebbe essere necessario impostare delle password per esportare il contenuto crittografato

Questi sono i **requisiti** per poter **esportare un segreto senza una richiesta di conferma**:<sup>[[1]](#references)</sup>

- Se è elencata **almeno un’app attendibile** :
  - Sono necessarie le **autorizzazioni** appropriate (**`Nil`**, oppure essere **parte** dell’elenco delle app autorizzate nell’autorizzazione ad accedere alle informazioni segrete)
  - La firma del codice deve corrispondere a **PartitionID**
  - La firma del codice deve corrispondere a quella di un’**app attendibile** (oppure essere membro del KeychainAccessGroup corretto)
- Se **tutte le applicazioni sono attendibili**:
  - Servono le **autorizzazioni** appropriate
  - La firma del codice deve corrispondere a **PartitionID**
    - Se non è presente **PartitionID**, non è necessario

> [!CAUTION]
> Quindi, se è **elencata 1 applicazione**, devi **iniettare codice in quell'applicazione**.
>
> Se **apple** è indicato in **partitionID**, puoi accedervi con **`osascript`** , quindi qualunque elemento che consideri attendibili tutte le applicazioni con apple in partitionID. È possibile usare anche **`Python`** .

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Due attributi aggiuntivi

- **Invisible**: è un flag booleano per **nascondere** la voce dall'app Portachiavi nell'**interfaccia utente** <sup>[[1]](#references)</sup>
- **General**: serve a memorizzare **metadati** (quindi NON È CRITTOGRAFATO)<sup>[[1]](#references)</sup>
  - Microsoft memorizzava in testo normale tutti i token di aggiornamento per accedere a endpoint sensibili.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Portachiavi della protezione dei dati: enumerare, quindi interrogare un elemento

Esegui `SecItemCopyMatching` da un'**app firmata nel contesto di accesso dell'utente di destinazione** con `kSecUseDataProtectionKeychain: true`; non dare per scontato che `security dump-keychain` o una query SecItem predefinita esegua una ricerca in questo archivio. Il chiamante vede solo i propri gruppi di accesso autorizzati.<sup>[[5]](#references)</sup>

Se il codice di test viene eseguito all'interno di un altro processo, l'accesso al portachiavi della protezione dei dati dipende dai diritti dell'eseguibile host. Esamina i diritti effettivi della firma con `codesign -d --entitlements - /path/to/Target.app` e consulta [i diritti di firma del codice di macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) per i controlli correlati.<sup>[[7]](#references)</sup>

Per prima cosa richiedi **solo gli attributi** di una classe di elementi. `kSecAttrSynchronizableAny` include sia le corrispondenze locali sia quelle sincronizzabili con iCloud; se lo ometti, gli elementi sincronizzabili vengono esclusi.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` evita la visualizzazione dell'interfaccia di autenticazione durante l'enumerazione ampia, ma esclude le corrispondenze protette.<sup>[[9]](#references)</sup> Se necessario, ripeti con `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Per leggere un segreto consentito, crea una query **nuova** e circoscritta per l'elemento selezionato (ad esempio, classe, servizio e account), imposta `kSecReturnData: true` e `kSecMatchLimit: kSecMatchLimitOne` e prevedi un'autenticazione specifica per l'elemento o un errore. **Non** combinare `kSecReturnData` con `kSecMatchLimitAll` per gli elementi password.<sup>[[10]](#references)</sup> Anche un risultato `errSecItemNotFound` può indicare l'archivio errato, un filtro di sincronizzazione o la mancanza del diritto per il gruppo di accesso, anziché l'assenza di una credenziale.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [#OBTS v5.0: «Scassinare il portachiavi di macOS» - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Sviluppatore Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - Una nuova versione del malware infostealer MacSync per macOS prende di mira gli appassionati di criptovalute e gli sviluppatori](https://securelist.com/macsync-new-version/121383/)
- [4] [Mirror della pagina man di Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — API e implementazioni del portachiavi su Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Forum Apple Developer — SecItem: nozioni fondamentali](https://developer.apple.com/forums/thread/724023)
- [7] [Forum Apple Developer — SecItem: insidie e buone pratiche](https://developer.apple.com/forums/thread/724013)
- [8] [Sviluppatore Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Accesso agli elementi del portachiavi con Face ID o Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Sviluppatore Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
