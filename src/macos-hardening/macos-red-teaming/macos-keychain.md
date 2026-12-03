# <span class="translation-source-anchor" id="macos-keychain"></span>macOS-Schlüsselbund

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Wichtige Schlüsselbunde

- Der **Benutzerschlüsselbund** (`~/Library/Keychains/login.keychain-db`) wird zum Speichern von **benutzerspezifischen Anmeldedaten** wie Anwendungs- und Internetpasswörtern, benutzergenerierten Zertifikaten, Netzwerkpasswörtern sowie benutzergenerierten öffentlichen und privaten Schlüsseln verwendet.
- Der **Systemschlüsselbund** (`/Library/Keychains/System.keychain`) speichert **systemweite Anmeldedaten** wie WLAN-Passwörter, Systemstammzertifikate, private Systemschlüssel und Systemanwendungspasswörter.<sup>[[1]](#references)</sup>
  - Weitere Komponenten wie Zertifikate finden sich unter `/System/Library/Keychains/*`.
- Der **Datenschutz-Schlüsselbund** pro Benutzer wird in der Schlüsselbundverwaltung als **Lokale Objekte** oder **iCloud** angezeigt. Er ist von `login.keychain-db` getrennt und enthält sowohl ausschließlich lokal gespeicherte als auch synchronisierbare Objekte. Das Werkzeug `security` ist primär für dateibasierte Schlüsselbunde gedacht. Ein kurzes Ergebnis von `dump-keychain` schließt Anmeldedaten an dieser Stelle daher nicht aus.<sup>[[5]](#references)</sup>
- Unter **iOS** gibt es nur einen **Schlüsselbund** unter `/private/var/Keychains/`. Dieser Ordner enthält außerdem Datenbanken für den `TrustStore`, Zertifizierungsstellen (`caissuercache`) und OCSP-Einträge (`ocspache`).
  - Apps sind im Schlüsselbund auf ihren privaten Bereich beschränkt, der anhand ihrer Anwendungskennung bestimmt wird.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Zugriff auf Schlüsselbundpasswörter

Ein kopierter **dateibasierter** Schlüsselbund liegt nicht im Klartext vor. Für die Offline-Entschlüsselung seiner geschützten Objekte werden das Schlüsselbundpasswort oder gleichwertiges Schlüsselmaterial benötigt; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) ist für dieses Format ausgelegt.<sup>[[1]](#references)</sup> Dies unterscheidet sich von einem Live-Zugriff in einer entsperrten Benutzersitzung, in der die Zugriffskontrollen eines Objekts das Auslesen erlauben oder eine Abfrage auslösen können, ohne dass das Anmeldepasswort erneut eingegeben werden muss. Für den Datenschutz-Schlüsselbund gelten ein anderes Schutz- und Zugriffsgruppenmodell.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Schutz von Schlüsselbund-Einträgen

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACLs dateibasierter Schlüsselbunde

Die folgenden ACL- und Partitionslistenregeln von `SecAccess` beschreiben **dateibasierte** Schlüsselbunde. Für Objekte im Datenschutz-Schlüsselbund werden stattdessen code-signierte Zugriffsgruppen und optionale Bedingungen von `SecAccessControl` verwendet. Aus einem ACL-Dump eines dateibasierten Schlüsselbunds lässt sich nicht auf deren Zugriffsmöglichkeiten schließen.<sup>[[5]](#references)</sup>

Jeder Eintrag in einem dateibasierten Schlüsselbund unterliegt **Zugriffskontrolllisten (ACLs)** , die festlegen, wer verschiedene Aktionen für den Schlüsselbundeintrag ausführen darf, darunter:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Ermöglicht dem Berechtigten, das Geheimnis im Klartext abzurufen.
- **`kSecACLAuthorizationExportWrapped`**: Ermöglicht dem Berechtigten, das Geheimnis im Klartext, verschlüsselt mit einem anderen angegebenen Passwort, abzurufen.
- **`kSecACLAuthorizationAny`**: Ermöglicht dem Berechtigten, jede Aktion auszuführen.

Zu den ACLs gehört außerdem eine **Liste vertrauenswürdiger Anwendungen** , die diese Aktionen ohne Rückfrage ausführen können. Diese Liste kann Folgendes sein:<sup>[[1]](#references)</sup>

- **N`il`** (keine Autorisierung erforderlich, **alle sind vertrauenswürdig**)
- Eine **leere** Liste (**niemand** ist vertrauenswürdig)
- **Liste** spezifischer **Anwendungen**.

Außerdem kann der Eintrag den Schlüssel **`kSecACLAuthorizationPartitionID`,** enthalten, der zur Identifizierung von **teamid, apple** und **cdhash** verwendet wird.<sup>[[1]](#references)[[2]](#references)</sup>

- Wenn die **teamid** angegeben ist, muss die Anwendung dieselbe **teamid** haben, um auf den Eintragswert **zugreifen zu können** , **ohne** dass eine **Abfrage** angezeigt wird.
- Wenn **apple** angegeben ist, muss die App von **Apple** **signiert** sein.
- Wenn **cdhash** angegeben ist, muss die **App** den angegebenen **cdhash** haben.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Erstellen eines dateibasierten Schlüsselbundeintrags

Wenn mit **`Keychain Access.app`** ein **neuer** **Eintrag** erstellt wird, gelten die folgenden Regeln:<sup>[[1]](#references)</sup>

- Alle Apps können verschlüsseln.
- **Keine Apps** können exportieren/entschlüsseln (ohne den Benutzer dazu aufzufordern).
- Alle Apps können die Integritätsprüfung sehen.
- Keine Apps können ACLs ändern.
- Die **partitionID** wird auf **`apple`** gesetzt.

Wenn eine **Anwendung einen Eintrag im Schlüsselbund erstellt**, gelten leicht abweichende Regeln:<sup>[[1]](#references)</sup>

- Alle Apps können verschlüsseln.
- Nur die **erstellende Anwendung** (oder andere ausdrücklich hinzugefügte Apps) kann exportieren/entschlüsseln (ohne den Benutzer dazu aufzufordern).
- Alle Apps können die Integritätsprüfung sehen.
- Keine Apps können die ACLs ändern.
- Die **partitionID** wird auf **`teamid:[teamID here]`** gesetzt.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Auf den Schlüsselbund zugreifen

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

`-S` legt die Partitionsliste des Elements fest, während `-k` das aktuelle Schlüsselbundpasswort bereitstellt, das für diese Änderung erforderlich ist; das Flag zur Passwortübernahme ist veraltet.<sup>[[4]](#references)</sup> Eine erfolgreiche Aktualisierung beweist nicht, dass ein späterer Lesezugriff ohne Rückfrage erfolgt: Ein beobachteter, deaktivierter Prototyp löste weiterhin eine Bestätigungsabfrage aus, als er das Element über `Security.framework` abfragte. Eine passende Partitions-ID ist nur ein Bestandteil der oben beschriebenen ACL- und Vertrauenswürdigkeitsprüfungen für Anwendungen. Überprüfen Sie daher den tatsächlichen Lesezugriff.<sup>[[3]](#references)</sup>

### APIs

> [!TIP]
> Die **Auflistung und Ausgabe von Schlüsselbundgeheimnissen** , die **keine Abfrage auslöst** , ist mit dem Tool [**LockSmith**](https://github.com/its-a-feature/LockSmith) möglich
>
> Weitere API-Endpunkte finden sich im Quellcode von [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Mit dem **Security Framework** lassen sich **Informationen** zu jedem Schlüsselbund-Eintrag auflisten und abrufen. Alternativ können Sie auch das Open-Source-CLI-Tool von Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Einige API-Beispiele:<sup>[[1]](#references)</sup>

- Die API **`SecItemCopyMatching`** liefert Informationen zu jedem Eintrag. Bei ihrer Verwendung können Sie einige Attribute festlegen:
  - **`kSecReturnData`**: Wenn „true“, wird versucht, die Daten zu entschlüsseln (auf „false“ setzen, um mögliche Pop-ups zu vermeiden).
  - **`kSecReturnRef`**: Ruft eine Objektreferenz für einen Schlüssel, ein Zertifikat oder eine Identität ab; Passworteinträge haben keine solche Objektrepräsentation. Verwenden Sie `kSecReturnPersistentRef`, um ein Passwort für eine spätere, gezielte Abfrage zu identifizieren.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Ruft Metadaten zu Einträgen ab.
  - **`kSecMatchLimit`**: Anzahl der zurückzugebenden Ergebnisse.
  - **`kSecClass`**: Art des Schlüsselbund-Eintrags.

**ACLs** für jeden Eintrag abrufen:<sup>[[1]](#references)</sup>

- Mit der API **`SecAccessCopyACLList`** können Sie die **ACL für das Schlüsselbund-Element** abrufen. Sie gibt eine Liste von ACLs zurück (etwa `kSecACLAuthorizationExportClear` und die anderen zuvor genannten), wobei jeder Eintrag Folgendes enthält:<sup>[[1]](#references)[[2]](#references)</sup>
  - Beschreibung
  - **Liste vertrauenswürdiger Apps**. Dazu können gehören:
    - Eine App: /Applications/Slack.app
    - Eine Binärdatei: /usr/libexec/airportd
    - Eine Gruppe: group://AirPort

Daten exportieren:<sup>[[1]](#references)</sup>

- Die API **`SecKeychainItemCopyContent`** ruft den Klartext ab.
- Die API **`SecItemExport`** exportiert Schlüssel und Zertifikate. Möglicherweise müssen Passwörter festgelegt werden, um den Inhalt verschlüsselt zu exportieren.

Dies sind die **Voraussetzungen** , um ein Geheimnis **ohne Rückfrage exportieren zu können**:<sup>[[1]](#references)</sup>

- Wenn **mindestens eine vertrauenswürdige App** aufgeführt ist:
  - Die entsprechenden **Berechtigungen** sind erforderlich (**`Nil`** oder die **Zugehörigkeit** zur Liste der Apps, denen in der Berechtigung der Zugriff auf die geheimen Informationen erlaubt ist).
  - Die Codesignatur muss mit der **PartitionID** übereinstimmen.
  - Die Codesignatur muss mit der einer **vertrauenswürdigen App** übereinstimmen (oder der Code muss Mitglied der richtigen KeychainAccessGroup sein).
- Wenn **allen Apps vertraut wird**:
  - Die entsprechenden **Berechtigungen** sind erforderlich
  - Die Codesignatur muss mit der **PartitionID** übereinstimmen
    - Wenn keine **PartitionID** vorhanden ist, ist dies nicht erforderlich

> [!CAUTION]
> Wenn also **1 App aufgeführt ist**, musst du **Code in diese App einschleusen**.
>
> Wenn **apple** in der **partitionID** angegeben ist, kannst du mit **`osascript`** darauf zugreifen, also auf alles, was allen Apps mit apple in der partitionID vertraut. Dafür kann auch **`Python`** verwendet werden.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Zwei zusätzliche Attribute

- **Invisible**: Ein boolesches Flag, um den Eintrag in der Schlüsselbund-App der **UI** **auszublenden** <sup>[[1]](#references)</sup>
- **General**: Dient zum Speichern von **Metadaten** (also NICHT VERSCHLÜSSELT)<sup>[[1]](#references)</sup>
  - Microsoft speicherte alle Aktualisierungstoken im Klartext, um auf vertrauliche Endpunkte zuzugreifen.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Schlüsselbund für den Datenschutz: aufzählen und anschließend ein Element abfragen

Führe `SecItemCopyMatching` in einer **signierten App im Anmeldekontext des Zielbenutzers** mit `kSecUseDataProtectionKeychain: true` aus. Gehe nicht davon aus, dass `security dump-keychain` oder eine standardmäßige SecItem-Abfrage diesen Speicher durchsucht. Der aufrufende Prozess sieht nur die Zugriffgruppen, für die er autorisiert ist.<sup>[[5]](#references)</sup>

Wenn Testcode innerhalb eines anderen Prozesses ausgeführt wird, richtet sich sein Zugriff auf den Schlüsselbund für den Datenschutz nach den Berechtigungen der Host-Programmdatei. Prüfe die tatsächlichen signierten Berechtigungen mit `codesign -d --entitlements - /path/to/Target.app` und informiere dich über [macOS-Codesignatur-Berechtigungen](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md), um weitere Prüfungen vorzunehmen.<sup>[[7]](#references)</sup>

Fordere zunächst **nur Attribute** für eine Elementklasse an. `kSecAttrSynchronizableAny` berücksichtigt sowohl lokale als auch über iCloud synchronisierbare Treffer; wenn du es weglässt, werden synchronisierbare Elemente ausgeschlossen.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` verhindert bei einer umfassenden Aufzählung die Anzeige der Authentifizierungsoberfläche, überspringt dafür aber geschützte Treffer.<sup>[[9]](#references)</sup> Wiederhole den Vorgang bei Bedarf mit `kSecClassInternetPassword`.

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

Erstelle für einen zulässigen Zugriff auf ein Geheimnis eine **neue**, eng gefasste Abfrage für das ausgewählte Element (z. B. nach Klasse, Dienst und Konto), setze `kSecReturnData: true` und `kSecMatchLimit: kSecMatchLimitOne` und rechne mit einer elementspezifischen Authentifizierungsanforderung oder einem Fehler. Kombiniere `kSecReturnData` bei Passwort-Elementen **nicht** mit `kSecMatchLimitAll`.<sup>[[10]](#references)</sup> Ein Ergebnis `errSecItemNotFound` kann auch auf den falschen Speicher, einen Synchronisierungsfilter oder eine fehlende Berechtigung für die Zugriffgruppe zurückzuführen sein und bedeutet nicht zwangsläufig, dass keine Anmeldedaten vorhanden sind.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [#OBTS v5.0: „Schlossknacken am macOS-Schlüsselbund“ – Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple Developer – kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist – Eine neue Version des MacSync-macOS-Infostealers hat es auf Kryptoenthusiasten und Entwickler abgesehen](https://securelist.com/macsync-new-version/121383/)
- [4] [Spiegelung der Apple-security(1)-Manpage](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Zu Mac-Schlüsselbund-APIs und Implementierungen](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple Developer Forums — SecItem: Grundlagen](https://developer.apple.com/forums/thread/724023)
- [7] [Apple Developer Forums — SecItem: Fallstricke und bewährte Verfahren](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Schlüsselbundobjekte mit Face ID oder Touch ID aufrufen](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
