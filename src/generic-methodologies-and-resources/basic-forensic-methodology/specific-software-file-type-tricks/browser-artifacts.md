# <span class="translation-source-anchor" id="browser-artifacts"></span>Browser-Artefakte

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="browsers-artifacts"></span>Browser-Artefakte <a href="#id-3def" id="id-3def"></a>

Browser-Artefakte umfassen verschiedene Arten von Daten, die von Webbrowsern gespeichert werden, beispielsweise den Browserverlauf, Lesezeichen und Cache-Daten. Diese Artefakte befinden sich in bestimmten Ordnern innerhalb des Betriebssystems. Speicherort und Bezeichnung unterscheiden sich je nach Browser, doch im Allgemeinen werden ähnliche Datentypen gespeichert.

Hier eine Übersicht der häufigsten Browser-Artefakte:

- **Browserverlauf**: Zeichnet die Besuche von Websites durch den Benutzer auf und hilft dabei, Besuche auf schädlichen Websites zu erkennen.
- **Autovervollständigungsdaten**: Vorschläge auf Grundlage häufiger Suchanfragen, die in Verbindung mit dem Browserverlauf zusätzliche Einblicke ermöglichen.
- **Lesezeichen**: Vom Benutzer gespeicherte Websites für den schnellen Zugriff.
- **Erweiterungen und Add-ons**: Vom Benutzer installierte Browsererweiterungen oder Add-ons.
- **Cache**: Speichert Webinhalte (z. B. Bilder und JavaScript-Dateien), um die Ladezeiten von Websites zu verkürzen, und ist für forensische Analysen von großem Wert.
- **Anmeldedaten**: Gespeicherte Zugangsdaten.
- **Favicons**: Mit Websites verknüpfte Symbole, die in Tabs und Lesezeichen angezeigt werden und zusätzliche Informationen zu Websitebesuchen liefern können.
- **Browsersitzungen**: Daten zu geöffneten Browsersitzungen.
- **Downloads**: Aufzeichnungen über Dateien, die über den Browser heruntergeladen wurden.
- **Formulardaten**: In Webformulare eingegebene Informationen, die für künftige Vorschläge zum automatischen Ausfüllen gespeichert werden.
- **Miniaturansichten**: Vorschaubilder von Websites.
- **Custom Dictionary.txt**: Wörter, die der Benutzer zum Wörterbuch des Browsers hinzugefügt hat.

## Firefox

Firefox organisiert Benutzerdaten in Profilen, die je nach Betriebssystem an bestimmten Speicherorten abgelegt werden:<sup>[[1]](#references)</sup>

- **Linux**: `~/.mozilla/firefox/`
- **macOS**: `/Users/$USER/Library/Application Support/Firefox/Profiles/`
- **Windows**: `%userprofile%\AppData\Roaming\Mozilla\Firefox\Profiles\`

Eine Datei namens `profiles.ini` in diesen Verzeichnissen führt die Benutzerprofile auf. Die Daten jedes Profils werden in einem Ordner gespeichert, dessen Name in der Variablen `Path` innerhalb von `profiles.ini` angegeben ist. Die Datei befindet sich im selben Verzeichnis wie `profiles.ini`. Fehlt der Ordner eines Profils, wurde er möglicherweise gelöscht.

In jedem Profilordner finden Sie mehrere wichtige Dateien:<sup>[[1]](#references)</sup>

- **places.sqlite**: Speichert Browserverlauf, Lesezeichen und Downloads. Unter Windows können Tools wie [BrowsingHistoryView](https://www.nirsoft.net/utils/browsing_history_view.html) auf die Verlaufsdaten zugreifen.
  - Verwenden Sie gezielte SQL-Abfragen, um Informationen zum Verlauf und zu Downloads auszulesen.
- **bookmarkbackups**: Enthält Sicherungen von Lesezeichen.
- **formhistory.sqlite**: Speichert Daten aus Webformularen.
- **handlers.json**: Verwaltet Protokoll-Handler.
- **persdict.dat**: Benutzerdefinierte Wörterbucheinträge.
- **addons.json** und **extensions.sqlite**: Informationen zu installierten Add-ons und Erweiterungen.
- **cookies.sqlite**: Speicherung von Cookies; zur Untersuchung unter Windows steht [MZCookiesView](https://www.nirsoft.net/utils/mzcv.html) zur Verfügung.
- **cache2/entries** oder **startupCache**: Cache-Daten, die mit Tools wie [MozillaCacheView](https://www.nirsoft.net/utils/mozilla_cache_viewer.html) zugänglich sind.
- **favicons.sqlite**: Speichert Favicons.
- **prefs.js**: Benutzereinstellungen und Voreinstellungen.
- **downloads.sqlite**: Ältere Download-Datenbank, inzwischen in places.sqlite integriert.
- **thumbnails**: Website-Miniaturansichten.
- **logins.json**: Verschlüsselte Anmeldeinformationen.
- **key4.db** oder **key3.db**: Speichert Verschlüsselungsschlüssel zum Schutz vertraulicher Informationen.

Außerdem können Sie die Anti-Phishing-Einstellungen des Browsers überprüfen, indem Sie in `prefs.js` nach Einträgen zu `browser.safebrowsing` suchen. Diese zeigen an, ob die Funktionen für sicheres Surfen aktiviert oder deaktiviert sind.<sup>[[2]](#references)</sup>

Um gespeicherte Anmeldedaten aus einem zugänglichen Profil zu entschlüsseln, muss das [Firefox-Hauptpasswort](https://support.mozilla.org/en-US/kb/use-primary-password-protect-stored-logins), sofern eingerichtet, angegeben oder separat wiederhergestellt werden; das Profil gibt dieses Passwort nicht preis. Vergewissern Sie sich, dass sich mit den wiederhergestellten Anmeldedaten beim zugehörigen Webkonto anmelden lässt. Für den Root-Zugriff unter Unix muss separat nachgewiesen werden, dass die Zugangsdaten auch für die Unix-Authentifizierung als Root akzeptiert werden. Gespeicherte Anmeldedaten können Sie mit [firefox_decrypt](https://github.com/unode/firefox_decrypt) überprüfen. Das folgende Beispiel testet mögliche Hauptpasswörter aus einer Passwortdatei:

```bash:brute.sh
#!/bin/bash

#./brute.sh top-passwords.txt 2>/dev/null | grep -A2 -B2 "chrome:"
passfile=$1
while read pass; do
  echo "Trying $pass"
  echo "$pass" | python firefox_decrypt.py
done < $passfile
```

![Browser-Artefakte – Firefox: echo "$pass" | python firefox decrypt.py](<../../../images/image (692).png>)

## Google Chrome

Google Chrome speichert Benutzerprofile je nach Betriebssystem an bestimmten Speicherorten:<sup>[[1]](#references)</sup>

- **Linux**: `~/.config/google-chrome/`
- **Windows**: `C:\Users\XXX\AppData\Local\Google\Chrome\User Data\`
- **macOS**: `/Users/$USER/Library/Application Support/Google/Chrome/`

In diesen Verzeichnissen befinden sich die meisten Nutzerdaten in den Ordnern **Default/** oder **ChromeDefaultData/** . Die folgenden Dateien enthalten wichtige Daten:<sup>[[1]](#references)</sup>

- **History**: Enthält URLs, Downloads und Suchbegriffe. Unter Windows kann der Browserverlauf mit [ChromeHistoryView](https://www.nirsoft.net/utils/chrome_history_view.html) ausgelesen werden. Die Spalte „Transition Type“ kann verschiedene Bedeutungen haben, darunter Klicks auf Links, eingegebene URLs, Formularübermittlungen und Seitenneuladungen.
- **Cookies**: Speichert Cookies. Zur Untersuchung steht [ChromeCookiesView](https://www.nirsoft.net/utils/chrome_cookies_view.html) zur Verfügung.
- **Cache**: Enthält zwischengespeicherte Daten. Unter Windows können diese mit [ChromeCacheView](https://www.nirsoft.net/utils/chrome_cache_view.html) untersucht werden.

  Desktop-Apps auf Electron-Basis (z. B. Discord) verwenden ebenfalls den Chromium Simple Cache und hinterlassen umfangreiche Artefakte auf dem Datenträger. Siehe:

  {{#ref}}
  discord-cache-forensics.md
  {{#endref}}
- **Bookmarks**: Lesezeichen des Nutzers.
- **Web Data**: Enthält den Formularverlauf.
- **Favicons**: Speichert Website-Favicons.
- **Login Data**: Enthält Anmeldedaten wie Benutzernamen und Passwörter.
- **Current Session**/**Current Tabs**: Daten zur aktuellen Browsersitzung und den geöffneten Tabs.
- **Last Session**/**Last Tabs**: Informationen zu den Websites, die während der letzten Sitzung vor dem Schließen von Chrome aktiv waren.
- **Extensions**: Verzeichnisse für Browsererweiterungen und Add-ons.
- **Thumbnails**: Speichert Website-Miniaturansichten.
- **Preferences**: Eine sehr informationsreiche Datei mit Einstellungen für Plugins, Erweiterungen, Pop-ups, Benachrichtigungen und mehr.
- **Integrierter Phishing-Schutz des Browsers**: Um zu prüfen, ob der Phishing- und Malware-Schutz aktiviert ist, führen Sie `grep 'safebrowsing' ~/Library/Application Support/Google/Chrome/Default/Preferences` aus. Suchen Sie in der Ausgabe nach `{"enabled: true,"}`.<sup>[[2]](#references)</sup>

Das Verzeichnis `Local Extension Settings/<extension-id>/` eines Chromium-Profils kann lokale Daten von Erweiterungen enthalten, darunter Schlüsselmaterial von Passwort-Managern. Beispielsweise gibt [Passbolt an, dass sein verschlüsselter privater Schlüssel im lokalen Speicher der Browsererweiterung abgelegt wird](https://www.passbolt.com/docs/user/faq/why-a-browser-extension/), und seine [Chrome-Erweiterungs-ID](https://chromewebstore.google.com/detail/passbolt-open-source-pass/didegimhafipceonhjepacocaffmoppf) identifiziert das betreffende Verzeichnis. Allein das Vorhandensein des Verzeichnisses beweist weder, dass ein Schlüssel vorhanden ist, noch ermöglicht es den Zugriff auf einen Tresor: Der Nutzer muss Zugriff auf die Profildaten, einen verwendbaren privaten Schlüssel und eine Passphrase sowie einen autorisierten Wiederherstellungs- bzw. Authentifizierungsweg zum Server haben. Ein Tresoreintrag mit einem Passwort für ein Betriebssystemkonto erfordert eine separate Überprüfung, ob das Passwort für mehrere Konten wiederverwendet wird. Bei der routinemäßigen Auflistung sollte nur der Speicherpfad angegeben werden, ohne die LevelDB-Dateien oder Geheimwerte auszulesen.

## <span class="translation-source-anchor" id="sqlite-db-data-recovery"></span>**Wiederherstellung von SQLite-Daten**

Wie Sie in den vorherigen Abschnitten sehen können, verwenden sowohl Chrome als auch Firefox **SQLite** -Datenbanken zum Speichern der Daten. Es ist möglich, **gelöschte Einträge mithilfe des Tools wiederherzustellen** [**sqlparse**](https://github.com/padfoot999/sqlparse) **oder** [**sqlparse_gui**](https://github.com/mdegrazia/SQLite-Deleted-Records-Parser/releases).

## **Internet Explorer 11**

Internet Explorer 11 verwaltet seine Daten und Metadaten an verschiedenen Speicherorten. Dadurch werden gespeicherte Informationen und die zugehörigen Details getrennt, was den Zugriff und die Verwaltung erleichtert.

### <span class="translation-source-anchor" id="metadata-storage"></span>Metadatenspeicherung

Metadaten für Internet Explorer werden in `%userprofile%\Appdata\Local\Microsoft\Windows\WebCache\WebcacheVX.data` gespeichert (wobei VX für V01, V16 oder V24 steht). Die Datei `V01.log` weist möglicherweise abweichende Änderungszeitpunkte im Vergleich zu `WebcacheVX.data` auf. Das deutet darauf hin, dass eine Reparatur mit `esentutl /r V01 /d` erforderlich sein könnte. Diese in einer ESE-Datenbank gespeicherten Metadaten können mit Tools wie photorec wiederhergestellt und mit [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html) untersucht werden. In der Tabelle **Containers** lassen sich die jeweiligen Tabellen oder Container erkennen, in denen die einzelnen Datensegmente gespeichert sind, einschließlich Cache-Details für andere Microsoft-Tools wie Skype.

### <span class="translation-source-anchor" id="cache-inspection"></span>Cache untersuchen

Mit dem Tool [IECacheView](https://www.nirsoft.net/utils/ie_cache_viewer.html) lässt sich der Cache untersuchen. Dazu muss der Speicherort des Ordners mit den extrahierten Cache-Daten angegeben werden. Die Cache-Metadaten umfassen Dateiname, Verzeichnis, Zugriffszähler, URL-Ursprung sowie Zeitstempel für Erstellung, Zugriff, Änderung und Ablauf des Cache-Eintrags.

### <span class="translation-source-anchor" id="cookies-management"></span>Cookies verwalten

Cookies lassen sich mit [IECookiesView](https://www.nirsoft.net/utils/iecookies.html) untersuchen. Die Metadaten umfassen Namen, URLs, Zugriffszähler und verschiedene Zeitangaben. Permanente Cookies werden in `%userprofile%\Appdata\Roaming\Microsoft\Windows\Cookies` gespeichert, Sitzungscookies hingegen im Arbeitsspeicher.

### Download-Details

Die Download-Metadaten sind über [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html) zugänglich. In bestimmten Containern befinden sich Daten wie URL, Dateityp und Download-Speicherort. Die Dateien selbst finden Sie unter `%userprofile%\Appdata\Roaming\Microsoft\Windows\IEDownloadHistory`.

### <span class="translation-source-anchor" id="browsing-history"></span>Browserverlauf

Zum Überprüfen des Browserverlaufs kann [BrowsingHistoryView](https://www.nirsoft.net/utils/browsing_history_view.html) verwendet werden. Dazu müssen der Speicherort der extrahierten Verlaufsdateien angegeben und die Einstellungen für Internet Explorer konfiguriert werden. Zu den Metadaten gehören hier Änderungs- und Zugriffszeitpunkte sowie Zugriffszähler. Die Verlaufsdateien befinden sich unter `%userprofile%\Appdata\Local\Microsoft\Windows\History`.

### <span class="translation-source-anchor" id="typed-urls"></span>Eingegebene URLs

Eingegebene URLs und ihre Nutzungszeitpunkte werden in der Registrierung unter `NTUSER.DAT` in den Schlüsseln `Software\Microsoft\InternetExplorer\TypedURLs` und `Software\Microsoft\InternetExplorer\TypedURLsTime` gespeichert. Erfasst werden die letzten 50 vom Benutzer eingegebenen URLs und die jeweiligen Zeitpunkte ihrer letzten Eingabe.

## Microsoft Edge

Microsoft Edge speichert Benutzerdaten unter `%userprofile%\Appdata\Local\Packages`. Die Pfade für die verschiedenen Datentypen sind:<sup>[[1]](#references)</sup>

- **Profilpfad**: `C:\Users\XX\AppData\Local\Packages\Microsoft.MicrosoftEdge_XXX\AC`
- **Verlauf, Cookies und Downloads**: `C:\Users\XX\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat`
- **Einstellungen, Lesezeichen und Leseliste**: `C:\Users\XX\AppData\Local\Packages\Microsoft.MicrosoftEdge_XXX\AC\MicrosoftEdge\User\Default\DataStore\Data\nouser1\XXX\DBStore\spartan.edb`
- **Cache**: `C:\Users\XXX\AppData\Local\Packages\Microsoft.MicrosoftEdge_XXX\AC#!XXX\MicrosoftEdge\Cache`
- **Zuletzt aktive Sitzungen**: `C:\Users\XX\AppData\Local\Packages\Microsoft.MicrosoftEdge_XXX\AC\MicrosoftEdge\User\Default\Recovery\Active`

## Safari

Safari-Daten werden unter `/Users/$User/Library/Safari` gespeichert. Zu den wichtigsten Dateien gehören:<sup>[[3]](#references)</sup>

- **History.db**: Enthält die Tabellen `history_visits` und `history_items` mit URLs und Zeitstempeln der Besuche. Mit `sqlite3` können Sie Abfragen ausführen.
- **Downloads.plist**: Informationen zu heruntergeladenen Dateien.
- **Bookmarks.plist**: Speichert mit Lesezeichen versehene URLs.
- **TopSites.plist**: Am häufigsten besuchte Websites.
- **Extensions.plist**: Liste der Safari-Browsererweiterungen. Mit `plutil` oder `pluginkit` können Sie sie abrufen.
- **UserNotificationPermissions.plist**: Domains, die Push-Benachrichtigungen senden dürfen. Mit `plutil` können Sie die Datei analysieren.
- **LastSession.plist**: Tabs aus der letzten Sitzung. Mit `plutil` können Sie die Datei analysieren.
- **Integrierter Phishing-Schutz des Browsers**: Überprüfen Sie ihn mit `defaults read com.apple.Safari WarnAboutFraudulentWebsites`. Eine Antwort von 1 zeigt an, dass die Funktion aktiv ist.<sup>[[2]](#references)</sup>

## Opera

Die Daten von Opera befinden sich unter `/Users/$USER/Library/Application Support/com.operasoftware.Opera` und verwenden für Verlauf und Downloads dasselbe Format wie Chrome.

- **Integrierter Phishing-Schutz des Browsers**: Prüfen Sie mit `grep`, ob `fraud_protection_enabled` in der Preferences-Datei auf `true` gesetzt ist.<sup>[[2]](#references)</sup>

Diese Pfade und Befehle sind entscheidend, um auf die von verschiedenen Webbrowsern gespeicherten Browserdaten zuzugreifen und sie zu verstehen.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Forensik von Webbrowsern: Ein Leitfaden zur forensischen Analyse von Webbrowsern](https://nasbench.medium.com/web-browsers-forensics-7e99940c579a)
- [2] [Incident Response unter macOS | Teil 3: Systemmanipulation](https://www.sentinelone.com/labs/macos-incident-response-part-3-system-manipulation/)
- [3] [Incident Response unter OS X: Skripterstellung und Analyse von Jaron Bradley](https://books.google.com/books?id=jfMqCgAAQBAJ\&pg=PA128\&lpg=PA128\&dq=%22This+file)

{{#include ../../../banners/hacktricks-training.md}}
