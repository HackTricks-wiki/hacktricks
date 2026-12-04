# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Datenschutzfreundliche Kommunikation und Weitergabe

{{#include ../banners/hacktricks-training.md}}

Ende-zu-Ende-Verschlüsselung schützt Inhalte. Sie verbirgt nicht automatisch das Konto, die Telefonnummer, das Kontaktnetzwerk, die IP-Adresse, das Push-Token, die Benachrichtigungsvorschau, den Zeitpunkt, Dateimetadaten oder das Verhalten der Empfänger. Wählen Sie ein Tool anhand der Metadaten aus, die es entfernt, und der Beobachter, die es hinzufügt.

Bei metadatenbezogenen Datenlecks in Messengern behandelt [der Zeitpunkt von Zustellbestätigungen](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) die Rückschlüsse auf Clientaktivität und Standort bei WhatsApp, Signal und Threema; während [die Erschöpfung des WhatsApp-Prekey-Bundles](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) ein separates serverseitiges Nachfüll-Orakel ist, für das keine zugestellten Nachrichten erforderlich sind.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Kommunikationsmodelle vergleichen

| Tool/model | Nützliche Eigenschaft | Verbleibende Beobachter und Einschränkungen |
|---|---|---|
| Signal | Ausgereifte Ende-zu-Ende-Verschlüsselung; über Benutzernamen kann der Kontakt aufgenommen werden, ohne die Telefonnummer preiszugeben; Sealed Sender reduziert Metadaten für den Dienst | Für die Registrierung ist eine Telefonnummer erforderlich; Dienst, Push-Anbieter, Kontakte und Endgeräte erhalten weiterhin gewisse Informationen |
| SimpleX | Keine globale Benutzerkennung; Warteschlangen pro Kontakt; optionaler Transport über Tor | Zeitpunkt und Transport über Relays, Push-Dienst, Einladungen und Endgeräte; jüngeres/kleineres Ökosystem |
| Briar | Direkte Synchronisierung; online über Tor; offline über Bluetooth/WLAN; kein zentraler Nachrichtenspeicher | Kontakte und Endgeräte; lokale Funkbeobachter; auf Android ausgerichtet; beide Seiten müssen verfügbar sein oder Mailbox verwenden |
| OnionShare | Direkter Dateiaustausch, Empfang, Chat und Website über einen temporären Onion-Dienst; kein Speicheranbieter | Der Computer des Absenders stellt den Dienst bereit; wer den Link besitzt, kann auf den Zugriff schließen; Zeitpunkt und Endgeräte bleiben sichtbar |
| `age`-verschlüsselte Datei | Einfache Verschlüsselung mit dem Empfängerschlüssel, unabhängig vom Transport | Der Transport sieht Absender, Empfänger, Zeitpunkt und Größe; Dateinamen, Archivmetadaten und Endgeräte bleiben sichtbar |
| Gewöhnliche E-Mail + TLS | Verschlüsselung des Kanals zwischen Servern | Beide E-Mail-Anbieter können Inhalte normalerweise lesen und Routing- sowie Kontometadaten speichern. |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: privater Kontakt ohne Offenlegung der Telefonnummer

Mit Signal-Benutzernamen lässt sich ein Chat beginnen, ohne dass der neue Kontakt die Telefonnummer des Nutzers erfährt. Für die Registrierung ist jedoch weiterhin eine Telefonnummer erforderlich.<sup>[[1]](#references)</sup> „Sealed Sender“ bietet zusätzlichen Metadatenschutz, schützt aber nicht vor sämtlichen IP- oder Timing-Korrelationen.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Ablauf

1. Installieren Sie Signal aus dem offiziellen App-Store oder vom offiziellen Projekt und aktualisieren Sie zuerst das Betriebssystem.
2. Registrieren Sie sich mit einer Nummer, zu deren Nutzung Sie rechtmäßig berechtigt sind. Verwenden Sie keine gemieteten SMS-Aktivierungen, die Nummer einer anderen Person oder ein Anbieterkonto, das mit einer falschen Identität erstellt wurde.
3. Legen Sie unter **Einstellungen → Datenschutz → Telefonnummer** gemäß Ihrem Bedrohungsmodell fest, wer die Nummer sehen und wer das Konto anhand der Nummer finden kann.
4. Erstellen Sie einen Benutzernamen, damit neue Kontakte Sie finden können. Teilen Sie den genauen Link oder QR-Code über einen bereits authentifizierten Kanal. Benutzernamen können geändert werden und sind nicht der Profilname.
5. Deaktivieren Sie den Kontakt-Upload und die entsprechenden Berechtigungen, wenn Ihnen der Komfort den Verlust der Verknüpfbarkeit nicht wert ist. Fügen Sie Kontakte manuell hinzu, sofern die Plattform dies unterstützt.
6. Öffnen Sie die Kontaktdetails und vergleichen Sie vor dem Austausch sensibler Inhalte die Sicherheitsnummer oder den QR-Code über einen zweiten Kanal oder persönlich.
7. Überprüfen Sie verknüpfte Geräte, Registrierungssperre/PIN, Benachrichtigungsvorschauen, Bildschirmsicherheit, Anrufvermittlung, Standardeinstellungen für verschwindende Nachrichten und das Sicherungsverhalten.
8. Senden Sie eine unkritische Testnachricht und tätigen Sie einen Testanruf. Prüfen Sie auf beiden Seiten die Spuren auf Sperrbildschirm, Desktop, Wearables und in Cloud-Benachrichtigungen.
9. Behandeln Sie eine geänderte Sicherheitsnummer oder ein unerwartet verknüpftes Gerät als Anlass für eine Untersuchung und nicht als Warnung, die automatisch verworfen werden kann.

Kombinieren Sie ein pseudonymes Profilbild, eine entsprechende Biografie, Gruppenmitgliedschaften oder einen Zeitplan nicht mit einem Signal-Kontext, der Ihre Identität preisgibt.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: Verbindungen pro Kontakt ohne globale Kennung

SimpleX leitet Nachrichten über unidirektionale Warteschlangen weiter und weist keine netzwerkweite Nutzerkennung zu. In den eigenen Richtlinien werden dennoch Transportsitzungen, temporäre Serverdaten, Abwägungen bei Push-Benachrichtigungen und die Verantwortung für Endgeräte erläutert.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Ablauf

1. Laden Sie einen gepflegten Client vom offiziellen Projekt oder Store herunter und überprüfen Sie den Herausgeber. Verwenden Sie ein dediziertes Betriebssystem- oder App-Profil, wenn Identitäten getrennt bleiben müssen.
2. Erstellen Sie ein **lokales** Profil mit einem kontextspezifischen Anzeigenamen und Bild. Wenn Sie die App ohne Sicherung löschen, können Profil und Verbindungen verloren gehen.
3. Wählen Sie beim ersten Start bewusst den Benachrichtigungsmodus aus. Sofortige mobile Push-Benachrichtigungen können zusätzliche Metadaten an die Infrastruktur von Apple oder Google preisgeben.
4. Erstellen Sie einen einmalig verwendbaren Einladungslink für einen Kontakt. Übermitteln Sie ihn über einen authentifizierten Kanal. Jeder, der eine noch gültige Einladung erhält, kann versuchen, sie zu verwenden.
5. Öffnen Sie nach dem Verbinden die Kontaktdetails und vergleichen Sie den Sicherheitscode persönlich oder über einen unabhängigen, verifizierten Kanal.<sup>[[4]](#references)</sup>
6. Verwenden Sie, sofern unterstützt, ein Inkognito-Profil pro Gruppe, statt dasselbe Profil für nicht zusammengehörige Gruppen wiederzuverwenden.
7. Konfigurieren Sie den vom Client unterstützten Tor-Transport, wenn das lokale Netzwerk oder der Server die direkte IP-Adresse nicht sehen soll. Prüfen Sie nach der Änderung die Verbindung und erzwingen Sie keinen nicht unterstützten System-Proxy.
8. Überprüfen Sie Zustellbestätigungen, Linkvorschauen, Anrufe, automatische Downloads und Datenbankexporte/-sicherungen. Jede dieser Funktionen verändert Metadaten oder die Offenlegung des Endgeräts.
9. Testen Sie die Wiederherstellung auf einem separaten, isolierten Gerät, ohne einen duplizierten Live-Profilzustand auszuführen; das Projekt warnt, dass gleichzeitige Kopien Unterhaltungen stören können.

Eine fehlende globale Kennung hindert einen Kontakt nicht daran, die Identität der Person anhand von Inhalten, wiederverwendeten Profilen, der Zustellung von Einladungen, dem Zeitpunkt oder dem sozialen Netzwerk zu erkennen.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: direkte und störungsresistente Nachrichtenübermittlung

Briar synchronisiert Geräte direkt miteinander – über Tor, wenn eine Internetverbindung besteht, und über Bluetooth/WLAN bei lokalen Ausfällen. Das offizielle Bedrohungsmodell geht lediglich von begrenzter feindlicher Überwachung des Nahbereichsfunks aus; lokale Funkverbindungen sind also nicht unsichtbar.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Ablauf

1. Installieren Sie Briar aus der offiziellen Bezugsquelle und überprüfen Sie die Paketquelle. Verwenden Sie ein unterstütztes Android-Gerät mit aktuellen Sicherheitsupdates.
2. Erstellen Sie ein lokales Konto mit einem einzigartigen, kontextspezifischen Spitznamen und einem starken Passwort. Es gibt keine Möglichkeit, das Passwort zurückzusetzen; stellen Sie sicher, dass sich das Entsperrgeheimnis wiederherstellen lässt.
3. Fügen Sie Kontakte nach Möglichkeit persönlich hinzu, indem Sie die QR-Codes der jeweils anderen Person scannen. So wird der Kontakt authentifiziert und vermieden, einen Link über einen zuordenbaren Kanal zu senden.
4. Aktivieren Sie in den Verbindungseinstellungen nur die benötigten Übertragungswege: Tor/Internet, WLAN und/oder Bluetooth. Deaktivieren Sie lokale Funkverbindungen, wenn sie nicht benötigt werden.
5. Für die asynchrone Zustellung sollten Sie Briar Mailbox auf einem eigens dafür vorgesehenen, dauerhaft eingeschalteten Gerät in Betracht ziehen; erfassen Sie es im Inventar und schützen Sie es physisch wie einen Nachrichtenserver.
6. Senden Sie bei verfügbarer Internetverbindung eine unbedenkliche Testnachricht und testen Sie anschließend den vorgesehenen Ausfallmodus an einem vom Eigentümer genehmigten Ort, an dem das Internet deaktiviert ist.
7. Überprüfen Sie Android-Sicherungen, Benachrichtigungsvorschauen, Screenshots und exportierte Inhalte. Auf den lokalen verschlüsselten Speicher kann zugegriffen werden, wenn das Endgerät entsperrt oder kompromittiert ist.
8. Entfernen Sie verlorene Kontakte oder Geräte und geben Sie den gesamten Kontext auf, wenn die physische Kontrolle oder das Kontopasswort kompromittiert wurde.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: direkter, temporärer Dateitransfer

OnionShare betreibt auf dem Computer des Senders oder Empfängers einen Onion-Dienst; Dateien werden nicht bei einem Speicheranbieter hochgeladen, und der Datenverkehr ist innerhalb von Tor Ende-zu-Ende-verschlüsselt.<sup>[[6]](#references)</sup> Die vollständige Onion-URL ist eine Berechtigung, die den Zugriff ermöglicht, und muss geschützt werden.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Dateifreigabe über die grafische Benutzeroberfläche

1. Installieren Sie OnionShare aus der offiziellen, signierten Bezugsquelle und Tor Browser auf der Empfängerseite.
2. Legen Sie **bereinigte Kopien** der Dateien in einem eigens dafür vorgesehenen Bereitstellungsordner ab. Geben Sie OnionShare keinen Zugriff auf ein persönliches Home-Verzeichnis.
3. Öffnen Sie **Dateien teilen**, fügen Sie nur die bereitgestellten Dateien hinzu, lassen Sie den Schutz durch privaten Schlüssel/Zugriff aktiviert und lassen Sie **Freigabe nach dem Senden der Dateien beenden** für einen Empfänger aktiviert.
4. Starten Sie die Freigabe und senden Sie die vollständige Onion-URL über einen bereits authentifizierten E2EE-Kanal. Fügen Sie sie nicht in E-Mails, Issue-Tracker oder öffentliche Chats ein.
5. Der Empfänger öffnet die URL in Tor Browser, gleicht die erwarteten Dateinamen und die Dateigröße mit dem Sender ab und lädt die Dateien herunter.
6. Beide Seiten vergleichen einen zuvor vereinbarten oder separat übermittelten SHA-256-Prüfwert, um die Integrität zu gewährleisten, wenn die Datei selbst die Sicherheitsgrenze darstellt.
7. Vergewissern Sie sich, dass OnionShare nach dem Download beendet wurde; andernfalls beenden Sie die Freigabe manuell und schließen Sie die Anwendung.
8. Löschen Sie die bereitgestellte Kopie gemäß den Aufbewahrungsrichtlinien und überprüfen Sie die Verlaufs- und Protokolleinstellungen von OnionShare auf unbeabsichtigte Offenlegung von Dateinamen.

### CLI-Workflow

Die offizielle CLI akzeptiert Dateien als Positionsargumente und beendet sich nach der standardmäßig einzelnen abgeschlossenen Freigabe. Auf einem Host mit installierter offizieller CLI und Tor:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Übermitteln Sie die vollständige resultierende URL sicher. Fügen Sie `--public`, `--no-autostop-sharing`, eine ausführliche Protokollierung von Dateinamen oder Persistenz nicht hinzu, es sei denn, das Bedrohungsmodell erfordert die damit verbundene Offenlegung ausdrücklich.<sup>[[7]](#references)</sup>

Behandeln Sie empfangene Dokumente als nicht vertrauenswürdig. Öffnen Sie sie in einer kurzlebigen VM oder einem Renderer im Stil von Dangerzone statt auf dem Host, der Ihre Identität trägt.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Eine Datei unabhängig mit `age` verschlüsseln

Eine transportunabhängige Verschlüsselung ist nützlich, wenn ein Speicher- oder E-Mail-Anbieter Zugriff auf das Objekt haben könnte. Sie verbirgt weder Absender noch Empfänger, Größe, Zeitpunkt oder Dateinamen, sofern diese nicht separat geschützt werden.

### <span class="translation-source-anchor" id="recipient-setup"></span>Einrichtung des Empfängers

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Authentifizieren Sie die öffentliche Empfängerzeichenfolge über einen zweiten Kanal. Der Absender führt dann Folgendes aus:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Der Empfänger entschlüsselt die Datei in einen neuen Pfad:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

Die offizielle CLI weist darauf hin, dass `-o` eine vorhandene Ausgabedatei überschreibt. Verwenden Sie daher ein neues Verzeichnis und überprüfen Sie den Hashwert bzw. den Inhalt, bevor Sie die Datei verschieben.<sup>[[8]](#references)</sup> Senden Sie die Identitätsdatei niemals zusammen mit dem Chiffretext.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Reproduzierbare Pipeline zur Dateibereinigung

Das Entfernen von Metadaten ist formatspezifisch. Bewahren Sie ein verschlüsseltes Original auf, wenn Authentizität, Forensik oder Beweismittelkette eine Rolle spielen, und arbeiten Sie mit einer Kopie.

### <span class="translation-source-anchor" id="jpeg-example"></span>JPEG-Beispiel

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Dies entspricht der sichereren JPEG-Anleitung von ExifTool: Werden blind alle Tags entfernt, können auch Farbinformationen verloren gehen.<sup>[[9]](#references)</sup> Prüfen Sie die Bildpunkte anschließend visuell auf Gesichter, Spiegelungen, Bildschirme, Orientierungspunkte und einzigartige Beschädigungs- oder Rauschmuster.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Workflow für Office-Dokumente und PDFs

1. Bewahren Sie das bearbeitbare Original verschlüsselt und getrennt vom Veröffentlichungskontext auf.
2. Entfernen Sie Kommentare, nachverfolgte Änderungen, ausgeblendete Folien bzw. Tabellenblätter, eingebettete Dateien, persönliche Vorlagen und Dokumenteigenschaften in der Anwendung, mit der das Dokument erstellt wurde.
3. Exportieren Sie eine neue PDF-Datei aus einem eigens dafür eingerichteten, bereinigten Profil; drucken Sie sie nicht über einen Cloud-Drucker.
4. Prüfen Sie die Datei mit formatspezifischen Werkzeugen und einem visuellen Renderer in einer kurzlebigen Umgebung:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Durchsuchen Sie die gerenderte Ausgabe nach Namen, Pfaden, E-Mail-Adressen und Text aus Überarbeitungen. Eine Rasterung kann aktive Strukturen entfernen, beeinträchtigt jedoch Barrierefreiheit und Durchsuchbarkeit und entfernt weder sichtbare Inhalte noch den Schreibstil.
6. Erstellen Sie einen Hashwert des endgültigen Artefakts und übertragen Sie durch den Veröffentlichungskontext **nur** diese Kopie.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: anonyme Autorisierung für Dienstentwickler

Privacy Pass trennt die **Ausgabe** von Token von deren **Einlösung**. Ein Ursprung kann erfahren, dass ein Client über ein vom Aussteller genehmigtes Token verfügt, ohne von der konkreten Interaktion des Clients bei der Token-Ausgabe zu erfahren. Die Wiederverwendung eines Tokens, eindeutige Metadaten, Zeitangaben oder eine Zusammenarbeit können die Verknüpfbarkeit wiederherstellen.<sup>[[10]](#references)</sup>

Sicheres Bereitstellungsmuster:

1. Definieren Sie die Aussage, die das Token belegt (zum Beispiel die Berechtigung für eine Ratenbegrenzung), nicht eine verborgene globale Identität.
2. Verwenden Sie die standardisierte Architektur und die standardisierten Ausstellungsprotokolle; implementieren Sie keine Blind-Signatur-Kryptografie von Grund auf selbst.
3. Trennen Sie die Verwaltung von Aussteller/Attestierer und Ursprungsserver, wenn die gewünschte Eigenschaft dies erfordert.
4. Minimieren Sie öffentliche und private Token-Metadaten und stellen Sie sicher, dass die Anonymitätsmengen groß genug sind.
5. Stellen Sie nach Möglichkeit Token-Pakete vor der Verwendung aus, damit der Ausstellungszeitpunkt nicht ohne Weiteres dem Einlösungszeitpunkt zugeordnet werden kann.
6. Lösen Sie jedes Token nur einmal ein, überprüfen Sie die an den Ursprung gebundene Challenge und löschen Sie abgelaufene Token-Daten.
7. Achten Sie darauf, dass Cookies, IP-Protokollierung und Anwendungskonten die Datenschutzeigenschaft des Tokens nicht unbemerkt aushebeln.
8. Testen Sie, ob sich anhand von Zeitstempeln, Metadaten oder eindeutigen Fehlermeldungen Ereignisse einer kontrollierten Ausstellung und Einlösung in den Protokollen von Aussteller und Ursprungsserver verknüpfen lassen.

Privacy Pass ist eine Anwendungsfunktion und nichts, was Nutzer einem beliebigen Konto nachträglich hinzufügen können.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Checkliste zur Verifizierung der Kommunikation

- [ ] Kontakt, Einladung oder Schlüssel wurden unabhängig authentifiziert.
- [ ] Die Offenlegung von Telefonnummer, Benutzername, Profil, Gruppe und hochgeladenen Kontakten ist bekannt.
- [ ] Direkte IP-Beobachter sowie Beobachter von Relays, Tor, Push-Diensten und lokalen Funkverbindungen sind erfasst.
- [ ] Benachrichtigungsvorschauen, Wearables, verknüpfte Desktop-Geräte und Backups wurden getestet.
- [ ] Dateien wurden bereinigt, bei Bedarf verschlüsselt und in einer Wegwerf-Umgebung geöffnet.
- [ ] Die Wiederherstellung funktioniert, ohne nicht zusammengehörige Identitäten zu verknüpfen.
- [ ] Für Protokolle, den Verlauf und temporäre Freigabedienste gibt es eine Regel zur Abschaltung und Aufbewahrung.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Signal — Telefonnummern-Datenschutz und Benutzernamen](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Versiegelter Absender](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Datenschutzrichtlinie und Nutzungsbedingungen](https://simplex.chat/privacy/) und [Protokolldesign](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Leitfaden zu Datenschutz und Sicherheit](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Funktionsweise](https://briarproject.org/how-it-works/) und [Schnellstart](https://briarproject.org/quick-start/)
- [6] [OnionShare — Sicherheitskonzept](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 – Erweiterte Nutzung und CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` – offizielle CLI und Verwendung](https://github.com/FiloSottile/age)
- [9] [ExifTool-FAQ – Metadaten sicher entfernen](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 – Privacy-Pass-Architektur](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 – HTTP-Authentifizierung](https://www.rfc-editor.org/rfc/rfc9577.html), und [RFC 9578 – Ausstellungsprotokolle](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
