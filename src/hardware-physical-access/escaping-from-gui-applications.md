# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Aus KIOSKs ausbrechen

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Physisches Gerät überprüfen

| Komponente    | Aktion                                                             |
| ------------ | ------------------------------------------------------------------ |
| Ein-/Ausschalter | Das Aus- und Wiedereinschalten des Geräts kann den Startbildschirm anzeigen    |
| Stromkabel  | Prüfen, ob das Gerät neu startet, wenn die Stromversorgung kurz unterbrochen wird |
| USB-Anschlüsse    | Physische Tastatur mit weiteren Tastenkombinationen anschließen                      |
| Ethernet     | Ein Netzwerkscan oder Sniffing kann weitere Angriffe ermöglichen           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Mögliche Aktionen innerhalb der GUI-Anwendung überprüfen

**Allgemeine Dialogfelder** sind Optionen wie **eine Datei speichern**, **eine Datei öffnen** oder eine Schriftart oder Farbe auswählen ... Die meisten davon **bieten den vollen Funktionsumfang des Explorers**. Das bedeutet, dass Sie auf die Funktionen des Explorers zugreifen können, wenn Sie diese Optionen aufrufen können:

- Schließen/Schließen unter
- Öffnen/Öffnen mit
- Drucken
- Export/Import
- Suchen
- Scannen

Sie sollten prüfen, ob Sie Folgendes tun können:

- Dateien ändern oder neue erstellen
- Symbolische Verknüpfungen erstellen
- Zugriff auf eingeschränkte Bereiche erhalten
- Andere Apps ausführen

### <span class="translation-source-anchor" id="command-execution"></span>Befehlsausführung

Vielleicht kannst du **mit einer Option `Open with`** eine Shell öffnen/ausführen.

#### Windows

Hier findest du weitere Binärdateien, mit denen Befehle ausgeführt (und unerwartete Aktionen durchgeführt) werden können, zum Beispiel _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ : [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Mehr dazu hier: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Umgehen von Pfadbeschränkungen

- **Umgebungsvariablen**: Viele Umgebungsvariablen verweisen auf einen Pfad.
- **Andere Protokolle**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Symbolische Links**
- **Tastenkombinationen**: STRG+N (neue Sitzung öffnen), STRG+R (Befehle ausführen), STRG+UMSCHALT+ESC (Task-Manager), Windows+E (Explorer öffnen), STRG+B, STRG+I (Favoriten), STRG+H (Verlauf), STRG+L, STRG+O (Datei-/Öffnen-Dialog), STRG+P (Druckdialog), STRG+S (Speichern unter)
  - Verstecktes Verwaltungsmenü: STRG+ALT+F8, STRG+ESC+F9
- **Shell-URIs**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC-Pfade**: Pfade zum Verbinden mit freigegebenen Ordnern. Du solltest versuchen, eine Verbindung mit C$ des lokalen Rechners herzustellen ("\\\127.0.0.1\c$\Windows\System32")
  - **Weitere UNC-Pfade:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Eingeschränkte Desktop-Ausbruchsmöglichkeiten (Citrix/RDS/VDI)

- **Navigation über Dialogfelder**: Verwenden Sie Dialogfelder zum *Öffnen/Speichern/Drucken in Datei* als abgespeckten Explorer. Geben Sie `*.*` / `*.exe` in das Dateinamensfeld ein, klicken Sie mit der rechten Maustaste auf Ordner, um **In neuem Fenster öffnen** zu wählen, und verwenden Sie **Eigenschaften → Dateispeicherort öffnen** , um die Navigation zu erweitern.<sup>[[1]](#references)</sup>
- **Aus Dialogen Ausführungspfade erstellen**: Erstellen Sie eine neue Datei und benennen Sie sie in `.CMD` oder `.BAT` um, oder erstellen Sie eine Verknüpfung zu `%WINDIR%\System32` (oder zu einer bestimmten Binärdatei wie `%WINDIR%\System32\cmd.exe`).
- **Umwege zum Starten der Shell**: Wenn Sie zu `cmd.exe` navigieren können, versuchen Sie, eine beliebige Datei per **Drag-and-drop** darauf zu ziehen, um eine Eingabeaufforderung zu starten. Wenn der Task-Manager erreichbar ist (`CTRL+SHIFT+ESC`), verwenden Sie **Neuen Task ausführen**.
- **Umgehung über die Aufgabenplanung**: Wenn interaktive Shells blockiert sind, die Aufgabenplanung aber zulässig ist, erstellen Sie eine Aufgabe, die `cmd.exe` ausführt (GUI `taskschd.msc` oder `schtasks.exe`).
- **Schwache Zulassungslisten**: Wenn die Ausführung anhand des **Dateinamens/der Dateierweiterung** erlaubt wird, benennen Sie Ihre Payload in einen zulässigen Namen um. Wenn sie anhand des **Verzeichnisses** erlaubt wird, kopieren Sie die Payload in einen zulässigen Programmordner und führen Sie sie dort aus.
- **Beschreibbare Pfade für die Zwischenablage finden**: Beginnen Sie mit `%TEMP%` und ermitteln Sie mit Sysinternals AccessChk beschreibbare Ordner.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Nächster Schritt**: Wenn Sie eine Shell erhalten, wechseln Sie zur Windows-LPE-Checkliste:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Binärdateien herunterladen

Konsole: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Registrierungs-Editor: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Über den Browser auf das Dateisystem zugreifen

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | Datei:/C:/windows\\ | Datei:/C:\windows    |
| Datei:/C:\windows\\  | Datei:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| Datei://C:/windows\\ | Datei://C:\windows | Datei://C:\windows/ | Datei://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Tastenkombinationen

- Einrastfunktion – UMSCHALT 5-mal drücken
- Maustasten – UMSCHALT+ALT+NUM
- Hoher Kontrast – UMSCHALT+ALT+DRUCK
- Statusanzeige – NUM 5 Sekunden lang gedrückt halten
- Anschlagverzögerung – rechte UMSCHALTTASTE 12 Sekunden lang gedrückt halten
- WINDOWS+F1 – Windows-Suche
- WINDOWS+D – Desktop anzeigen
- WINDOWS+E – Windows-Explorer starten
- WINDOWS+R – Ausführen
- WINDOWS+U – Center für erleichterte Bedienung
- WINDOWS+F – Suchen
- UMSCHALT+F10 – Kontextmenü
- STRG+UMSCHALT+ESC – Task-Manager
- STRG+ALT+ENTF – Startbildschirm bei neueren Windows-Versionen
- F1 – Hilfe F3 – Suchen
- F6 – Adressleiste
- F11 – Zwischen Vollbildmodus und Fenstermodus in Internet Explorer wechseln
- STRG+H – Internet Explorer-Verlauf
- STRG+T – Internet Explorer – Neuer Tab
- STRG+N – Internet Explorer – Neue Seite
- STRG+O – Datei öffnen
- STRG+S – Speichern STRG+N – Neue RDP-/Citrix-Sitzung

### <span class="translation-source-anchor" id="swipes"></span>Wischgesten

- Vom linken Rand nach rechts wischen, um alle geöffneten Windows anzuzeigen. Dabei wird die KIOSK-App minimiert und Sie erhalten direkten Zugriff auf das gesamte Betriebssystem;
- Vom rechten Rand nach links wischen, um das Info-Center zu öffnen. Dabei wird die KIOSK-App minimiert und Sie erhalten direkten Zugriff auf das gesamte Betriebssystem;
- Vom oberen Rand nach unten wischen, damit die Titelleiste einer im Vollbildmodus geöffneten App angezeigt wird;
- Vom unteren Rand nach oben wischen, um die Taskleiste in einer Vollbild-App anzuzeigen.

### Internet-Explorer-Tricks

#### <span class="translation-source-anchor" id="image-toolbar"></span>„Bild-Symbolleiste“

Dies ist eine Symbolleiste, die beim Anklicken eines Bildes oben links angezeigt wird. Sie können damit das Bild speichern, drucken oder per E-Mail versenden sowie „Eigene Bilder“ im Explorer öffnen. Der Kiosk muss Internet Explorer verwenden.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell-Protokoll

Geben Sie diese URLs ein, um eine Explorer-Ansicht aufzurufen:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Systemsteuerung
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Arbeitsplatz
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Netzwerkumgebung
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Dateierweiterungen anzeigen

Weitere Informationen finden Sie auf dieser Seite: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Browser-Tricks

iKat-Versionen sichern:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Einen gemeinsamen Dialog mit JavaScript erstellen und auf den Datei-Explorer zugreifen: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Quelle: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gesten und Tasten

- Mit vier (oder fünf) Fingern nach oben wischen / Home-Taste zweimal drücken: Multitasking-Ansicht anzeigen und App wechseln
- Mit vier oder fünf Fingern in eine Richtung wischen: Zur nächsten/vorherigen App wechseln
- Den Bildschirm mit fünf Fingern zusammenziehen / Home-Taste drücken / Mit einem Finger schnell vom unteren Bildschirmrand nach oben wischen: Zum Home-Bildschirm wechseln
- Mit einem Finger langsam 2,5 bis 5 cm vom unteren Bildschirmrand nach oben wischen: Das Dock wird angezeigt
- Mit einem Finger vom oberen Bildschirmrand nach unten wischen: Mitteilungen anzeigen
- Mit einem Finger von der oberen rechten Bildschirmecke nach unten wischen: Das Kontrollzentrum des iPad Pro anzeigen
- Mit einem Finger 2,5 bis 5 cm vom linken Bildschirmrand nach rechts wischen: Die Ansicht „Heute“ anzeigen
- Mit einem Finger schnell von der Bildschirmmitte nach rechts oder links wischen: Zur nächsten/vorherigen App wechseln
- Die Ein-/ **Ausschalt**-/Standby-Taste oben rechts am **iPad drücken und gedrückt halten** + den Schieberegler **Zum Ausschalten** ganz nach rechts ziehen: Ausschalten
- Die Ein-/ **Ausschalt**-/Standby-Taste oben rechts am **iPad und die Home-Taste einige Sekunden lang drücken**: Erzwungenes Ausschalten
- Die Ein-/ **Ausschalt**-/Standby-Taste oben rechts am **iPad und die Home-Taste kurz drücken**: Einen Screenshot aufnehmen, der unten links auf dem Bildschirm eingeblendet wird. Beide Tasten nur ganz kurz gleichzeitig drücken; hält man sie einige Sekunden lang gedrückt, wird ein erzwungenes Ausschalten durchgeführt.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Tastenkombinationen

Sie benötigen eine iPad-Tastatur oder einen USB-Tastaturadapter. Hier werden nur Tastenkombinationen angezeigt, mit denen Sie die Anwendung verlassen können.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Taste | Name         |
| --- | ------------ |
| ⌘   | Befehl      |
| ⌥   | Option (Alt) |
| ⇧   | Umschalttaste        |
| ↩   | Eingabetaste       |
| ⇥   | Tabulatortaste          |
| ^   | Strg      |
| ←   | Pfeil nach links   |
| →   | Pfeil nach rechts  |
| ↑   | Pfeil nach oben     |
| ↓   | Pfeil nach unten   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Systemkurzbefehle

Diese Kurzbefehle gelten für die Anzeige- und Toneinstellungen, abhängig von der Verwendung des iPad.

| Kurzbefehl | Aktion                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Bildschirm abdunkeln                                                                    |
| F2       | Bildschirm heller stellen                                                                |
| F7       | Einen Titel zurück                                                                  |
| F8       | Play/pause                                                                     |
| F9       | Titel überspringen                                                                      |
| F10      | Stummschalten                                                                           |
| F11      | Lautstärke verringern                                                                |
| F12      | Lautstärke erhöhen                                                                |
| ⌘ Leertaste  | Zeigt eine Liste der verfügbaren Sprachen an. Tippe erneut auf die Leertaste, um eine Sprache auszuwählen. |

#### iPad-Navigation

| Kurzbefehl                                           | Aktion                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Zum Home-Bildschirm wechseln                                              |
| ⌘⇧H (Befehl-Umschalt-H)                              | Zum Home-Bildschirm wechseln                                              |
| ⌘ (Leertaste)                                          | Spotlight öffnen                                          |
| ⌘⇥ (Befehl-Tabulatortaste)                                   | Liste der zehn zuletzt verwendeten Apps anzeigen                                 |
| ⌘\~                                                | Zur letzten App wechseln                                       |
| ⌘⇧3 (Befehl-Umschalt-3)                              | Bildschirmfoto (wird unten links eingeblendet, um es zu sichern oder damit zu interagieren) |
| ⌘⇧4                                                | Bildschirmfoto aufnehmen und im Editor öffnen                    |
| ⌘ gedrückt halten                                   | Liste der für die App verfügbaren Kurzbefehle                 |
| ⌘⌥D (Befehl-Option/Alt-D)                         | Blendet das Dock ein                                      |
| ^⌥H (Ctrl-Option-H)                             | Home-Taste                                             |
| ^⌥H H (Control-Option-H-H)                         | Multitasking-Leiste anzeigen                                      |
| ^⌥I (Control-Option-i)                             | Objektauswahl                                            |
| Escape                                             | Zurück-Taste                                             |
| → (Pfeil nach rechts)                                    | Nächstes Objekt                                               |
| ← (Pfeil nach links)                                     | Vorheriges Objekt                                           |
| ↑↓ (Pfeil nach oben, Pfeil nach unten)                          | Ausgewähltes Objekt gleichzeitig antippen                        |
| ⌥ ↓ (Wahltaste–Pfeil nach unten)                            | Nach unten scrollen                                             |
| ⌥↑ (Wahltaste-Pfeil nach oben)                               | Nach oben scrollen                                               |
| ⌥← oder ⌥→ (Option-Links-Pfeil oder Option-Rechts-Pfeil) | Nach links oder rechts scrollen                                    |
| ^⌥S (Control-Option-S)                             | VoiceOver-Sprachausgabe ein- oder ausschalten                         |
| ⌘⇧⇥ (Befehl-Umschalt-Tab)                            | Zur vorherigen App wechseln                              |
| ⌘⇥ (Command-Tab)                                   | Zur ursprünglichen App zurückwechseln                         |
| ←+→, dann Option + ← oder Option+→                   | Im Dock navigieren                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari-Kurzbefehle

| Kurzbefehl                | Aktion                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Befehl-L)          | Ort öffnen                                    |
| ⌘T                      | Neuen Tab öffnen                                   |
| ⌘W                      | Aktuellen Tab schließen                            |
| ⌘R                      | Aktuellen Tab aktualisieren                          |
| ⌘.                      | Laden des aktuellen Tabs stoppen                     |
| ^⇥                      | Zum nächsten Tab wechseln                           |
| ^⇧⇥ (Control-Umschalt-Tab) | Zum vorherigen Tab wechseln                         |
| ⌘L                      | Das Texteingabe-/URL-Feld auswählen, um es zu bearbeiten     |
| ⌘⇧T (Befehl-Umschalt-T)   | Zuletzt geschlossenen Tab öffnen (mehrfach verwendbar) |
| ⌘\[                     | Geht in deinem Browserverlauf eine Seite zurück      |
| ⌘]                      | Geht in deinem Browserverlauf eine Seite vor   |
| ⌘⇧R                     | Reader-Modus aktivieren                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Mail-Tastenkombinationen

| Tastenkombination                   | Aktion                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Ort öffnen                |
| ⌘T                         | Neuen Tab öffnen               |
| ⌘W                         | Aktuellen Tab schließen        |
| ⌘R                         | Aktuellen Tab aktualisieren      |
| ⌘.                         | Laden des aktuellen Tabs stoppen |
| ⌘⌥F (Befehl-Wahltaste/Alt-F) | In Ihrem Postfach suchen       |

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Citrix und andere eingeschränkte Desktop-Umgebungen verlassen](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Gib mir einen Browser, und ich gebe dir eine Shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 nur für das iPad verfügbare Gesten, die Sie kennen sollten](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Anleitung zu iPad-Tastenkombinationen](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Die besten iPad-Tastenkombinationen](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad-Tastenkombinationen](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com – Dateinamenerweiterungen im Windows-Explorer anzeigen](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
