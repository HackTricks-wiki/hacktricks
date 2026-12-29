# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>LPE durch Weitergabe der Barrierefreiheitseinstellungen über die Registrierung auf dem Secure Desktop (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick

Diese Seite beschreibt das **Verhalten vor dem Fix**: MDSec berichtete, dass RegPwn mit den **Patch-Tuesday-Updates vom März 2026** behoben wurde.<sup>[[1]](#references)</sup>

Windows-Barrierefreiheitsfunktionen speichern die Benutzerkonfiguration unter HKCU und übertragen sie in sitzungsspezifische HKLM-Speicherorte. Bei einem Wechsel zum **Secure Desktop** (Sperrbildschirm oder UAC-Eingabeaufforderung) kopieren **SYSTEM** -Komponenten diese Werte erneut. Wenn der **sitzungsspezifische HKLM-Schlüssel für den Benutzer beschreibbar ist**, wird er zu einem privilegierten Schreibzugriffspunkt, der sich mithilfe von **symbolischen Registrierungslinks** umleiten lässt. Dadurch wird ein **beliebiger SYSTEM-Schreibzugriff auf die Registrierung** möglich.<sup>[[1]](#references)</sup>

Die RegPwn-Technik missbraucht diese Weitergabekette mit einem kleinen Zeitfenster für eine Race Condition, das mithilfe einer **opportunistischen Sperre (Oplock)** für eine von `osk.exe` verwendete Datei stabilisiert wird.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Weitergabekette der Registrierung (Barrierefreiheit -> Secure Desktop)

Beispielfunktion: **Bildschirmtastatur** (`osk`). Die relevanten Speicherorte sind:

- **Systemweite Funktionsliste**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Benutzerkonfiguration (vom Benutzer beschreibbar)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Sitzungsspezifische HKLM-Konfiguration (von `winlogon.exe` erstellt, vom Benutzer beschreibbar)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Profilstruktur von LocalSystem (SYSTEM-Kontext)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` ist die **Profilstruktur von LocalSystem**, nicht die Standardprofilvorlage, die zum Erstellen neuer Benutzerprofile verwendet wird (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Vereinfachte Darstellung der Weitergabe beim Wechsel zum Secure Desktop:

1. **Der Benutzer-`atbroker.exe`** kopiert `HKCU\...\ATConfig\osk` nach `HKLM\...\Session<session id>\ATConfig\osk`.
2. **Das SYSTEM-`atbroker.exe`** kopiert `HKLM\...\Session<session id>\ATConfig\osk` nach `HKU\.DEFAULT\...\ATConfig\osk`.
3. **Das SYSTEM-`osk.exe`** kopiert `HKU\.DEFAULT\...\ATConfig\osk` zurück nach `HKLM\...\Session<session id>\ATConfig\osk`.

Wenn der Benutzer den sitzungsspezifischen HKLM-Teilbaum beschreiben kann, ermöglichen die Schritte 2 und 3 einen SYSTEM-Schreibzugriff über einen Speicherort, den der Benutzer ersetzen kann.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitive: Beliebiger SYSTEM-Schreibzugriff auf die Registrierung über Registrierungslinks

Ersetzen Sie den sitzungsspezifischen, vom Benutzer beschreibbaren Schlüssel durch einen **symbolischen Registrierungslink** , der auf ein vom Angreifer gewähltes Ziel verweist. Beim SYSTEM-Kopiervorgang folgt das System dem Link und schreibt vom Angreifer kontrollierte Werte in den beliebigen Zielschlüssel.

Grundidee:

- Schreibziel des Opfers (vom Benutzer beschreibbar):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Der Angreifer ersetzt diesen Schlüssel durch einen **Registrierungslink** auf einen beliebigen anderen Schlüssel.
- SYSTEM führt den Kopiervorgang aus und schreibt mit SYSTEM-Berechtigungen in den vom Angreifer gewählten Schlüssel.

Dies ermöglicht ein **beliebiges Schreiben in die SYSTEM-Registrierung** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Das Zeitfenster mit Oplocks nutzen

Zwischen dem Start von **SYSTEM `osk.exe`** und dem Schreiben des sitzungsbezogenen Schlüssels gibt es ein kurzes Zeitfenster. Um den Vorgang zuverlässig zu machen, setzt der Exploit eine **Oplock-Sperre** auf:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Wenn die Oplock-Sperre ausgelöst wird, ersetzt der Angreifer den sitzungsbezogenen HKLM-Schlüssel durch einen Registrierungslink, lässt den Schreibvorgang von SYSTEM erfolgen und entfernt anschließend den Link.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Beispielhafter Exploit-Ablauf (Übersicht)

1. Die aktuelle **Sitzungs-ID** aus dem Zugriffstoken abrufen.
2. Eine verborgene Instanz von `osk.exe` starten und kurz warten (damit sichergestellt ist, dass die Oplock-Sperre ausgelöst wird).
3. Vom Angreifer kontrollierte Werte schreiben in:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Eine **Oplock-Sperre** für `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml` setzen.
5. Den **sicheren Desktop** auslösen (`LockWorkstation()`), wodurch SYSTEM `atbroker.exe` / `osk.exe` startet.
6. Beim Auslösen der Oplock-Sperre `HKLM\...\Session<session id>\ATConfig\osk` durch einen **Registrierungslink** auf ein beliebiges Ziel ersetzen.
7. Kurz warten, bis der Kopiervorgang von SYSTEM abgeschlossen ist, und dann den Link entfernen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Das Primitive in SYSTEM-Codeausführung umwandeln

Eine einfache Angriffskette besteht darin, einen Wert der **Dienstkonfiguration** (z. B. `ImagePath`) zu überschreiben und anschließend den Dienst zu starten. Der RegPwn-PoC überschreibt `ImagePath` von **`msiserver`** und löst den Vorgang durch Instanziieren des **MSI-COM-Objekts** aus, was zur Codeausführung mit **SYSTEM** -Rechten führt.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Verwandte Themen

Informationen zu den Richtlinien für UAC-Erhöhungsaufforderungen finden Sie unter [UAC – Benutzerkontensteuerung](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Weitere Informationen zu Verhalten des sicheren Desktops und zu UIAccess finden Sie unter:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [RegPwn-PoC](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Der .Default-Benutzer ist nicht der Standardbenutzer – The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Das Standardbenutzerprofil mithilfe von CopyProfile anpassen – Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
