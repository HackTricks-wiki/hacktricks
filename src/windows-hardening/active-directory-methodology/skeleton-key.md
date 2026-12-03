# Skeleton Key

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="skeleton-key-attack"></span>Skeleton-Key-Angriff

Der **Skeleton-Key-Angriff** ist eine Technik, mit der Angreifer die **Authentifizierung über Active Directory umgehen** , indem sie ein **Masterpasswort in den LSASS-Prozess** jedes Domänencontrollers einschleusen. Nach dem Einschleusen kann das Masterpasswort (Standardwert **`mimikatz`**) verwendet werden, um sich als **beliebiger Domänenbenutzer** zu authentifizieren, während dessen echtes Passwort weiterhin funktioniert.<sup>[[1]](#references)[[2]](#references)</sup>

Wichtige Fakten:

- Erfordert **Domänenadministrator-/SYSTEM-Rechte + SeDebugPrivilege** auf jedem DC und muss **nach jedem Neustart erneut angewendet werden**.<sup>[[2]](#references)</sup>
- Die klassische Mimikatz-Implementierung patcht die Validierungspfade für **NTLM** und **Kerberos RC4 (etype 0x17)** ; bei einer ausschließlich AES-basierten Authentifizierung wird das Skeleton-Passwort **nicht über den RC4-Hook akzeptiert**.<sup>[[2]](#references)</sup>
- Kann zu Konflikten mit Authentifizierungspaketen von Drittanbietern für LSA oder zusätzlichen Smartcard-/MFA-Anbietern führen.<sup>[[2]](#references)</sup>
- Das Mimikatz-Modul unterstützt den optionalen Schalter `/letaes`, um bei Kompatibilitätsproblemen die Kerberos-/AES-Hooks nicht anzutasten.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="execution"></span>Ausführung

Klassisches LSASS ohne PPL-Schutz:

```text
mimikatz # privilege::debug
mimikatz # misc::skeleton
```

Wenn **LSASS als Protected Process Light (PPL) ausgeführt wird**, ist der Debug-Zugriff im Benutzermodus blockiert. Das folgende historische Mimikatz-Verfahren lädt den Kernel-Treiber und entfernt den Schutz, bevor LSASS gepatcht wird. Credential Guard ist eine separate Isolierungsmaßnahme und sollte nicht als Synonym für PPL verwendet werden.<sup>[[3]](#references)[[4]](#references)</sup>

```text
mimikatz # privilege::debug
mimikatz # !+
mimikatz # !processprotect /process:lsass.exe /remove   # drop PPL
mimikatz # misc::skeleton                               # inject master password 'mimikatz'
```

Authentifiziere dich nach dem Einschleusen mit einem beliebigen Domänenkonto, verwende aber das Passwort `mimikatz` (oder den vom Operator festgelegten Wert). Denke daran, dies in Umgebungen mit mehreren DCs auf **allen DCs** zu wiederholen.

## <span class="translation-source-anchor" id="mitigations"></span>Schutzmaßnahmen

- **Protokollüberwachung**
  - Systemereignis **ID 7045** (Dienst-/Treiberinstallation) für unsignierte Treiber wie `mimidrv.sys`.
  - **Sysmon**: Ereignis-ID 7 (Treiberladung) für `mimidrv.sys`; Ereignis-ID 10 bei verdächtigem Zugriff auf `lsass.exe` durch Nicht-Systemprozesse.
  - Sicherheitsereignis **ID 4673/4611** bei Verwendung sensibler Berechtigungen oder Anomalien bei der Registrierung von LSA-Authentifizierungspaketen; mit unerwarteten 4624-Anmeldungen über RC4 (etype 0x17) von DCs korrelieren.
- **LSASS härten**
  - **RunAsPPL** und **Credential Guard** sollten, sofern unterstützt, aktiviert bleiben. Sie bieten unterschiedliche Schutzmaßnahmen und erhöhen gemeinsam den Aufwand sowie die Erkennungsmöglichkeiten bei Versuchen, LSASS-Geheimnisse zu verändern oder auszulesen.<sup>[[4]](#references)</sup>
  - Älteres **RC4** nach Möglichkeit deaktivieren; Kerberos-Tickets, die auf AES beschränkt sind, verhindern den vom Skeleton Key verwendeten RC4-Hook-Pfad.<sup>[[2]](#references)</sup>
- Schnelle PowerShell-Suchen:
  - Erkennung nicht signierter Kernel-Treiberinstallationen: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*"}`
  - Nach dem Mimikatz-Treiber suchen: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*" -and $_.message -like "*mimidrv*"}`
  - Überprüfen, ob PPL nach dem Neustart erzwungen wird: `Get-WinEvent -FilterHashtable @{Logname='System';ID=12} | ?{$_.message -like "*protected process*"}`

Weitere Hinweise zur Härtung des Schutzes von Anmeldedaten finden Sie unter [Schutz von Windows-Anmeldedaten](../stealing-credentials/credentials-protections.md).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Netwrix – Skeleton-Key-Angriff in Active Directory (2022)](https://blog.netwrix.com/2022/11/29/skeleton-key-attack-active-directory/)
- [2] [TheHacker.recipes – Skeleton Key (2026)](https://www.thehacker.recipes/ad/persistence/skeleton-key/)
- [3] [TheHacker.Tools – Mimikatz-Modul misc::skeleton](https://tools.thehacker.recipes/mimikatz/modules/misc/skeleton)
- [4] [Microsoft Learn — Zusätzlichen LSA-Schutz konfigurieren](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)

{{#include ../../banners/hacktricks-training.md}}
