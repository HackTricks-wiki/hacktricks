# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Sicurezza di macOS ed escalation dei privilegi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Nozioni di base su macOS

Se non hai familiarità con macOS, inizia dalle nozioni di base e dai riferimenti sulla risposta agli incidenti, sull’analisi dei malware e sui comandi elencati di seguito.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- **File e autorizzazioni** speciali di macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- **Utenti** comuni di macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- L’**architettura** del **kernel**


{{#ref}}
mac-os-architecture/
{{#endref}}

- **Servizi e protocolli di rete** comuni di macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- macOS **open source** : [https://opensource.apple.com/](https://opensource.apple.com/)
  - Per scaricare un file `tar.gz`, modifica un URL come [https://opensource.apple.com/**source**/dyld/](https://opensource.apple.com/source/dyld/) in [https://opensource.apple.com/**tarballs**/dyld/**dyld-852.2.tar.gz**](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM di macOS

Negli ambienti aziendali, i sistemi macOS sono spesso gestiti tramite la gestione dei dispositivi mobili (MDM). Dal punto di vista di un aggressore, è quindi utile capire come funziona l’MDM:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>Ispezione, debug e fuzzing di macOS


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Protezioni di sicurezza di macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Superficie di attacco

### <span class="translation-source-anchor" id="file-permissions"></span>Autorizzazioni dei file

Se un **processo eseguito come root scrive** un file controllabile da un utente, quest’ultimo potrebbe sfruttare la situazione per **escalare i privilegi**.\
Ciò potrebbe verificarsi nei seguenti casi:

- Il file utilizzato è già stato creato da un utente (ed è di proprietà dell’utente)
- Il file utilizzato è scrivibile dall’utente grazie a un gruppo
- Il file utilizzato si trova in una directory di proprietà dell’utente (che potrebbe creare il file)
- Il file utilizzato si trova in una directory di proprietà di root, ma l’utente può scrivervi grazie a un gruppo (e potrebbe quindi creare il file)

Poter **creare un file** che verrà **utilizzato da root** consente a un utente di **sfruttarne il contenuto** o persino di creare **symlink/hardlink** che lo indirizzino altrove.

Per questo tipo di vulnerabilità, non dimenticare di **controllare i programmi di installazione `.pkg` vulnerabili**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Estensione dei file e gestori degli schemi URL delle app

Zastosowania nieoczekiwanie zarejestrowane dla rozszerzeń plików lub schematów URL mogą ujawniać przydatne powierzchnie ataku lub możliwości przejęcia obsługi.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Eskalacja uprawnień TCC / SIP w macOS

W systemie macOS **aplikacje i pliki binarne mogą mieć uprawnienia** do dostępu do folderów lub ustawień, dzięki czemu mają większe uprawnienia niż inne.

Dlatego atakujący, który chce skutecznie skompromitować komputer Mac, musi **podnieść swoje uprawnienia TCC** (lub nawet **ominąć SIP**, zależnie od potrzeb).

Uprawnienia te są zwykle przyznawane za pomocą **uprawnień entitlements** podpisywania kodu lub poprzez dostęp zatwierdzony przez użytkownika i zapisany w **bazach danych TCC**. Niektóre uprawnienia mogą być również dziedziczone po procesie nadrzędnym, w zależności od zabezpieczeń i łańcucha wykonania.<sup>[[5]](#references)</sup>

Skorzystaj z tych odnośników, aby dowiedzieć się, jak [**podnieść uprawnienia TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**ominąć TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), i dowiedzieć się, jak w przeszłości [**omijano SIP**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Tradycyjna eskalacja uprawnień w macOS

Z perspektywy zespołu red team eskalacja do uprawnień roota jest kolejnym ważnym celem. Poniższa strona omawia typowe metody:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Zgodność macOS z wymaganiami

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Risposta agli incidenti su OS X: scripting e analisi](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Sztuka złośliwego oprogramowania na Maca, tom 1 — analiza](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet — polecenia i narzędzia bezpieczeństwa dla macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne — zasoby dotyczące bezpieczeństwa macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 — lokalne zabezpieczenia macOS: ucieczka z piaskownicy i omijanie TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)

{{#include ../../banners/hacktricks-training.md}}
