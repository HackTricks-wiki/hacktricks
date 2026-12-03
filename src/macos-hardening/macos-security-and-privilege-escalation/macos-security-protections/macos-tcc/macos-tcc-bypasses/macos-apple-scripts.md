# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Skrypty AppleScript w macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>AppleScript

AppleScript to język automatyzacji, który może wysyłać zdarzenia Apple do aplikacji obsługujących skrypty. Dzięki odpowiednim uprawnieniom złośliwe oprogramowanie może wstrzyknąć JavaScript do karty przeglądarki obsługującej skrypty lub użyć System Events/Accessibility, aby kliknąć okno dialogowe z prośbą o uprawnienia. Zdarzenia Apple i Dostępność to odrębne usługi TCC i na ogół wymagają osobnych zgód użytkownika.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Repozytorium `abbeycode/AppleScripts` zawiera przykłady automatyzacji.<sup>[[7]](#references)</sup>\
Więcej informacji o złośliwym oprogramowaniu wykorzystującym AppleScript znajdziesz [**tutaj**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Automatyzacja / niuanse TCC

Zgody na zdarzenia Apple są **kierunkowe**: prośba dotyczy pary **proces źródłowy -> proces docelowy** . Gdy użytkownik kliknie **Pozwól**, kolejne żądania z tego samego źródła do tego samego celu będą dozwolone, dopóki wpis nie zostanie zresetowany. Podczas testów jednokrotne przyznanie uprawnienia `Terminal -> Finder` lub `Terminal -> System Events` wystarczy, aby móc korzystać z niego później bez kolejnego wyskakującego okna.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Jest to szczególnie istotne, gdy **celem** jest **Finder**, ponieważ Finder zawsze ma uprawnienie **Pełny dostęp do dysku** , nawet jeśli nie pojawia się ono w interfejsie FDA. Dlatego każdy host, który ma już uprawnienia Automatyzacji do Findera, może służyć jako proxy AppleScript/JXA do uzyskiwania dostępu do plików chronionych przez TCC.<sup>[[1]](#references)</sup> Ogólne ładunki Findera i System Events są już opisane na [głównej stronie TCC](../README.md) oraz na [stronie dotyczącej zdarzeń Apple](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Współczesne techniki działań ofensywnych

`/usr/bin/osascript` to tylko najbardziej widoczny punkt wejścia. AppleScript i JXA można też uruchamiać z poziomu **plików binarnych Mach-O** za pośrednictwem **`NSAppleScript`** / **`OSAScript`**, co przydaje się zarówno do unikania wykrycia, jak i do działania wewnątrz hosta, który ma już interesujące uprawnienia TCC.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Jeśli tworzysz niestandardowe narzędzie pomocnicze, które bezpośrednio wysyła zdarzenia Apple, nadanie mu **rzeczywistej tożsamości aplikacji** znacznie ułatwia testowanie i działanie. W praktyce oznacza to dołączenie pliku `Info.plist` zawierającego `CFBundleIdentifier` i `NSAppleEventsUsageDescription`, podpisanie pliku binarnego oraz przyznanie uprawnienia `com.apple.security.automation.apple-events`. W przeciwnym razie prośba o dostęp do zdarzeń Apple jest często przypisywana **procesowi nadrzędnemu** (na przykład `Terminal`) albo wykonanie `NSAppleScript` po prostu kończy się niepowodzeniem z mylącymi błędami `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

Skrypty AppleScript można zapisywać w postaci skompilowanej i zwykle dekompilować za pomocą `osadecompile`.

Można je jednak również **wyeksportować jako „tylko do odczytu”** (za pomocą opcji „Eksportuj…”):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

W takim przypadku `osadecompile` odmawia odtworzenia zwykłego kodu źródłowego, ale nadal można analizować kod bajtowy i terminologię zdarzeń Apple.

Badania SentinelOne dotyczące skryptów przeznaczonych wyłącznie do uruchamiania opisują, jak odtworzyć strukturę mimo tego ograniczenia. Narzędzia `applescript-disassembler` i `aevt_decompile` pomagają analizować skompilowany skrypt i dane zdarzeń Apple.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Przypadkowe i celowe omijanie zabezpieczeń prywatności użytkownika TCC w macOS](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Jak uruchomić AppleScript w narzędziach CLI systemu macOS: nieudokumentowane aspekty](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Jak cyberprzestępcy wykorzystują AppleScript do atakowania systemu macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Przygody z analizą wsteczną złośliwych skryptów AppleScript działających tylko do odczytu](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [Przykłady skryptów AppleScript od abbeycode](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
