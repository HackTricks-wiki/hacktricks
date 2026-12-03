# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Script AppleScript per macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Script AppleScript

AppleScript è un linguaggio di automazione che può inviare Apple Event alle applicazioni programmabili tramite script. Con le autorizzazioni pertinenti, un malware può iniettare JavaScript in una scheda del browser programmabile tramite script oppure usare System Events/Accessibilità per fare clic su una finestra di dialogo delle autorizzazioni. Apple Event e Accessibilità sono servizi TCC distinti e in genere richiedono le rispettive approvazioni dell’utente.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Il repository `abbeycode/AppleScripts` contiene esempi di automazione.<sup>[[7]](#references)</sup>\
Trova [**qui**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/) maggiori informazioni sull’uso degli AppleScript da parte dei malware.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Automazione / particolarità di TCC

Le approvazioni per Apple Event sono **direzionali**: la richiesta riguarda una coppia **processo sorgente -> processo di destinazione** . Dopo che l’utente fa clic su **Consenti**, le richieste successive dalla stessa sorgente alla stessa destinazione vengono consentite finché la voce non viene reimpostata. Durante i test, concedere `Terminal -> Finder` o `Terminal -> System Events` una sola volta è sufficiente per riutilizzare l’autorizzazione in seguito senza un’altra finestra popup.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Questo è particolarmente rilevante quando la **destinazione** è **Finder**, perché Finder dispone sempre dell’**Accesso completo al disco** , anche se non compare nell’interfaccia di FDA. Pertanto, qualsiasi host che abbia già l’autorizzazione di Automazione per Finder può essere usato come proxy AppleScript/JXA per accedere ai file protetti da TCC.<sup>[[1]](#references)</sup> I payload generici per Finder e System Events sono già documentati nella [pagina principale di TCC](../README.md) e nella [pagina di Apple Event](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Tecniche offensive moderne

`/usr/bin/osascript` è solo il punto di accesso più visibile. AppleScript e JXA possono essere eseguiti anche da **binari Mach-O** tramite **`NSAppleScript`** / **`OSAScript`**, il che è utile sia per eludere i controlli sia per operare all’interno di un host che dispone già di autorizzazioni TCC interessanti.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Se crei un helper personalizzato che invia direttamente Apple Event, assegnargli una **vera identità di app** rende i test e le operazioni molto più affidabili. In pratica, significa includere un `Info.plist` con `CFBundleIdentifier` e `NSAppleEventsUsageDescription`, firmare il binario e concedere l’entitlement `com.apple.security.automation.apple-events`. Altrimenti, la richiesta di Apple Event viene spesso attribuita all’**host padre** (ad esempio `Terminal`) oppure l’esecuzione di `NSAppleScript` fallisce semplicemente con errori `-1750` / `errOSASystemError` poco chiari.<sup>[[2]](#references)</sup>

Gli AppleScript possono essere salvati in forma compilata e normalmente decompilati con `osadecompile`.

Tuttavia, questi script possono anche essere **esportati come «Sola lettura»** (tramite l’opzione «Esporta...»):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

In tal caso, `osadecompile` non riesce a recuperare il normale codice sorgente, ma è comunque possibile analizzare il bytecode e la terminologia degli Apple Event.

La ricerca di SentinelOne sugli script di sola esecuzione descrive come recuperarne la struttura nonostante questa limitazione. `applescript-disassembler` e `aevt_decompile` aiutano a esaminare lo script compilato e i dati degli Apple Event.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Elusione delle protezioni della privacy utente di TCC in macOS, per caso e intenzionalmente](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Far funzionare AppleScript negli strumenti CLI di macOS: gli aspetti non documentati](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Come gli attori malevoli usano AppleScript per attaccare macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Avventure nel reverse engineering di AppleScript malevoli eseguibili solo in lettura](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [Esempi di AppleScript di abbeycode](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
