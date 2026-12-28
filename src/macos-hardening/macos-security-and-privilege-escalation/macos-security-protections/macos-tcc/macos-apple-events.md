# <span class="translation-source-anchor" id="macos-apple-events"></span>Eventi Apple di macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

**Gli eventi Apple** sono messaggi strutturati tra processi che le applicazioni utilizzano per richiedere operazioni o dati ad altre applicazioni. **Apple Event Manager** fornisce le API per creare, inviare, ricevere e gestire questi messaggi.<sup>[[1]](#references)</sup>

Su macOS, il broker principale è `/System/Library/CoreServices/appleeventsd`, che registra il servizio Mach `com.apple.coreservices.appleevents`. Le applicazioni che ricevono eventi registrano un porta Mach per gli eventi Apple presso questo servizio; i mittenti ottengono tramite esso la porta di destinazione.<sup>[[3]](#references)</sup>

Le regole della sandbox e i diritti limitano questa comunicazione. Un profilo sandbox esprime spesso le operazioni richieste come `allow appleevent-send` e una ricerca Mach per `com.apple.coreservices.appleevents`:<sup>[[3]](#references)</sup>

```scheme
(allow appleevent-send)
(allow mach-lookup (global-name "com.apple.coreservices.appleevents"))
```

Il diritto pubblico `com.apple.security.temporary-exception.apple-events` può limitare un'applicazione sandbox a identificatori di bundle di destinazione specifici. Quando analizzi componenti firmati da Apple, controlla anche il diritto privato `com.apple.private.appleevents`; i diritti privati di Apple non sono normalmente disponibili alle applicazioni di terze parti.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

> [!TIP]
> Imposta la variabile d'ambiente **`AEDebugSends`** per registrare informazioni sugli eventi Apple inviati da un processo:<sup>[[3]](#references)</sup>
>
> ```bash
> AEDebugSends=1 osascript -e 'tell application "iTerm" to activate'
> ```

Per associare un'autorizzazione di Automazione al mittente e al destinatario, consulta [Autorizzazioni TCC per gli eventi Apple](index.html#identify-apple-events-sender-and-target-grants).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione per sviluppatori Apple - Apple Event Manager](https://developer.apple.com/documentation/applicationservices/apple_event_manager)
- [2] [Documentazione per sviluppatori Apple - Diritti di eccezione temporanea di App Sandbox](https://developer.apple.com/library/archive/documentation/Miscellaneous/Reference/EntitlementKeyReference/Chapters/AppSandboxTemporaryExceptionEntitlements.html)
- [3] [Mac OS X e iOS Internals - Variabili d'ambiente di debug degli eventi Apple](https://www.newosxbook.com/MOXiI.pdf)
{{#include ../../../../banners/hacktricks-training.md}}
