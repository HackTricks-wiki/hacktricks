# MSI Wrapper

{{#include ../../banners/hacktricks-training.md}}

MSI Wrapper può creare un pacchetto Windows Installer (`.msi`) a partire da un eseguibile o da uno script. Scarica e avvia l’edizione gratuita, quindi seleziona l’eseguibile da includere nel pacchetto.<sup>[[3]](#references)</sup> Per eseguire una sequenza di comandi, seleziona un file `.bat` come input invece di includere `cmd.exe` nel pacchetto.<sup>[[1]](#references)</sup>

![Selezione dell’eseguibile di origine o dello script batch in MSI Wrapper](<../../images/image (417).png>)

Configura attentamente il contesto di esecuzione e le altre proprietà del programma di installazione:

![Configurazione dell’ID applicazione e del contesto di sicurezza in MSI Wrapper](<../../images/image (312).png>)

![Configurazione delle proprietà del programma di installazione in MSI Wrapper](<../../images/image (346).png>)

![Verifica delle impostazioni di compilazione di MSI Wrapper](<../../images/image (1072).png>)

Questi valori possono essere modificati quando si crea un pacchetto con un binario personalizzato.

Prosegui nelle pagine rimanenti della procedura guidata e seleziona **Build** per generare il programma di installazione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="verify-the-wrapped-commands-execution-context"></span>Verifica il contesto di esecuzione del comando incluso nel pacchetto

Per un pacchetto di prova, includi un file `.bat` che registri il token, invece di presumere che l’impostazione di elevazione dell’MSI si applichi al processo figlio.<sup>[[4]](#references)</sup> Nella procedura guidata, seleziona il contesto di sicurezza **System** invece di **User** e scegli un’installazione elevata per computer quando è il percorso previsto.<sup>[[5]](#references)</sup> L’opzione **System** non aggira l’autorizzazione: un utente non amministratore ha comunque bisogno di un percorso di installazione elevato, ad esempio la [configurazione errata delle due policy `AlwaysInstallElevated`](index.html#alwaysinstallelevated) o un flusso di lavoro di installazione con privilegi elevati.<sup>[[2]](#references)</sup> Selezionando invece **User** , il comando incluso nel pacchetto viene eseguito nel contesto dell’utente che installa il programma; ciò può essere necessario per accedere a risorse specifiche dell’utente o di rete.<sup>[[5]](#references)</sup>

```bat
@echo off
whoami /all > "C:\Users\Public\msi-wrapper-context.txt"
exit /b 0
```

Crea l’MSI usando questo file batch come input, quindi eseguilo nell’host di prova e verifica l’identità e i privilegi registrati.<sup>[[4]](#references)</sup> MSI Wrapper converte un codice di uscita batch diverso da zero nell’errore di installazione 1603, quindi l’uscita esplicita con codice zero evita un falso errore dopo una prova riuscita.<sup>[[4]](#references)</sup> Il file di output è un artefatto di prova: non dedurre che l’esecuzione avvenga come SYSTEM solo perché `msiexec` termina correttamente o l’installazione è silenziosa.<sup>[[5]](#references)[[6]](#references)</sup>

```cmd
msiexec.exe /i "C:\Users\Public\context-test.msi" /qn /norestart /L*V "C:\Users\Public\context-test.log"
type "C:\Users\Public\msi-wrapper-context.txt"
```

`/qn` disattiva l’interfaccia utente dell’MSI, ma non necessariamente quella dell’eseguibile incluso nel pacchetto.<sup>[[6]](#references)[[7]](#references)</sup> Per un programma di installazione incluso nel pacchetto, imposta nella procedura guidata gli argomenti silenziosi supportati; la proprietà dinamica `WRAPPED_ARGUMENTS` di MSI Wrapper è una funzionalità PRO.<sup>[[1]](#references)[[7]](#references)</sup> Consulta [l’approccio con azione personalizzata WiX](create-msi-with-wix.md) se hai bisogno di controllare direttamente la sequenza delle azioni personalizzate e l’impersonificazione.

> [!WARNING]
> La creazione di un MSI non concede di per sé privilegi elevati. L’elevazione dell’installazione dipende dai criteri di Windows Installer, dal contesto del pacchetto e dall’autorizzazione dell’utente. Microsoft avverte che abilitare `AlwaysInstallElevated` sia per l’utente sia per il computer consente agli utenti non amministratori di installare pacchetti con privilegi di sistema.<sup>[[2]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di MSI Wrapper - Per iniziare](https://www.exemsi.com/documentation/getting-started/)
- [2] [Microsoft Learn - Installare un pacchetto con privilegi elevati per un utente non amministratore](https://learn.microsoft.com/en-us/windows/win32/msi/installing-a-package-with-elevated-privileges-for-a-non-admin)
- [3] [MSI Wrapper - Scarica](https://www.exemsi.com/download/)
- [4] [MSI Wrapper - Crea un MSI da un file batch](https://www.exemsi.com/documentation/create-msi-from-batch-file/)
- [5] [MSI Wrapper - Pagine della procedura guidata](https://www.exemsi.com/documentation/wizard-pages/)
- [6] [Microsoft Learn - Opzioni della riga di comando](https://learn.microsoft.com/en-us/windows/win32/msi/command-line-options)
- [7] [MSI Wrapper - Argomenti della riga di comando](https://www.exemsi.com/documentation/command-line-arguments/)
{{#include ../../banners/hacktricks-training.md}}
