# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Propagazione del Registro di sistema di Accessibilità del desktop protetto (LPE, RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Questa pagina descrive il **comportamento precedente alla correzione**: MDSec ha segnalato che RegPwn è stato corretto negli **aggiornamenti del Patch Tuesday di marzo 2026**.<sup>[[1]](#references)</sup>

Le funzionalità di Accessibilità di Windows memorizzano la configurazione dell’utente in HKCU e la propagano in posizioni HKLM specifiche della sessione. Durante una transizione al **desktop protetto** (schermata di blocco o richiesta UAC), i componenti **SYSTEM** ricopiano questi valori. Se la **chiave HKLM specifica della sessione è scrivibile dall’utente**, diventa un punto di scrittura privilegiato che può essere reindirizzato tramite **collegamenti simbolici del Registro di sistema**, consentendo una **scrittura arbitraria nel Registro di sistema come SYSTEM**.<sup>[[1]](#references)</sup>

La tecnica RegPwn sfrutta questa catena di propagazione con una breve finestra di competizione, stabilizzata mediante un **blocco opportunistico (oplock)** su un file utilizzato da `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Catena di propagazione del Registro di sistema (Accessibilità -> Desktop protetto)

Funzionalità di esempio: **Tastiera su schermo** (`osk`). Le posizioni rilevanti sono:

- **Elenco delle funzionalità a livello di sistema**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Configurazione per utente (scrivibile dall’utente)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Configurazione HKLM per sessione (creata da `winlogon.exe`, scrivibile dall’utente)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Hive del profilo LocalSystem (contesto SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` è l'**hive del profilo LocalSystem**, non il modello del profilo predefinito usato per creare nuovi profili utente (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Propagazione durante una transizione al desktop protetto (semplificata):

1. **L’utente `atbroker.exe`** copia `HKCU\...\ATConfig\osk` in `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** copia `HKLM\...\Session<session id>\ATConfig\osk` in `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** ricopia `HKU\.DEFAULT\...\ATConfig\osk` in `HKLM\...\Session<session id>\ATConfig\osk`.

Se la sottochiave HKLM della sessione è scrivibile dall’utente, i passaggi 2/3 consentono a SYSTEM di scrivere tramite una posizione che l’utente può sostituire.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Primitive: scrittura arbitraria nel Registro di sistema come SYSTEM tramite collegamenti del Registro

Sostituire la chiave per sessione scrivibile dall’utente con un **collegamento simbolico del Registro di sistema** che punta a una destinazione scelta dall’attaccante. Quando avviene la copia eseguita da SYSTEM, questa segue il collegamento e scrive valori controllati dall’attaccante nella chiave di destinazione arbitraria.

Idea chiave:

- Destinazione della scrittura della vittima (scrivibile dall’utente):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- L’attaccante sostituisce quella chiave con un **collegamento del Registro di sistema** verso una qualsiasi altra chiave.
- SYSTEM esegue la copia e scrive nella chiave scelta dall’attaccante con i privilegi di SYSTEM.

Questo consente una primitive di **scrittura arbitraria nel Registro di sistema come SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Vincere la finestra temporale con gli oplock

C’è una breve finestra temporale tra l’avvio di **SYSTEM `osk.exe`** e la scrittura della chiave specifica della sessione. Per rendere l’operazione affidabile, l’exploit imposta un **oplock** su:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Quando scatta l’oplock, l’attaccante sostituisce la chiave HKLM specifica della sessione con un collegamento al Registro di sistema, lascia che venga completata la scrittura di SYSTEM e poi rimuove il collegamento.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Flusso di sfruttamento di esempio (livello generale)

1. Recuperare l’**ID sessione** corrente dal token di accesso.
2. Avviare un’istanza nascosta di `osk.exe` e attendere brevemente (per assicurarsi che l’oplock scatti).
3. Scrivere valori controllati dall’attaccante in:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Impostare un **oplock** su `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Attivare il **Desktop protetto** (`LockWorkstation()`), facendo avviare a SYSTEM `atbroker.exe` / `osk.exe`.
6. Quando scatta l’oplock, sostituire `HKLM\...\Session<session id>\ATConfig\osk` con un **collegamento al Registro di sistema** diretto a una destinazione arbitraria.
7. Attendere brevemente il completamento della copia di SYSTEM, quindi rimuovere il collegamento.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Convertire la primitiva in esecuzione come SYSTEM

Una catena semplice consiste nel sovrascrivere un valore di **configurazione del servizio** (ad esempio `ImagePath`) e poi avviare il servizio. Il PoC RegPwn sovrascrive `ImagePath` di **`msiserver`** e lo attiva istanziando l’**oggetto COM MSI**, ottenendo così l’esecuzione di codice come **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Correlati

Per i criteri che controllano le richieste di elevazione UAC, vedere [UAC - Controllo dell'account utente](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Per altri comportamenti del Desktop protetto / UIAccess, vedere:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [L'utente .Default non è l'utente predefinito - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Personalizzare il profilo utente predefinito usando CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
