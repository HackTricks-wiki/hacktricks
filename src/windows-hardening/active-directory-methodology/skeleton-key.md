# <span class="translation-source-anchor" id="skeleton-key"></span>Chiave scheletro

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="skeleton-key-attack"></span>Attacco Skeleton Key

L’**attacco Skeleton Key** è una tecnica che consente agli aggressori di **eludere l’autenticazione di Active Directory** **iniettando una password master** nel processo LSASS di ciascun controller di dominio. Dopo l’iniezione, la password master (predefinita **`mimikatz`**) può essere usata per autenticarsi come **qualsiasi utente del dominio** , mentre le password reali continuano a funzionare.<sup>[[1]](#references)[[2]](#references)</sup>

Informazioni principali:

- Richiede **Domain Admin/SYSTEM + SeDebugPrivilege** su ogni DC e deve essere **riapplicato dopo ogni riavvio**.<sup>[[2]](#references)</sup>
- L’implementazione classica di Mimikatz applica patch ai percorsi di convalida di **NTLM** e **Kerberos RC4 (etype 0x17)** ; l’autenticazione solo AES **non accetta quella password skeleton tramite l’hook RC4**.<sup>[[2]](#references)</sup>
- Può entrare in conflitto con pacchetti di autenticazione LSA di terze parti o con provider aggiuntivi di smart card/MFA.<sup>[[2]](#references)</sup>
- Il modulo Mimikatz accetta l’opzione facoltativa `/letaes` per evitare di intervenire sugli hook Kerberos/AES in caso di problemi di compatibilità.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="execution"></span>Esecuzione

LSASS classico, non protetto da PPL:

```text
mimikatz # privilege::debug
mimikatz # misc::skeleton
```

Se **LSASS è in esecuzione come processo protetto (PPL)**, l’accesso di debug in modalità utente viene bloccato. La procedura storica di Mimikatz riportata di seguito carica il relativo driver kernel e rimuove la protezione prima di applicare patch a LSASS. Credential Guard è un controllo di isolamento distinto e non va usato come sinonimo di PPL.<sup>[[3]](#references)[[4]](#references)</sup>

```text
mimikatz # privilege::debug
mimikatz # !+
mimikatz # !processprotect /process:lsass.exe /remove   # drop PPL
mimikatz # misc::skeleton                               # inject master password 'mimikatz'
```

Dopo l’iniezione, autenticarsi con qualsiasi account di dominio, usando però la password `mimikatz` (o il valore impostato dall’operatore). Ricordarsi di ripetere l’operazione su **tutti i DC** negli ambienti con più DC.

## <span class="translation-source-anchor" id="mitigations"></span>Misure di mitigazione

- **Monitoraggio dei log**
  - Nel log di sistema, **Event ID 7045** (installazione di servizi/driver) per driver non firmati come `mimidrv.sys`.
  - **Sysmon**: Event ID 7 (caricamento del driver) per `mimidrv.sys`; Event ID 10 per accessi sospetti a `lsass.exe` da processi non di sistema.
  - Nel log di sicurezza, **Event ID 4673/4611** per l’uso di privilegi sensibili o anomalie nella registrazione dei pacchetti di autenticazione LSA; correlare con accessi 4624 imprevisti che usano RC4 (etype 0x17) dai DC.
- **Rafforzare la protezione di LSASS**
  - Mantenere **RunAsPPL** e **Credential Guard** abilitati dove supportato. Offrono protezioni diverse e, insieme, aumentano il costo e la visibilità dei tentativi di modificare o estrarre i segreti di LSASS.<sup>[[4]](#references)</sup>
  - Disabilitare **RC4** legacy, ove possibile; i ticket Kerberos limitati ad AES impediscono il percorso dell’hook RC4 usato dalla skeleton key.<sup>[[2]](#references)</sup>
- Ricerche rapide con PowerShell:
  - Rileva le installazioni di driver kernel non firmati: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*"}`
  - Cerca il driver Mimikatz: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*" -and $_.message -like "*mimidrv*"}`
  - Verifica che PPL sia attiva dopo il riavvio: `Get-WinEvent -FilterHashtable @{Logname='System';ID=12} | ?{$_.message -like "*protected process*"}`

Per ulteriori indicazioni sul rafforzamento della protezione delle credenziali, consulta [Protezione delle credenziali di Windows](../stealing-credentials/credentials-protections.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Netwrix – Attacco Skeleton Key in Active Directory (2022)](https://blog.netwrix.com/2022/11/29/skeleton-key-attack-active-directory/)
- [2] [TheHacker.recipes – Skeleton Key (2026)](https://www.thehacker.recipes/ad/persistence/skeleton-key/)
- [3] [TheHacker.Tools – Modulo misc::skeleton di Mimikatz](https://tools.thehacker.recipes/mimikatz/modules/misc/skeleton)
- [4] [Microsoft Learn — Configurare la protezione LSA aggiuntiva](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)

{{#include ../../banners/hacktricks-training.md}}
