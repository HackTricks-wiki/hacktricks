# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Attacco Golden gMSA/dMSA (derivazione offline delle password degli account di servizio gestiti)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Gli account di servizio gestiti di Windows sono principal di dominio destinati a eseguire servizi senza che un amministratore debba gestire una password di lunga durata:

1. **gMSA** (account di servizio gestito di gruppo) può essere usato dai computer autorizzati tramite `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. **dMSA** (account di servizio gestito delegato) è stato introdotto in **Windows Server 2025**. Associa l'autenticazione normale alle identità delle macchine autorizzate e può sostituire un account di servizio legacy tramite un flusso di migrazione.

Non confondere **Golden dMSA** con **BadSuccessor**. Golden dMSA richiede la compromissione del materiale della chiave radice KDS e deriva le chiavi degli account gestiti; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) sfrutta invece il controllo di un oggetto dMSA e dei suoi attributi di migrazione.

Un DC non memorizza una password in chiaro generata indipendentemente per ogni gMSA. Deriva la password dell'account da una **chiave radice KDS**, da una chiave del Group Key Distribution Protocol (GKDI) indicizzata temporalmente e dal SID dell'account. Gli oggetti della chiave radice sono oggetti `msKds-ProvRootKey` sotto `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`; il valore sensibile è `msKds-RootKeyData`. `msDS-ManagedPasswordId` **non è un GUID**: è un identificatore di chiave binario contenente il GUID della chiave radice KDS, gli indici GKDI `L0`/`L1`/`L2` e i metadati del dominio/foresta. Il DC applica la KDF con l'etichetta `GMSA PASSWORD` e il SID binario come contesto, quindi espone un `MSDS-MANAGEDPASSWORD_BLOB` solo ai principal autorizzati a recuperare la password di un gMSA.<sup>[[2]](#references)</sup>

Di norma, un dMSA differisce dal punto di vista operativo: il suo segreto dovrebbe rimanere sul DC e il KDC rilascia credenziali a una macchina autorizzata. Tuttavia, i dMSA riutilizzano la derivazione sottostante delle password KDS/GKDI. Golden dMSA ricostruisce direttamente quel segreto e aggira quindi il flusso previsto, vincolato alla macchina, e Credential Guard sull'host del servizio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Attacco Golden gMSA / Golden dMSA

Dopo aver estratto una chiave radice KDS, un attaccante può derivare le password degli account associati a quella chiave senza leggere `msDS-ManagedPassword`. In questo modo aggira l'ACL di recupero password per account e resiste alle normali rotazioni delle password gestite finché la chiave radice compromessa resta in uso. Per i gMSA, il valore leggibile `msDS-ManagedPasswordId` fornisce normalmente l'identificatore esatto della chiave. Per i dMSA con ACL restrittive, Golden dMSA riduce l'identificatore mancante a soli **1.024 candidati**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Prerequisiti

* L'oggetto della chiave radice KDS pertinente, solitamente ottenuto con privilegi di Enterprise Admin / Domain Admin della foresta radice, con `SYSTEM` su un DC scrivibile oppure da un database o backup esposto di un DC scrivibile.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* Il SID dell'account di destinazione, il dominio DNS, il nome della foresta e `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Per il calcolo diretto del gMSA, il valore `msDS-ManagedPasswordId` codificato in base64; per Golden dMSA, questo valore può invece essere indovinato.<sup>[[1]](#references)[[2]](#references)</sup>
* Un host Windows x64 con .NET Framework 4.7.2 per [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Fase 1 - Estrarre la chiave radice KDS

`GoldenDMSA` e [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) esportano i campi dell'oggetto della chiave radice come blob base64. Se non viene specificato un argomento di dominio, gli strumenti interrogano la foresta radice e richiedono un accesso privilegiato adeguato alla directory.<sup>[[1]](#references)[[2]](#references)</sup> Con l'argomento dominio/foresta, `SYSTEM` su un DC scrivibile può interrogare la replica locale del contesto di denominazione Configuration di quel DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Registra sia il GUID della chiave radice sia il blob della chiave radice in base64. Un’esportazione degli hive del Registro `SECURITY`/`SYSTEM` non costituisce di per sé la chiave radice KDS: il materiale autorevole si trova nella partizione Configuration di AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Fase 2 - Enumerare gli oggetti gMSA / dMSA

Per i gMSA, recupera `sAMAccountName`, `objectSid` e `msDS-ManagedPasswordId` binario. Quest’ultimo è normalmente leggibile anche quando il chiamante non è autorizzato a recuperare `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

L'ACL predefinita di una dMSA può impedire l'enumerazione LDAP con privilegi bassi. `GoldenDMSA info` può interrogare LDAP oppure enumerare RID candidati e risolvere i SID tramite `LsaLookupSids` su `\PIPE\lsarpc`, per poi distinguere le dMSA dagli account computer e dalle gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Fase 3 - Ricostruire o indovinare `msDS-ManagedPasswordId`

L’identificatore della chiave include `L0Index`, `L1Index` e `L2Index`, non un timestamp di creazione dell’account seguito da bit casuali. Semperis ha scoperto che il percorso di generazione della password non utilizza il candidato `L0Index`, mentre `L1Index` e `L2Index` sono ciascuno limitati ai valori `0..31`. Di conseguenza, un aggressore a conoscenza del GUID della root key, del dominio, della foresta e del SID può generare tutti i `32 * 32 = 1,024` identificatori candidati.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Le derivazioni avvengono offline, ma l’identificazione del candidato valido richiede in genere tentativi di autenticazione. Questo può causare una serie di errori di pre-autenticazione Kerberos o di convalida NTLM prima che venga trovata la chiave valida. Per le chiavi Kerberos AES, il salt dell’account gestito utilizzato dallo strumento è `UPPERCASE.DNS.DOMAIN` + `host` + il UPN dell’account in minuscolo senza il `$` finale (ad esempio, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Fase 4 - Calcolare e utilizzare la password

Se si conosce l’identificatore esatto, calcolare il buffer della password di 256 byte e convertirlo in materiale NTLM/AES. Il valore base64 stampato da questi strumenti è il buffer della password codificato, **non** il `MSDS-MANAGEDPASSWORD_BLOB` di LDAP.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Il risultato NTLM può essere usato nei contesti in cui NTLM è accettato; la chiave AES può essere usata per richieste overpass-the-hash / TGT nei casi in cui l'account gestito accetta solo AES. Questo fornisce i privilegi, gli SPN, la configurazione della delega e l'accesso alle risorse dell'account del servizio gestito compromesso senza aggiungere la macchina dell'attaccante a `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Derivazione offline da un backup del database di un DC

Per acquisire il database, vedi [rubare le credenziali di Windows](../stealing-credentials/).

Se hai già una copia di `ntds.dit` proveniente da un DC **scrivibile**, DSInternals `Get-ADDBServiceAccount` legge gli oggetti gMSA/dMSA e le chiavi radice KDS da quella copia e deriva l'hash NT e le chiavi Kerberos degli account gestiti senza query LDAP né il ciclo online di convalida dei candidati dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Non serve un hive `SYSTEM` né una BootKey, perché questi input non sono crittografati nel database.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` seleziona il ciclo della chiave da derivare, quindi anche un backup meno recente può produrre una chiave attuale o futura **se** contiene l'account e la chiave radice KDS ancora in uso.<sup>[[6]](#references)[[7]](#references)</sup> Questa non è una via d'accesso tramite un backup RODC: `msKds-RootKeyData` fa parte del set di attributi filtrati RODC e il cmdlet non supporta i database RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Abuso della partizione Configuration tra domini

Gli oggetti delle chiavi radice KDS risiedono nel contesto dei nomi Configuration della foresta.<sup>[[5]](#references)</sup> Il materiale delle chiavi raggiunge i DC scrivibili nei domini figlio, ma `msKds-RootKeyData` viene filtrato dai RODC.<sup>[[5]](#references)[[6]](#references)</sup> Di conseguenza, `SYSTEM` su un DC scrivibile di un dominio figlio può leggere il materiale KDS della radice della foresta dalla replica locale, anche se gli amministratori di dominio figlio non possono leggere direttamente l'oggetto da un DC della radice della foresta.<sup>[[5]](#references)</sup> Se l'attaccante può anche leggere `msDS-ManagedPasswordId` di un gMSA del dominio padre, GoldenGMSA può calcolare la password di quell'account padre; il filtraggio dei SID non impedisce questo attacco crittografico.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Rilevamento, contenimento e ripristino

* Configurare una SACL sul contenitore **Master Root Keys**, ereditata dagli oggetti `msKds-ProvRootKey`, per le letture riuscite di `msKds-RootKeyData`. Con l'auditing di Directory Service Access abilitato, un'estrazione online genera l'evento Security **4662**; esaminare i soggetti che non siano DC previsti o operatori Tier-0. Sottoporre inoltre ad auditing le modifiche a queste SACL e agli ACL degli oggetti root-key.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Un attacco da figlio a genitore legge l'oggetto KDS dalla replica locale del DC figlio compromesso, quindi il dominio radice della foresta potrebbe non rilevare quella lettura. Nel dominio padre, sottoporre ad auditing le letture riuscite di `msDS-ManagedPasswordId` (GUID dello schema `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) sugli oggetti `msDS-GroupManagedServiceAccount` ed esaminare le letture effettuate da entità di sicurezza di un altro dominio.<sup>[[5]](#references)</sup>
* Correlare l'accesso agli oggetti KDS con accessi insoliti da parte di account gestiti e picchi di errori Kerberos/NTLM per gli account di servizio con suffisso `$`. Il calcolo offline successivo al furto del database o di un backup precedente non è visibile a un DC attivo.<sup>[[1]](#references)[[3]](#references)</sup>
* La normale rotazione delle password non è sufficiente dopo l'esposizione di una root key. L'attuale procedura di ripristino di Microsoft crea una nuova root key KDS, riavvia KDS su tutti i DC pertinenti e sposta gli account interessati su quella chiave. Se l'ambito o il momento dell'esposizione non sono noti e non è accettabile attendere una rotazione sicura, sostituire ogni gMSA che abbia utilizzato la chiave compromessa; se l'ambito è noto, Microsoft documenta una procedura di ripristino autorevole per forzare una rotazione sicura. Prima di eliminare la vecchia chiave, convalidare il nuovo GUID della chiave in `msDS-ManagedPasswordId`.<sup>[[4]](#references)</sup>
* Considerare l'accesso al database DC e ai backup, la replica della partizione Configuration e l'amministrazione delle root key KDS come attività Tier-0. Ridurre `ManagedPasswordIntervalInDays` limita alcune finestre di ripristino, ma non revoca una root key già compromessa.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Strumenti

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - derivazione offline delle chiavi degli account gestiti a partire da un backup del database di un DC scrivibile.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - enumerazione dMSA/gMSA, generazione di identificatori, convalida di 1.024 candidati, calcolo delle password e conversione NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - enumerazione gMSA/KDS e calcolo delle password online, offline e tra domini.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) e [`Impacket`](https://github.com/fortra/impacket) - utilizzare o convalidare le chiavi NTLM/AES derivate durante i test autorizzati.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Golden dMSA - elusione dell'autenticazione per gli account di servizio gestiti delegati](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Attacchi gMSA in Active Directory](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Repository GitHub Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Come ripristinare un sistema dopo un attacco Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Il SID filter è un confine di sicurezza tra domini? Parte 5 - Attacco di trust Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Spremere i file ntds.dit fino all'ultima goccia](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - documentazione di Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
