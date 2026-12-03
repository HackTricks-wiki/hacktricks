# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound e altri strumenti di enumerazione di Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> NOTA: questa pagina raccoglie alcune delle utilità più utili per **enumerare** e **visualizzare** le relazioni in Active Directory. Per la raccolta tramite il canale più furtivo **Active Directory Web Services (ADWS)** , consulta il riferimento qui sopra.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) è un **visualizzatore ed editor di AD** avanzato che consente di:

* Esplorare l'albero della directory tramite GUI
* Modificare gli attributi degli oggetti e i descrittori di sicurezza
* Creare e confrontare snapshot per l'analisi offline

### <span class="translation-source-anchor" id="quick-usage"></span>Uso rapido

1. Avvia lo strumento e connettiti a `dc01.corp.local` usando credenziali di dominio qualsiasi.
2. Crea uno snapshot offline tramite `File ➜ Create Snapshot`.
3. Confronta due snapshot con `File ➜ Compare` per individuare variazioni nelle autorizzazioni.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) estrae da un dominio un ampio insieme di artefatti (ACL, GPO, trust, modelli CA…) e genera un **report Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (visualizzazione a grafo)

[BloodHound](https://github.com/SpecterOps/BloodHound) sfrutta la teoria dei grafi per rivelare relazioni di privilegio nascoste in AD locale, Entra ID e in tutti gli altri dati sulla superficie di attacco acquisiti tramite OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Distribuzione (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Collector

* `SharpHound.exe` / `Invoke-BloodHound` – variante nativa o PowerShell
* `RustHound-CE` – collector CE multipiattaforma per Linux, macOS e Windows
* `NetExec --bloodhound` – raccolta rapida basata su LDAP da Linux
* `AzureHound` – enumerazione di Entra ID
* **SoaPy + BOFHound** – raccolta tramite ADWS (vedi il link in alto)

> BloodHound CE `v8+` ha modificato il formato di output dei collector con l'introduzione di OpenGraph. Dopo l'aggiornamento da BloodHound legacy o da installazioni CE meno recenti, ripeti l'individuazione con i collector aggiornati prima di importare i dati.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Modalità SharpHound più comuni

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

I collector generano JSON che viene acquisito tramite la GUI di BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound da un host Windows non aggiunto a un dominio

Se la VM dell’operatore non è aggiunta al dominio di destinazione, configura il DNS affinché punti a un controller di dominio (DC), avvia una shell **network-only** , verifica di poter visualizzare `SYSVOL`/`NETLOGON` su un DC, quindi esegui la raccolta sul dominio remoto:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

È utile per jump box temporanee o workstation dell’operatore che non dovrebbero essere aggiunte a un dominio.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Raccolta multipiattaforma da Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

`RustHound-CE` è una buona scelta predefinita quando si desidera un output compatibile con CE da un host non Windows.<sup>[[2]](#references)</sup> `NetExec` è comodo se lo si sta già usando per convalidare LDAP o per eseguire attacchi di password spraying e si vuole importare rapidamente un grafo. Per i set di dati non AD, BloodHound OpenGraph può essere esteso con collector come [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (prioritizzazione dei percorsi OpenGraph)

[ADPathFinder](https://github.com/NetSPI/AD-PathFinder) si basa su BloodHound CE/OpenGraph quando il grafo è troppo grande per esplorarlo manualmente. Invece di chiedersi solo se un’entità può raggiungere una destinazione, calcola i percorsi più brevi da numerosi utenti e computer con privilegi ridotti verso oggetti di grande valore, raggruppa i percorsi che riutilizzano gli stessi archi, e mette in evidenza il punto critico condiviso da correggere per primo.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Con i dati di `MSSQLHound` e `ConfigManBearPig` importati, un singolo risultato può attraversare [AD CS](ad-certificates.md), [abusi di MSSQL in AD](abusing-ad-mssql.md), e [percorsi di attacco SCCM](sccm-management-point-relay-sql-policy-secrets.md), invece di lasciarli come piste separate.<sup>[[4]](#references)</sup> Esempio di percorso condiviso:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Traccia il **contesto di sicurezza effettivo** a ogni arco. Un percorso diventa critico per il dominio non appena una transizione viene eseguita come identità di dominio privilegiata, anche se è iniziato da un utente normale.
- I risultati raggruppati sono ideali per la **correzione dei punti critici**: rimuovere un’autorizzazione di impersonificazione SQL, una relazione di trust con un server collegato, un percorso di abuso di un modello di certificato o un’assegnazione SCCM può eliminare in un colpo solo numerosi percorsi più brevi.
- Riassegna la priorità ai risultati «medi» in base al **contesto del grafo**. La firma SMB disabilitata, l’esposizione di WebClient, gli errori di delega o i server SQL soggetti a relay NTLM meritano una priorità maggiore quando il nodo compromesso ha percorsi successivi verso gli amministratori di dominio, i controller di dominio, le CA o i server del sito SCCM.
- Se disponi anche dell’output di `NTDS.dit` e di un file pot di hashcat, `--pwd` mette in correlazione le password decifrate con le proprietà di BloodHound, così puoi distinguere rapidamente il normale riutilizzo delle password dalle credenziali decifrate di account privilegiati, Kerberoastabili, AS-REP roastabili o rilevanti per i percorsi.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Raccolta dei privilegi e dei diritti di accesso

I **privilegi dei token** di Windows (ad es. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) possono aggirare i controlli DACL; mapparli a livello di dominio rivela quindi archi di escalation dei privilegi locali (LPE) che i grafi basati solo sulle ACL non rilevano. I **diritti di accesso** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` e i corrispondenti `SeDeny*`) vengono applicati da LSA prima ancora che esista un token, e i divieti hanno la precedenza, perciò limitano concretamente i movimenti laterali (accesso tramite RDP/SMB, attività pianificata o servizio).<sup>[[3]](#references)</sup>

**Esegui i collector con privilegi elevati** quando possibile: UAC crea un token filtrato per gli amministratori interattivi (tramite `NtFilterToken`), rimuovendo i privilegi sensibili e contrassegnando i SID degli amministratori come solo-negazione. Se enumeri i privilegi da una shell non elevata, i privilegi di grande valore non saranno visibili e BloodHound non acquisirà gli archi.<sup>[[3]](#references)</sup>

Ora sono disponibili due strategie complementari di raccolta con SharpHound:<sup>[[3]](#references)</sup>

- **Analisi di GPO/SYSVOL (stealth, con privilegi minimi):**
  1. Enumerare le GPO tramite LDAP (`(objectCategory=groupPolicyContainer)`) e leggere il valore `gPCFileSysPath` di ciascuna.
  2. Recuperare `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` da SYSVOL e analizzare la sezione `[Privilege Rights]`, che associa i nomi dei privilegi/diritti di accesso ai SID.
  3. Risolvi i collegamenti alle GPO tramite `gPLink` su OU/siti/domini, elenca i computer nei contenitori collegati e attribuisci i diritti a tali macchine.
  4. Vantaggio: funziona con un normale utente ed è poco rumoroso; svantaggio: rileva solo i diritti distribuiti tramite GPO (le modifiche locali non vengono rilevate).

- **Enumerazione LSA RPC (rumorosa, accurata):**
  - Da un contesto con privilegi di amministratore locale sulla destinazione, apri Criteri di sicurezza locali e chiama `LsaEnumerateAccountsWithUserRight` per ogni privilegio/diritto di accesso, così da enumerare tramite RPC i principal a cui è assegnato.
  - Vantaggio: rileva i diritti impostati localmente o al di fuori delle GPO; svantaggio: traffico di rete rumoroso e necessità di privilegi di amministratore su ogni host.

**Esempio di percorso di abuso individuato da questi archi:** `CanRDP` ➜ host in cui il tuo utente dispone anche di `SeBackupPrivilege` ➜ avvia una shell con privilegi elevati per evitare i token filtrati ➜ usa la semantica di backup per leggere gli hive `SAM` e `SYSTEM` nonostante le DACL restrittive ➜ esfiltra ed esegui offline `secretsdump.py` per recuperare l'hash NT dell'Amministratore locale e usarlo per il movimento laterale/l'escalation dei privilegi.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Definire le priorità del Kerberoasting con BloodHound

Usa il contesto del grafo per concentrare il roasting:

1. Esegui una sola raccolta con un collector compatibile con ADWS e poi lavora offline:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Importa lo ZIP, contrassegna il principal compromesso come controllato ed esegui le query integrate (*Utenti vulnerabili al Kerberoasting*, *Percorsi più brevi verso gli amministratori di dominio*) per individuare gli account SPN con diritti di amministrazione/infrastruttura.
3. Assegna priorità agli SPN in base al raggio d'impatto; controlla `pwdLastSet`, `lastLogon` e i tipi di crittografia consentiti prima di tentare il cracking.
4. Richiedi solo i ticket selezionati, esegui il cracking offline, quindi interroga di nuovo BloodHound con i nuovi accessi:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) enumera gli **oggetti Criteri di gruppo** e mette in evidenza le configurazioni errate.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) esegue un **controllo dello stato** di Active Directory e genera un report HTML con una valutazione dei rischi.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [BloodHound Community Edition v8 viene lanciato con OpenGraph: percorsi di attacco alle identità oltre Active Directory ed Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Oltre le ACL: mappare i percorsi di escalation dei privilegi in Windows con BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: mappatura dei percorsi di attacco OpenGraph in BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
