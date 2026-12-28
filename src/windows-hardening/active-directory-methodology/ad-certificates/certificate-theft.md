# <span class="translation-source-anchor" id="ad-cs-certificate-theft"></span>Furto di certificati AD CS

{{#include ../../../banners/hacktricks-training.md}}

**Questo è un breve riepilogo dei capitoli sul furto dell’eccellente ricerca di [https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="what-can-i-do-with-a-certificate"></span>Cosa posso fare con un certificato

Prima di vedere come rubare i certificati, ecco alcune informazioni su come individuare a cosa serve un certificato:

```bash
# Powershell
$CertPath = "C:\path\to\cert.pfx"
$CertPass = "P@ssw0rd"
$Cert = New-Object
System.Security.Cryptography.X509Certificates.X509Certificate2 @($CertPath, $CertPass)
$Cert.EnhancedKeyUsageList

# cmd
certutil.exe -dump -v cert.pfx
```

## <span class="translation-source-anchor" id="exporting-certificates-using-the-crypto-apis--theft1"></span>Esportazione dei certificati tramite le API Crypto – THEFT1

In una **sessione desktop interattiva**, è possibile estrarre facilmente un certificato utente o computer insieme alla relativa chiave privata, in particolare se la **chiave privata è esportabile**. È possibile farlo individuando il certificato in `certmgr.msc`, facendo clic con il pulsante destro del mouse e selezionando `All Tasks → Export` per generare un file .pfx protetto da password.<sup>[[1]](#references)</sup>

Per un **approccio programmatico**, sono disponibili strumenti come il cmdlet PowerShell `ExportPfxCertificate` o progetti come [il progetto C# CertStealer di TheWover](https://github.com/TheWover/CertStealer). Questi utilizzano la **Microsoft CryptoAPI** (CAPI) o Cryptography API: Next Generation (CNG) per interagire con l’archivio certificati. Queste API offrono una serie di servizi crittografici, inclusi quelli necessari per l’archiviazione dei certificati e l’autenticazione.

Tuttavia, se una chiave privata è contrassegnata come non esportabile, sia CAPI sia CNG normalmente impediscono l’estrazione dei certificati corrispondenti. Per aggirare questa limitazione, è possibile utilizzare strumenti come **Mimikatz** . Mimikatz offre i comandi `crypto::capi` e `crypto::cng` per applicare patch alle rispettive API e consentire l’esportazione delle chiavi private. In particolare, `crypto::capi` applica una patch a CAPI all’interno del processo corrente, mentre `crypto::cng` interviene sulla memoria di **lsass.exe** .

## <span class="translation-source-anchor" id="user-certificate-theft-via-dpapi--theft2"></span>Furto di certificati utente tramite DPAPI – THEFT2

Ulteriori informazioni su DPAPI:


{{#ref}}
../../windows-local-privilege-escalation/dpapi-extracting-passwords.md
{{#endref}}

In Windows, **le chiavi private dei certificati sono protette da DPAPI**. È importante tenere presente che le **posizioni di archiviazione delle chiavi private utente e computer** sono distinte e che le strutture dei file variano a seconda dell’API crittografica utilizzata dal sistema operativo. **SharpDPAPI** è uno strumento in grado di gestire automaticamente queste differenze durante la decrittografia dei blob DPAPI.<sup>[[1]](#references)</sup>

I **certificati utente** sono archiviati principalmente nel registro, in `HKEY_CURRENT_USER\SOFTWARE\Microsoft\SystemCertificates`, ma alcuni si trovano anche nella directory `%APPDATA%\Microsoft\SystemCertificates\My\Certificates`. Le **chiavi private** corrispondenti a questi certificati sono in genere archiviate in `%APPDATA%\Microsoft\Crypto\RSA\User SID\` per le chiavi **CAPI** e in `%APPDATA%\Microsoft\Crypto\Keys\` per le chiavi **CNG** .

Per **estrarre un certificato e la relativa chiave privata**, occorre:

1. **Selezionare il certificato di destinazione** dall’archivio dell’utente e recuperarne il nome dell’archivio chiavi.
2. **Individuare la masterkey DPAPI necessaria** per decrittografare la chiave privata corrispondente.
3. **Decifrare la chiave privata** utilizzando la master key DPAPI in chiaro.

Per **ottenere la master key DPAPI in chiaro**, è possibile utilizzare i seguenti approcci:

```bash
# With mimikatz, when running in the user's context
dpapi::masterkey /in:"C:\PATH\TO\KEY" /rpc

# With mimikatz, if the user's password is known
dpapi::masterkey /in:"C:\PATH\TO\KEY" /sid:accountSid /password:PASS
```

Per semplificare la decifratura dei file di master key e delle chiavi private, è utile il comando `certificates` di [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI). Accetta `/pvk`, `/mkfile`, `/password` oppure `{GUID}:KEY` come argomenti per decifrare le chiavi private e i certificati associati, generando poi un file `.pem`.

```bash
# Decrypting using SharpDPAPI
SharpDPAPI.exe certificates /mkfile:C:\temp\mkeys.txt

# Converting .pem to .pfx
openssl pkcs12 -in cert.pem -keyex -CSP "Microsoft Enhanced Cryptographic Provider v1.0" -export -out cert.pfx
```

## <span class="translation-source-anchor" id="machine-certificate-theft-via-dpapi--theft3"></span>Furto di certificati macchina tramite DPAPI – THEFT3

I certificati macchina archiviati da Windows nel Registro di sistema in `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates` e le chiavi private associate, che si trovano in `%ALLUSERSPROFILE%\Application Data\Microsoft\Crypto\RSA\MachineKeys` (per CAPI) e `%ALLUSERSPROFILE%\Application Data\Microsoft\Crypto\Keys` (per CNG), sono cifrati utilizzando le master key DPAPI della macchina. Queste chiavi non possono essere decifrate con la chiave di backup DPAPI del dominio; è invece necessaria la **LSA secret DPAPI_SYSTEM**, accessibile solo all'utente SYSTEM.<sup>[[1]](#references)</sup>

La decifratura manuale si può eseguire lanciando il comando `lsadump::secrets` in **Mimikatz** per estrarre la LSA secret DPAPI_SYSTEM e utilizzando poi questa chiave per decifrare le master key della macchina. In alternativa, dopo aver applicato le patch a CAPI/CNG come descritto in precedenza, si può utilizzare il comando `crypto::certificates /export /systemstore:LOCAL_MACHINE` di Mimikatz.

**SharpDPAPI** offre un approccio più automatizzato con il comando certificates. Se utilizzato con autorizzazioni elevate, il flag `/machine` consente di ottenere privilegi SYSTEM, eseguire il dump della LSA secret DPAPI_SYSTEM, usarla per decifrare le master key DPAPI della macchina e quindi impiegare queste chiavi in chiaro come tabella di ricerca per decifrare le chiavi private di qualsiasi certificato macchina.

## <span class="translation-source-anchor" id="finding-certificate-files--theft4"></span>Ricerca dei file di certificato – THEFT4

A volte i certificati si trovano direttamente nel file system, ad esempio nelle condivisioni di file o nella cartella Download. I tipi di file di certificato più comunemente usati negli ambienti Windows sono i file `.pfx` e `.p12`. Anche se meno frequentemente, si trovano file con estensione `.pkcs12` e `.pem`. Altre estensioni di file degne di nota relative ai certificati includono:<sup>[[1]](#references)</sup>

- `.key` per le chiavi private,
- `.crt`/`.cer` solo per i certificati,
- `.csr` per le richieste di firma dei certificati, che non contengono certificati né chiavi private,
- `.jks`/`.keystore`/`.keys` per i keystore Java, che possono contenere certificati e chiavi private utilizzati dalle applicazioni Java.

È possibile cercare questi file con PowerShell o il prompt dei comandi, cercando le estensioni indicate.

Se si trova un file di certificato PKCS#12 protetto da password, è possibile estrarne l'hash usando `pfx2john.py`, disponibile su [fossies.org](https://fossies.org/dox/john-1.9.0-jumbo-1/pfx2john_8py_source.html). Successivamente, è possibile utilizzare JohnTheRipper per tentare di violare la password.

```bash
# Example command to search for certificate files in PowerShell
Get-ChildItem -Recurse -Path C:\Users\ -Include *.pfx, *.p12, *.pkcs12, *.pem, *.key, *.crt, *.cer, *.csr, *.jks, *.keystore, *.keys

# Example command to use pfx2john.py for extracting a hash from a PKCS#12 file
pfx2john.py certificate.pfx > hash.txt

# Command to crack the hash with JohnTheRipper
john --wordlist=passwords.txt hash.txt
```

## <span class="translation-source-anchor" id="ntlm-credential-theft-via-pkinit--theft5-unpac-the-hash"></span>Furto di credenziali NTLM tramite PKINIT – THEFT5 (UnPAC the hash)

Il contenuto illustra un metodo per sottrarre credenziali NTLM tramite PKINIT, in particolare il metodo di furto denominato THEFT5. Ecco una riformulazione in forma passiva, con il contenuto anonimizzato e riassunto ove opportuno:<sup>[[1]](#references)</sup>

Per supportare l'autenticazione NTLM `MS-NLMP` per le applicazioni che non supportano l'autenticazione Kerberos, il KDC è progettato per restituire la funzione unidirezionale NTLM (OWF) dell'utente all'interno del certificato degli attributi dei privilegi (PAC), in particolare nel buffer `PAC_CREDENTIAL_INFO`, quando viene utilizzato PKCA. Di conseguenza, se un account esegue l'autenticazione e ottiene un Ticket-Granting Ticket (TGT) tramite PKINIT, viene fornito intrinsecamente un meccanismo che consente all'host corrente di estrarre l'hash NTLM dal TGT per supportare i protocolli di autenticazione legacy. Questo processo comporta la decrittografia della struttura `PAC_CREDENTIAL_DATA`, che è essenzialmente una rappresentazione serializzata in NDR del testo in chiaro NTLM.

Si afferma che l'utilità **Kekeo**, disponibile all'indirizzo [https://github.com/gentilkiwi/kekeo](https://github.com/gentilkiwi/kekeo), è in grado di richiedere un TGT contenente questi dati specifici, consentendo così di recuperare le credenziali NTLM dell'utente. Il comando utilizzato a questo scopo è il seguente:

```bash
tgt::pac /caname:generic-DC-CA /subject:genericUser /castore:current_user /domain:domain.local
```

Anche **`Rubeus`** può ottenere queste informazioni con l'opzione **`asktgt [...] /getcredentials`**.

Inoltre, si osserva che Kekeo può elaborare certificati protetti da smart card, a condizione che sia possibile recuperare il PIN; viene fatto riferimento a [https://github.com/CCob/PinSwipe](https://github.com/CCob/PinSwipe). Si indica che la stessa funzionalità è supportata anche da **Rubeus**, disponibile all'indirizzo [https://github.com/GhostPack/Rubeus](https://github.com/GhostPack/Rubeus).

Questa spiegazione riassume il processo e gli strumenti coinvolti nel furto di credenziali NTLM tramite PKINIT, concentrandosi sul recupero degli hash NTLM attraverso i TGT ottenuti usando PKINIT e sulle utilità che facilitano questo processo.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Certified Pre-Owned: abuso dei servizi certificati di Active Directory](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)

{{#include ../../../banners/hacktricks-training.md}}
