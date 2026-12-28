# <span class="translation-source-anchor" id="semanagevolumeprivilege-volume-maintenance-abuse-and-raw-access-validation"></span>SeManageVolumePrivilege: abuso della manutenzione dei volumi e verifica dell’accesso raw

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Privilegio utente di Windows: eseguire attività di manutenzione dei volumi (costante: SeManageVolumePrivilege).

Questo privilegio autorizza operazioni di manutenzione dei volumi, come la deframmentazione e la creazione o rimozione di volumi. Microsoft avverte che chi ne dispone potrebbe riuscire a estendere file in aree di archiviazione che contengono altri dati e poi leggere o modificare i byte acquisiti.<sup>[[1]](#references)</sup>

Non dare per scontato che il possesso di `SeManageVolumePrivilege` garantisca l’accesso raw al disco. Microsoft documenta che per aprire un disco fisico o un volume tramite `CreateFile` con accesso diretto sono necessari privilegi amministrativi e che continuano ad applicarsi i normali controlli di accesso agli oggetti e ai dispositivi. Su una specifica build o un determinato prodotto, verifica che il token, l’ACL del dispositivo, l’accesso richiesto, i flag di condivisione e lo stato del volume consentano di ottenere un handle raw prima di dichiarare che sia possibile leggere file arbitrari.<sup>[[3]](#references)</sup>

Impostazione predefinita: amministratori su server e controller di dominio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="abuse-scenarios"></span>Scenari di abuso

- Se l’account riesce effettivamente a ottenere un handle leggibile del volume raw, un parser compatibile con NTFS può aggirare gli ACL per file e recuperare file protetti o bloccati dai cluster allocati.
- Tra i possibili obiettivi figurano contenuti bloccati o protetti da ACL in `C:\Windows\System32`, gli hive del Registro di sistema, le chiavi master DPAPI, il SAM e, se accessibile separatamente tramite uno snapshot o un volume offline, `ntds.dit`.
- Negli host con servizi certificati, le posizioni utili delle chiavi software includono `%ProgramData%\Microsoft\Crypto\RSA\MachineKeys` e `%ProgramData%\Microsoft\Crypto\Keys`; recuperare un file è utile solo se il materiale della chiave è esportabile e può anche essere decrittato.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>
- Su un host AD CS, il recupero riuscito di una chiave privata della CA **esportabile e basata su software** può consentire l’abuso dei certificati Golden. Le architetture con chiavi basate su hardware o non esportabili cambiano questo percorso.<sup>[[2]](#references)</sup>
- Alcuni strumenti di manutenzione dei volumi usano `FSCTL_SD_GLOBAL_CHANGE` per sostituire le voci ACL del filesystem quando l’operazione è consentita. Questa operazione modifica i controlli di accesso anziché leggere passivamente i blocchi raw, può interessare gran parte di un volume e va verificata rispetto al comportamento effettivo del token e del dispositivo. Il [codice sorgente dello strumento](https://github.com/CsEnox/SeManageVolumeExploit) mostra questo meccanismo specifico; il solo possesso del privilegio non dimostra che l’operazione riuscirà.
- Ottenere l’accesso a un file modificando gli ACL non decritta un file cifrato con EFS. Per ottenere il testo in chiaro serve comunque una chiave privata corrispondente dell’utente o di ripristino. Allo stesso modo, l’esportazione di una chiave CA basata su software con [`certutil -exportPFX`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil) dipende dal fatto che la chiave sia disponibile localmente, esportabile e accessibile.

Nota: a meno che non si usino strumenti ausiliari, serve comunque un parser per le strutture NTFS. Molti strumenti commerciali semplificano l’accesso raw.

## <span class="translation-source-anchor" id="practical-techniques"></span>Tecniche pratiche

- Aprire un handle raw del volume e leggere i cluster:

<details>
<summary>Fai clic per espandere</summary>

```powershell
# Validation attempt: current Windows versions normally require an administrative token
$fs = [System.IO.File]::Open("\\.\\C:",[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite)
$buf = New-Object byte[] (1MB)
$null = $fs.Read($buf,0,$buf.Length)
$fs.Close()
[IO.File]::WriteAllBytes("C:\\temp\\c_first_mb.bin", $buf)
```

```csharp
// C# (compile with Add-Type) – read an arbitrary offset of \\.\nusing System;
using System.IO;
class R {
  static void Main(string[] a){
    using(var fs = new FileStream("\\\\.\\C:", FileMode.Open, FileAccess.Read, FileShare.ReadWrite)){
      fs.Position = 0x100000; // seek
      var buf = new byte[4096];
      fs.Read(buf,0,buf.Length);
      File.WriteAllBytes("C:\\temp\\blk.bin", buf);
    }
  }
}
```

</details>

- Usare uno strumento compatibile con NTFS per recuperare file specifici dal volume raw:
  - RawCopy/RawCopy64 (copia a livello di settore dei file in uso)
  - FTK Imager o The Sleuth Kit (creazione di immagini in sola lettura, quindi recupero dei file)
  - vssadmin/diskshadow + copia shadow, quindi copia del file di destinazione dallo snapshot (se puoi creare VSS; spesso richiede privilegi di amministratore, ma è comunemente disponibile agli stessi operatori che dispongono di SeManageVolumePrivilege)

Percorsi sensibili tipici da prendere di mira:
- %ProgramData%\Microsoft\Crypto\RSA\MachineKeys\
- %ProgramData%\Microsoft\Crypto\Keys\
- C:\Windows\System32\config\SAM, SYSTEM, SECURITY (segreti locali)
- C:\Windows\NTDS\ntds.dit (controller di dominio – tramite copia shadow)
- C:\Windows\System32\CertSrv\CertEnroll\ (certificati/CRL della CA; le chiavi private si trovano nell'archivio delle chiavi del computer indicato sopra)

## <span class="translation-source-anchor" id="ad-cs-tiein-forging-a-golden-certificate"></span>Collegamento con AD CS: falsificazione di un certificato Golden

Se riesci a leggere la chiave privata della CA Enterprise dall'archivio delle chiavi del computer, puoi falsificare certificati di autenticazione client per qualsiasi entità e autenticarti tramite PKINIT/Schannel. Spesso si parla di certificato Golden.<sup>[[2]](#references)</sup> Vedi:

{{#ref}}
../active-directory-methodology/ad-certificates/domain-persistence.md
{{#endref}}

(Sezione: “Falsificazione di certificati con certificati CA sottratti (certificato Golden) – DPERSIST1”).

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Rilevamento e rafforzamento della sicurezza

- Limita rigorosamente l'assegnazione di SeManageVolumePrivilege (Esecuzione di attività di manutenzione dei volumi) ai soli amministratori fidati.
- Monitora l'utilizzo di privilegi sensibili e l'apertura di handle di processo verso oggetti dispositivo come \\.\C:, \\.\PhysicalDrive0.
- Preferisci chiavi CA non esportabili, basate su HSM o TPM e configurate correttamente, così che la copia di un file contenitore di chiavi non sia sufficiente a recuperare materiale utilizzabile per le chiavi private.
- Per i segreti delle applicazioni al di fuori del percorso della chiave CA, DPAPI o DPAPI-NG possono rendere insufficiente la copia di un file di dati, proteggendolo per un utente, un computer, un gruppo o un'altra entità autorizzata. Questo non protegge il testo in chiaro già accessibile all'entità compromessa.<sup>[[4]](#references)</sup>
- Mantieni i percorsi di caricamento, temporanei ed estrazione non eseguibili e separati (una misura di difesa nel contesto web che spesso si affianca a questa catena nelle fasi successive alla compromissione).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Microsoft – Esecuzione di attività di manutenzione dei volumi (SeManageVolumePrivilege)](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/perform-volume-maintenance-tasks)
- [2] [0xdf – HTB: Certificate (SeManageVolumePrivilege usato per leggere la chiave CA → certificato Golden)](https://0xdf.gitlab.io/2025/10/04/htb-certificate.html)
- [3] [Microsoft - `CreateFile` per dischi e volumi fisici](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [4] [Microsoft - API di crittografia: Next Generation e DPAPI-NG](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-portal)

{{#include ../../banners/hacktricks-training.md}}
