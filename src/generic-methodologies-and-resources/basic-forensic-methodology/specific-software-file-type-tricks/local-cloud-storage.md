# <span class="translation-source-anchor" id="local-cloud-storage"></span>Lokaler Cloud-Speicher

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Emulatoren für lokalen Speicher und Kontoschlüssel

Ein Azure-kompatibler Blob-Emulator, der in einem Container ausgeführt wird, kann über sein Host- oder Bridge-Netzwerk erreichbar sein, selbst wenn der Speicherdienst nicht extern verfügbar gemacht wird. Prüfen Sie lesbare lokale Konfigurationen und Metadaten von Sicherungsdateien auf einen Kontonamen und -schlüssel, ohne den Schlüssel bei routinemäßigen Auflistungen auszugeben. [Azurite unterstützt benutzerdefinierte lokale Kontoschlüssel](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); Die [Autorisierung mit gemeinsamem Schlüssel](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) kann umfassenden Zugriff auf die Daten des zugehörigen Kontos gewähren. Eine Schlüsseldatei allein belegt keine Rechteausweitung: Bestätigen Sie, dass der Endpunkt erreichbar ist, Konto und Schlüssel akzeptiert werden und das betreffende Blob tatsächlich ein verwendbares Anmeldedatum für eine Identität mit höheren Berechtigungen enthält. Wenn die Datei einen privaten SSH-Schlüssel enthält, muss auch der entsprechende öffentliche Schlüssel für diese Identität autorisiert sein und der SSH-Zugriff muss zulässig sein. Schützen und rotieren Sie einen Schlüssel, sobald eine Offenlegung bestätigt wurde.

## OneDrive

Unter Windows finden Sie den OneDrive-Ordner unter `\Users\<username>\AppData\Local\Microsoft\OneDrive`. Und in `logs\Personal` lässt sich die Datei `SyncDiagnostics.log` finden, die einige interessante Daten zu den synchronisierten Dateien enthält:<sup>[[3]](#references)</sup>

- Größe in Bytes
- Erstellungsdatum
- Änderungsdatum
- Anzahl der Dateien in der Cloud
- Anzahl der Dateien im Ordner
- **CID**: Eindeutige ID des OneDrive-Benutzers
- Zeitpunkt der Berichtserstellung
- Größe der Festplatte des Betriebssystems

Sobald Sie die CID gefunden haben, empfiehlt es sich, **nach Dateien zu suchen, die diese ID enthalten**. Möglicherweise finden Sie Dateien mit den Namen _**\<CID>.ini**_ und _**\<CID>.dat**_ , die interessante Informationen wie die Namen der Dateien enthalten können, die mit OneDrive synchronisiert wurden.<sup>[[3]](#references)</sup>

## Google Drive

Beim älteren Google-Drive-Client „Backup and Sync“ für Windows finden Sie die zugehörigen Artefakte unter `\Users\<username>\AppData\Local\Google\Drive\user_default`. Die Datei `sync_log.log` protokolliert Synchronisierungssitzungen des Clients sowie Ereignisse zum Erstellen, Ändern und Löschen von Dateien.<sup>[[4]](#references)[[6]](#references)</sup>

Die Datei **`Cloud_graph\Cloud_graph.db`** ist eine SQLite-Datenbank.<sup>[[6]](#references)</sup> Sie enthält die Tabelle **`cloud_graph_entry`**. In dieser Tabelle finden Sie den **Namen** der **synchronisierten** **Dateien**, den Änderungszeitpunkt, die Größe und die MD5-Prüfsumme der Dateien.

Die zugehörige **`snapshot.db`** -Datenbanktabelle **`cloud_entry`** kann entfernte Datensätze mit Dateinamen, Zeitstempeln, Größen und Prüfsummen enthalten.<sup>[[4]](#references)</sup>

Die Tabellendaten der Datenbank **`Sync_config.db`** enthalten die E-Mail-Adresse des Kontos, den Pfad zu den freigegebenen Ordnern und die Google-Drive-Version.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox verwendet **SQLite-Datenbanken** , um die Dateien zu verwalten.<sup>[[2]](#references)</sup> In diesem\
 finden Sie die Datenbanken in den Ordnern:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Die wichtigsten Datenbanken sind:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

Die Erweiterung „.dbx“ bedeutet, dass die **Datenbanken** **verschlüsselt** sind. Dropbox verwendet **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Um die von Dropbox verwendete Verschlüsselung besser zu verstehen, können Sie [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html) lesen.<sup>[[1]](#references)[[2]](#references)</sup>

Die wichtigsten Informationen sind jedoch:<sup>[[1]](#references)</sup>

- **Entropie**: d114a55212655f74bd772e37e64aee9b
- **Salz**: 0D638C092E8B82FC452883F95F355B8E
- **Algorithmus**: PBKDF2
- **Iterationen**: 1066

Außerdem benötigen Sie zum Entschlüsseln der Datenbanken noch Folgendes:<sup>[[2]](#references)</sup>

- Den **verschlüsselten DPAPI-Schlüssel**: Sie finden ihn in der Registrierung unter `NTUSER.DAT\Software\Dropbox\ks\client` (exportieren Sie diese Daten als Binärdaten)
- Die **`SYSTEM`** - und **`SECURITY`** -Hive-Dateien
- Die **DPAPI-Masterschlüssel**: Sie befinden sich in `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- Den **Benutzernamen** und das **Passwort** des Windows-Benutzers

Anschließend können Sie das Tool [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:** verwenden

![Google Drive – Dropbox: Anschließend können Sie das Tool DataProtectionDecryptor verwenden](<../../../images/image (443).png>)

Wenn alles wie erwartet verläuft, gibt das Tool den **Primärschlüssel** an, den Sie **zum Wiederherstellen des ursprünglichen Schlüssels verwenden müssen**. Um den ursprünglichen Schlüssel wiederherzustellen, verwenden Sie einfach dieses [CyberChef-Rezept](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) und geben Sie den Primärschlüssel im Rezept als „Passphrase“ ein.

Das resultierende Hexadezimalformat ist der endgültige Schlüssel, mit dem die Datenbanken verschlüsselt werden und mit dem sie entschlüsselt werden können:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

Die Datenbank **`config.dbx`** enthält:

- **E-Mail**: Die E-Mail-Adresse des Benutzers
- **usernamedisplayname**: Der Name des Benutzers
- **dropbox_path**: Pfad zum Speicherort des Dropbox-Ordners
- **Host_id: Hash** , der zur Authentifizierung beim Cloud-Dienst verwendet wird. Dieser kann nur über das Web widerrufen werden.
- **Root_ns**: Benutzerkennung

Die Datenbank **`filecache.db`** enthält Informationen zu allen mit Dropbox synchronisierten Dateien und Ordnern. Die Tabelle `File_journal` enthält die nützlichsten Informationen:<sup>[[5]](#references)</sup>

- **Server_path**: Pfad zum Speicherort der Datei auf dem Server (diesem Pfad ist die `host_id` des Clients vorangestellt).
- **local_sjid**: Dateiversion
- **local_mtime**: Änderungsdatum
- **local_ctime**: Erstellungsdatum

Andere Tabellen in dieser Datenbank enthalten weitere interessante Informationen:

- **block_cache**: Hashwerte aller Dateien und Ordner von Dropbox
- **block_ref**: Verknüpft die Hash-ID der Tabelle `block_cache` mit der Datei-ID in der Tabelle `file_journal`
- **mount_table**: Freigegebene Dropbox-Ordner
- **deleted_fields**: Von Dropbox gelöschte Dateien
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Eine kritische Analyse der Sicherheit der Dropbox-Software (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Wissenswertes zur Entschlüsselung von Dropbox-DBX-Dateien](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Forensische Analyse von Cloud-Speichern (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [NIST-CFReDS-Fall zu Datenlecks: Antworten zum Datenleck](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Dropbox-Forensik](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Artefakte der Google-Drive-Nutzung unter Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
