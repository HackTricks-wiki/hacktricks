# <span class="translation-source-anchor" id="local-cloud-storage"></span>Stockage cloud local

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Émulateurs de stockage local et clés de compte

Un émulateur Blob compatible avec Azure, exécuté dans un conteneur, peut être accessible depuis son hôte ou son réseau pont, même si le service de stockage n’est pas exposé à l’extérieur. Examinez les fichiers de configuration locaux lisibles et les métadonnées des fichiers de sauvegarde à la recherche d’un nom de compte et d’une clé, sans afficher cette dernière lors de l’énumération courante. [Azurite prend en charge les clés de compte locales personnalisées](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite) ; [L’autorisation par clé partagée](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) peut accorder un large accès aux données du compte correspondant. La présence d’un fichier de clé ne suffit pas à établir une élévation de privilèges : confirmez que le point de terminaison est accessible, que le compte et la clé sont acceptés et que le blob en question contient effectivement un identifiant utilisable pour une identité disposant de privilèges supérieurs. S’il contient une clé privée SSH, la clé publique correspondante doit également être autorisée pour cette identité et l’accès SSH doit être permis. Protégez et faites tourner la clé dès que son exposition est confirmée.

## OneDrive

Sous Windows, vous trouverez le dossier OneDrive dans `\Users\<username>\AppData\Local\Microsoft\OneDrive`. Dans `logs\Personal`, il est possible de trouver le fichier `SyncDiagnostics.log`, qui contient des données intéressantes sur les fichiers synchronisés :<sup>[[3]](#references)</sup>

- Taille en octets
- Date de création
- Date de modification
- Nombre de fichiers dans le cloud
- Nombre de fichiers dans le dossier
- **CID** : identifiant unique de l’utilisateur OneDrive
- Heure de génération du rapport
- Taille du disque dur du système d’exploitation

Une fois le CID trouvé, il est recommandé de **rechercher les fichiers contenant cet identifiant**. Vous pourrez peut-être trouver des fichiers portant les noms suivants : _**\<CID>.ini**_ et _**\<CID>.dat**_ , qui peuvent contenir des informations intéressantes, comme les noms des fichiers synchronisés avec OneDrive.<sup>[[3]](#references)</sup>

## Google Drive

Pour l’ancien client Google Drive Backup and Sync sous Windows, recherchez ses artefacts dans `\Users\<username>\AppData\Local\Google\Drive\user_default`. Le fichier `sync_log.log` consigne les sessions de synchronisation du client ainsi que les événements de création, de modification et de suppression de fichiers.<sup>[[4]](#references)[[6]](#references)</sup>

Le fichier **`Cloud_graph\Cloud_graph.db`** est une base de données SQLite.<sup>[[6]](#references)</sup> Elle contient la table **`cloud_graph_entry`**. Dans ce tableau, vous trouverez le **nom** des **fichiers** **synchronisés** , leur date de modification, leur taille et la somme de contrôle MD5 des fichiers.

La table **`cloud_entry`** de la base de données associée **`snapshot.db`** peut conserver des enregistrements supprimés avec les noms de fichiers, les horodatages, les tailles et les sommes de contrôle.<sup>[[4]](#references)</sup>

La table de la base de données **`Sync_config.db`** contient l’adresse e-mail du compte, le chemin des dossiers partagés et la version de Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox utilise des **bases de données SQLite** pour gérer les fichiers.<sup>[[2]](#references)</sup> Dans ce\
Vous trouverez les bases de données dans les dossiers :

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Et les principales bases de données sont :

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

L’extension « .dbx » signifie que les **bases de données** sont **chiffrées**. Dropbox utilise **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Pour mieux comprendre le chiffrement utilisé par Dropbox, vous pouvez lire [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Toutefois, les principales informations sont les suivantes :<sup>[[1]](#references)</sup>

- **Entropie** : d114a55212655f74bd772e37e64aee9b
- **Sel** : 0D638C092E8B82FC452883F95F355B8E
- **Algorithme** : PBKDF2
- **Itérations** : 1066

Outre ces informations, pour déchiffrer les bases de données, vous avez également besoin de :<sup>[[2]](#references)</sup>

- La **clé DPAPI chiffrée** : vous la trouverez dans le registre, dans `NTUSER.DAT\Software\Dropbox\ks\client` (exportez ces données au format binaire)
- Les ruches **`SYSTEM`** et **`SECURITY`**
- Les **clés maîtresses DPAPI** : elles se trouvent dans `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- Le **nom d’utilisateur** et le **mot de passe** de l’utilisateur Windows

Vous pouvez ensuite utiliser l’outil [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html) **:**

![Google Drive - Dropbox : vous pouvez ensuite utiliser l’outil DataProtectionDecryptor](<../../../images/image (443).png>)

Si tout se déroule comme prévu, l’outil indiquera la **clé primaire** que vous devez **utiliser pour récupérer la clé d’origine**. Pour récupérer la clé d’origine, utilisez simplement cette [recette CyberChef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) en saisissant la clé primaire comme « phrase secrète » dans la recette.

L’hexadécimal obtenu est la clé finale utilisée pour chiffrer les bases de données, qui peuvent être déchiffrées avec :<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

La base de données **`config.dbx`** contient :

- **E-mail** : l’adresse e-mail de l’utilisateur
- **usernamedisplayname** : le nom de l’utilisateur
- **dropbox_path** : chemin d’accès à l’emplacement du dossier Dropbox
- **Host_id: Hash** utilisé pour s’authentifier auprès du cloud. Il ne peut être révoqué que depuis le site Web.
- **Root_ns** : identifiant de l’utilisateur

La base de données **`filecache.db`** contient des informations sur tous les fichiers et dossiers synchronisés avec Dropbox. La table `File_journal` contient les informations les plus utiles :<sup>[[5]](#references)</sup>

- **Server_path** : chemin d’accès à l’emplacement du fichier sur le serveur (ce chemin est précédé du `host_id` du client).
- **local_sjid** : version du fichier
- **local_mtime** : date de modification
- **local_ctime** : date de création

D’autres tables de cette base de données contiennent des informations plus intéressantes :

- **block_cache** : hachage de tous les fichiers et dossiers Dropbox
- **block_ref** : associe l’ID de hachage de la table `block_cache` à l’ID du fichier dans la table `file_journal`
- **mount_table** : dossiers Dropbox partagés
- **deleted_fields** : fichiers Dropbox supprimés
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Analyse critique de la sécurité du logiciel Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Révision du déchiffrement des fichiers DBX de Dropbox](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Analyse forensique du stockage dans le cloud (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Cas de fuite de données NIST CFReDS : réponses sur la fuite](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Analyse forensique de Dropbox](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Traces de l’utilisation de Google Drive sous Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
