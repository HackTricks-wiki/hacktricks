# <span class="translation-source-anchor" id="local-cloud-storage"></span>Lokalno skladište u oblaku

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Emulatori lokalnog skladišta i ključevi naloga

Emulator Blob skladišta kompatibilan sa Azure-om, koji radi u kontejneru, može biti dostupan sa hosta ili preko mreže mosta čak i kada usluga skladišta nije izložena spolja. Pregledajte čitljivu lokalnu konfiguraciju i metapodatke rezervnih datoteka da biste pronašli naziv naloga i ključ, bez ispisivanja ključa tokom rutinskog nabrajanja. [Azurite podržava prilagođene lokalne ključeve naloga](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [Autorizacija pomoću deljenog ključa](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) može omogućiti širok pristup podacima odgovarajućeg naloga. Sama datoteka ključa ne dokazuje eskalaciju: potvrdite da je krajnja tačka dostupna, da su nalog i ključ prihvaćeni i da konkretni blob zaista sadrži upotrebljivu akreditaciju za identitet sa višim privilegijama. Ako sadrži SSH privatni ključ, odgovarajući javni ključ mora takođe biti ovlašćen za taj identitet, a SSH pristup mora biti dozvoljen. Zaštitite i rotirajte ključ kada potvrdite da je izložen.

## OneDrive

U operativnom sistemu Windows, fasciklu OneDrive možete pronaći u `\Users\<username>\AppData\Local\Microsoft\OneDrive`. U fascikli `logs\Personal` moguće je pronaći datoteku `SyncDiagnostics.log`, koja sadrži zanimljive podatke o sinhronizovanim datotekama:<sup>[[3]](#references)</sup>

- Veličina u bajtovima
- Datum kreiranja
- Datum izmene
- Broj datoteka u oblaku
- Broj datoteka u fascikli
- **CID**: Jedinstveni ID korisnika usluge OneDrive
- Vreme generisanja izveštaja
- Veličina čvrstog diska operativnog sistema

Kada pronađete CID, preporučuje se da **potražite datoteke koje sadrže ovaj ID**. Možda ćete pronaći datoteke čiji su nazivi: _**\<CID>.ini**_ i _**\<CID>.dat**_ , koje mogu sadržati zanimljive informacije, kao što su nazivi datoteka sinhronizovanih sa uslugom OneDrive.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="google-drive"></span>Google disk

U operativnom sistemu Windows, glavnu fasciklu Google diska možete pronaći u `\Users\<username>\AppData\Local\Google\Drive\user_default`\
Ova fascikla sadrži datoteku pod nazivom Sync_log.log, koja beleži sesije sinhronizacije Google Drive klijenta, kao i događaje kreiranja, izmene i brisanja datoteka.<sup>[[4]](#references)[[6]](#references)</sup>

Datoteka **`Cloud_graph\Cloud_graph.db`** je SQLite baza podataka.<sup>[[6]](#references)</sup> Sadrži tabelu **`cloud_graph_entry`**. U ovoj tabeli možete pronaći **nazive** **sinhronizovanih** **datoteka**, vreme izmene, veličinu i MD5 kontrolnu sumu datoteka.

Povezana baza podataka **`snapshot.db`** može u tabeli **`cloud_entry`** da zadrži uklonjene zapise sa nazivima datoteka, vremenskim oznakama, veličinama i kontrolnim sumama.<sup>[[4]](#references)</sup>

Podaci u tabeli baze podataka **`Sync_config.db`** sadrže imejl adresu naloga, putanju do deljenih fascikli i verziju Google Drive-a.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox koristi **SQLite baze podataka** za upravljanje datotekama.<sup>[[2]](#references)</sup> U ovom\
Bazе podataka možete pronaći u fasciklama:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

A glavne baze podataka su:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

Ekstenzija „.dbx“ znači da su **baze podataka** **šifrovane**. Dropbox koristi **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Da biste bolje razumeli šifrovanje koje koristi Dropbox, možete pročitati [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Međutim, najvažnije informacije su:<sup>[[1]](#references)</sup>

- **Entropija**: d114a55212655f74bd772e37e64aee9b
- **So**: 0D638C092E8B82FC452883F95F355B8E
- **Algoritam**: PBKDF2
- **Broj iteracija**: 1066

Pored tih informacija, za dešifrovanje baza podataka i dalje vam je potrebno:<sup>[[2]](#references)</sup>

- **Šifrovani DPAPI ključ**: Možete ga pronaći u registru, u okviru `NTUSER.DAT\Software\Dropbox\ks\client` (izvezite ove podatke kao binarne)
- Košnice registra **`SYSTEM`** i **`SECURITY`**
- **Glavni DPAPI ključevi**: Mogu se pronaći u `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- **Korisničko ime** i **lozinka** Windows korisnika

Zatim možete koristiti alat [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive - Dropbox: Zatim možete koristiti alat DataProtectionDecryptor](<../../../images/image (443).png>)

Ako sve prođe kako se očekuje, alat će prikazati **primarni ključ** koji treba da **iskoristite za oporavak originalnog ključa**. Da biste oporavili originalni ključ, samo upotrebite ovaj [recept za CyberChef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) tako što ćete primarni ključ uneti kao „lozinku“ u recept.

Добијени хексадецимални број је коначни кључ који се користи за шифровање база података, које се могу дешифровати помоћу:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

База података **`config.dbx`** садржи:

- **Е-пошта**: е-адреса корисника
- **usernamedisplayname**: Име корисника
- **dropbox_path**: Путања до фасцикле Dropbox-а
- **Host_id: Hash** који се користи за аутентификацију у облаку. Може се опозвати само преко веба.
- **Root_ns**: Идентификатор корисника

База података **`filecache.db`** садржи информације о свим датотекама и фасциклама синхронизованим са Dropbox-ом. Табела `File_journal` садржи најкорисније информације:<sup>[[5]](#references)</sup>

- **Server_path**: Путања до датотеке на серверу (испред ове путање налази се `host_id` клијента).
- **local_sjid**: Верзија датотеке
- **local_mtime**: Датум измене
- **local_ctime**: Датум креирања

Остале табеле у овој бази података садрже још занимљивих информација:

- **block_cache**: Хешеви свих датотека и фасцикли у Dropbox-у
- **block_ref**: Повезује хеш ID из табеле `block_cache` са ID-ом датотеке у табели `file_journal`
- **mount_table**: Дељене фасцикле у Dropbox-у
- **deleted_fields**: Обрисане датотеке у Dropbox-у
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Критичка анализа безбедности софтвера Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Освежите знање о дешифровању Dropbox DBX-а](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Форензичка анализа складиштења у облаку (Дарен Квик, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [NIST CFReDS случај цурења података: одговори о цурењу](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Форензичка анализа Dropbox-а](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Артефакти коришћења Google диска у оперативном систему Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
