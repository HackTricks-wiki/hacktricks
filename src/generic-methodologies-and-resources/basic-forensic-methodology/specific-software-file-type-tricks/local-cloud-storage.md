# <span class="translation-source-anchor" id="local-cloud-storage"></span>Hifadhi ya Wingu ya Ndani

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Viigaji vya hifadhi ya ndani na funguo za akaunti

Kiigaji cha Blob kinachooana na Azure kinachoendeshwa kwenye kontena kinaweza kufikiwa kutoka kwa seva pangishi au mtandao wa daraja hata kama huduma ya hifadhi haijawekwa wazi kwa mtandao wa nje. Kagua usanidi wa ndani unaoweza kusomwa na metadata ya faili za chelezo ili kupata jina la akaunti na ufunguo, bila kuchapisha ufunguo wakati wa kuorodhesha kwa kawaida. [Azurite inasaidia funguo maalum za akaunti za ndani](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [Uidhinishaji wa Shared Key](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) unaweza kutoa ufikiaji mpana wa data ya akaunti inayolingana. Faili ya ufunguo pekee haithibitishi uwezekano wa kupandisha ruhusa: thibitisha kuwa endpoint inafikika, akaunti na ufunguo vinakubaliwa, na kuwa blob husika ina kitambulisho kinachoweza kutumika kwa utambulisho wenye ruhusa za juu zaidi. Ikiwa ina ufunguo binafsi wa SSH, ufunguo wa umma unaolingana lazima pia uwe umeidhinishwa kwa utambulisho huo na ufikiaji wa SSH uruhusiwe. Linda na ubadilishe ufunguo mara tu kufichuka kwake kunapothibitishwa.

## OneDrive

Katika Windows, unaweza kupata folda ya OneDrive katika `\Users\<username>\AppData\Local\Microsoft\OneDrive`. Na ndani ya `logs\Personal` inawezekana kupata faili ya `SyncDiagnostics.log` ambayo ina data ya kuvutia kuhusu faili zilizosawazishwa:<sup>[[3]](#references)</sup>

- Ukubwa kwa baiti
- Tarehe ya kuundwa
- Tarehe ya kurekebishwa
- Idadi ya faili kwenye wingu
- Idadi ya faili kwenye folda
- **CID**: Kitambulisho cha kipekee cha mtumiaji wa OneDrive
- Muda wa kutengeneza ripoti
- Ukubwa wa diski kuu ya mfumo wa uendeshaji

Baada ya kupata CID, inashauriwa **kutafuta faili zilizo na kitambulisho hiki**. Huenda ukaweza kupata faili zenye majina: _**\<CID>.ini**_ na _**\<CID>.dat**_ ambazo zinaweza kuwa na taarifa muhimu kama vile majina ya faili zilizosawazishwa na OneDrive.<sup>[[3]](#references)</sup>

## Google Drive

Kwa kiteja cha zamani cha Google Drive Backup and Sync kwenye Windows, tafuta mabaki yake katika `\Users\<username>\AppData\Local\Google\Drive\user_default`. Faili ya `sync_log.log` huhifadhi kumbukumbu za vipindi vya usawazishaji vya kiteja na matukio ya uundaji, urekebishaji na ufutaji wa faili.<sup>[[4]](#references)[[6]](#references)</sup>

Faili ya **`Cloud_graph\Cloud_graph.db`** ni hifadhidata ya sqlite.<sup>[[6]](#references)</sup> Ina jedwali la **`cloud_graph_entry`**. Katika jedwali hili unaweza kupata **jina** la **faili** **zilizosawazishwa**, muda wa kurekebishwa, ukubwa na checksum ya MD5 ya faili.

Jedwali la **`cloud_entry`** katika hifadhidata inayohusiana ya **`snapshot.db`** linaweza kuhifadhi rekodi zilizofutwa zenye majina ya faili, mihuri ya muda, ukubwa na checksum.<sup>[[4]](#references)</sup>

Data ya jedwali katika hifadhidata ya **`Sync_config.db`** ina anwani ya barua pepe ya akaunti, njia ya folda zilizoshirikiwa na toleo la Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox hutumia **hifadhidata za SQLite** kudhibiti faili.<sup>[[2]](#references)</sup> Katika hii\
Unaweza kupata hifadhidata katika folda:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Na hifadhidata kuu ni:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

Kiendelezi cha ".dbx" kinamaanisha kuwa **hifadhidata** **zimesimbwa kwa njia fiche**. Dropbox hutumia **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Ili kuelewa vyema usimbaji fiche unaotumiwa na Dropbox, unaweza kusoma [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Hata hivyo, taarifa kuu ni:<sup>[[1]](#references)</sup>

- **Entropia**: d114a55212655f74bd772e37e64aee9b
- **Chumvi**: 0D638C092E8B82FC452883F95F355B8E
- **Algoriti**: PBKDF2
- **Marudio**: 1066

Mbali na taarifa hiyo, ili kusimbua hifadhidata bado unahitaji:<sup>[[2]](#references)</sup>

- **Ufunguo wa DPAPI uliosimbwa kwa njia fiche**: Unaweza kuupata kwenye sajili ndani ya `NTUSER.DAT\Software\Dropbox\ks\client` (hamisha data hii kama jozi)
- Hive za **`SYSTEM`** na **`SECURITY`**
- **Vifunguo vikuu vya DPAPI**: Vinavyoweza kupatikana katika `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- **Jina la mtumiaji** na **nenosiri** la mtumiaji wa Windows

Kisha unaweza kutumia zana ya [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive - Dropbox: Kisha unaweza kutumia zana ya DataProtectionDecryptor](<../../../images/image (443).png>)

Ikiwa kila kitu kitaenda kama ilivyotarajiwa, zana itaonyesha **ufunguo msingi** unaohitaji **kutumia kurejesha ule wa awali**. Ili kurejesha ule wa awali, tumia tu [kichocheo cha cyber_chef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) ukiweka ufunguo msingi kama "kauli ya siri" ndani ya kichocheo.

Heksadesimali inayotokana ndiyo ufunguo wa mwisho unaotumika kusimba hifadhidata, ambazo zinaweza kusimbuliwa kwa kutumia:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

Hifadhidata ya **`config.dbx`** ina:

- **Barua pepe**: Barua pepe ya mtumiaji
- **usernamedisplayname**: Jina la mtumiaji
- **dropbox_path**: Njia ya folda ya Dropbox ilipo
- **Host_id: Hash** inayotumika kuthibitisha utambulisho kwenye wingu. Hii inaweza kubatilishwa kupitia wavuti pekee.
- **Root_ns**: Kitambulisho cha mtumiaji

Hifadhidata ya **`filecache.db`** ina maelezo kuhusu faili na folda zote zilizosawazishwa na Dropbox. Jedwali la `File_journal` ndilo lenye maelezo muhimu zaidi:<sup>[[5]](#references)</sup>

- **Server_path**: Njia ya faili ilipo ndani ya seva (njia hii hutanguliwa na `host_id` ya mteja).
- **local_sjid**: Toleo la faili
- **local_mtime**: Tarehe ya kurekebishwa
- **local_ctime**: Tarehe ya kuundwa

Majedwali mengine ndani ya hifadhidata hii yana maelezo mengine ya kuvutia zaidi:

- **block_cache**: Hashi za faili na folda zote za Dropbox
- **block_ref**: Huunganisha kitambulisho cha hashi cha jedwali la `block_cache` na kitambulisho cha faili katika jedwali la `file_journal`
- **mount_table**: Folda za Dropbox zilizoshirikiwa
- **deleted_fields**: Faili za Dropbox zilizofutwa
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Uchambuzi wa kina wa usalama wa programu ya Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Kuimarisha uelewa kuhusu usimbuaji wa DBX za Dropbox](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Uchunguzi wa kitaalamu wa hifadhi ya wingu (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Kesi ya NIST CFReDS ya uvujaji wa data: Majibu kuhusu uvujaji](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Uchunguzi wa kitaalamu wa Dropbox](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Mabaki ya matumizi ya Google Drive katika Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
