# <span class="translation-source-anchor" id="local-cloud-storage"></span>Локальне хмарне сховище

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Емулятори локального сховища й ключі облікових записів

Емулятор Blob-сховища, сумісний з Azure і запущений у контейнері, може бути доступним із хоста або мостової мережі, навіть якщо служба сховища не відкрита для зовнішнього доступу. Перевірте доступні для читання локальні файли конфігурації та метадані файлів резервних копій на наявність імені облікового запису й ключа, не виводячи ключ під час звичайного переліку. [Azurite підтримує користувацькі локальні ключі облікових записів](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [Авторизація за спільним ключем](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) може надати широкий доступ до даних відповідного облікового запису. Сам по собі файл ключа не свідчить про підвищення привілеїв: переконайтеся, що кінцева точка доступна, облікові дані приймаються, а конкретний blob справді містить придатні облікові дані для ідентичності з вищими привілеями. Якщо у файлі міститься приватний ключ SSH, відповідний відкритий ключ також має бути авторизований для цієї ідентичності, а доступ SSH має бути дозволений. Після підтвердження витоку захистіть ключ і замініть його.

## OneDrive

У Windows папку OneDrive можна знайти в `\Users\<username>\AppData\Local\Microsoft\OneDrive`. А в `logs\Personal` можна знайти файл `SyncDiagnostics.log`, що містить цікаві дані про синхронізовані файли:<sup>[[3]](#references)</sup>

- Розмір у байтах
- Дата створення
- Дата зміни
- Кількість файлів у хмарі
- Кількість файлів у папці
- **CID**: унікальний ідентифікатор користувача OneDrive
- Час створення звіту
- Розмір жорсткого диска ОС

Знайшовши CID, рекомендується **пошукати файли, що містять цей ідентифікатор**. Можливо, вдасться знайти файли з назвами: _**\<CID>.ini**_ і _**\<CID>.dat**_ , які можуть містити цікаву інформацію, наприклад назви файлів синхронізованих із OneDrive.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="google-drive"></span>Google Диск

Для застарілого клієнта Google Drive Backup and Sync у Windows знайдіть його артефакти в `\Users\<username>\AppData\Local\Google\Drive\user_default`. Файл `sync_log.log` містить записи про сеанси синхронізації клієнта та події створення, зміни й видалення файлів.<sup>[[4]](#references)[[6]](#references)</sup>

Файл **`Cloud_graph\Cloud_graph.db`** — це база даних SQLite.<sup>[[6]](#references)</sup> У ній міститься таблиця **`cloud_graph_entry`**. У цій таблиці можна знайти **назви** **синхронізованих** **файлів**, час зміни, розмір і контрольну суму MD5 файлів.

Пов’язана база даних **`snapshot.db`** у таблиці **`cloud_entry`** може зберігати видалені записи з іменами файлів, часовими мітками, розмірами й контрольними сумами.<sup>[[4]](#references)</sup>

Таблиця бази даних **`Sync_config.db`** містить адресу електронної пошти облікового запису, шляхи до спільних папок і версію Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox використовує **бази даних SQLite** для керування файлами.<sup>[[2]](#references)</sup> У цій\
Ви можете знайти бази даних у папках:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

А основні бази даних:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

Розширення «.dbx» означає, що **бази даних** **зашифровані**. Dropbox використовує **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Щоб краще зрозуміти шифрування, яке використовує Dropbox, прочитайте [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Однак основна інформація така:<sup>[[1]](#references)</sup>

- **Ентропія**: d114a55212655f74bd772e37e64aee9b
- **Сіль**: 0D638C092E8B82FC452883F95F355B8E
- **Алгоритм**: PBKDF2
- **Кількість ітерацій**: 1066

Окрім цієї інформації, для розшифрування баз даних вам також потрібні:<sup>[[2]](#references)</sup>

- **Зашифрований ключ DPAPI**: його можна знайти в реєстрі за адресою `NTUSER.DAT\Software\Dropbox\ks\client` (експортуйте ці дані у двійковому форматі)
- Вулики **`SYSTEM`** і **`SECURITY`**
- **Головні ключі DPAPI**: їх можна знайти в `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- **Ім’я користувача** та **пароль** користувача Windows

Тоді можна скористатися інструментом [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive — Dropbox: тоді можна скористатися інструментом DataProtectionDecryptor](<../../../images/image (443).png>)

Якщо все пройде успішно, інструмент покаже **первинний ключ** , який потрібно **використати для відновлення вихідного ключа**. Щоб відновити вихідний ключ, скористайтеся цим рецептом [cyber_chef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) ввівши первинний ключ як «парольну фразу» в рецепті.

Отриманий шістнадцятковий код — це кінцевий ключ, який використовується для шифрування баз даних, які можна розшифрувати за допомогою:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

База даних **`config.dbx`** містить:

- **Email**: електронна адреса користувача
- **usernamedisplayname**: ім’я користувача
- **dropbox_path**: шлях до папки Dropbox
- **Host_id: Hash** : хеш, який використовується для автентифікації в хмарі. Його можна відкликати лише через вебінтерфейс.
- **Root_ns**: ідентифікатор користувача

База даних **`filecache.db`** містить інформацію про всі файли й папки, синхронізовані з Dropbox. Таблиця `File_journal` містить найбільш корисну інформацію:<sup>[[5]](#references)</sup>

- **Server_path**: шлях до файлу на сервері (перед шляхом указано `host_id` клієнта).
- **local_sjid**: версія файлу
- **local_mtime**: дата зміни
- **local_ctime**: дата створення

Інші таблиці в цій базі даних містять цікавішу інформацію:

- **block_cache**: хеші всіх файлів і папок Dropbox
- **block_ref**: пов’язує ідентифікатор хешу з таблиці `block_cache` з ідентифікатором файлу в таблиці `file_journal`
- **mount_table**: спільні папки Dropbox
- **deleted_fields**: видалені файли Dropbox
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Критичний аналіз безпеки програмного забезпечення Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Оновлення знань про розшифрування Dropbox DBX](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Криміналістичний аналіз хмарного сховища (Даррен Квік, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Справа NIST CFReDS про витік даних: відповіді щодо витоку](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Криміналістичний аналіз Dropbox](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Артефакти використання Google Диска у Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
