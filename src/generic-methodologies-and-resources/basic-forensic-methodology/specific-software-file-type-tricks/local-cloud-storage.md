# <span class="translation-source-anchor" id="local-cloud-storage"></span>Lokalna pamięć w chmurze

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Emulatory lokalnej pamięci i klucze kont

Emulator Blob zgodny z Azure, uruchomiony w kontenerze, może być osiągalny z hosta lub sieci mostkowej, nawet jeśli usługa pamięci nie jest udostępniona zewnętrznie. Sprawdź dostępne do odczytu lokalne pliki konfiguracyjne i metadane plików kopii zapasowych w poszukiwaniu nazwy konta i klucza, nie wyświetlając klucza podczas rutynowego przeglądania. [Azurite obsługuje niestandardowe lokalne klucze kont](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [Autoryzacja kluczem współdzielonym](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) może zapewnić szeroki dostęp do danych powiązanego konta. Sam plik klucza nie dowodzi eskalacji uprawnień: potwierdź, że punkt końcowy jest osiągalny, konto i klucz są akceptowane, a konkretny obiekt blob rzeczywiście zawiera użyteczne poświadczenie tożsamości o wyższych uprawnieniach. Jeśli zawiera prywatny klucz SSH, odpowiadający mu klucz publiczny musi być również autoryzowany dla tej tożsamości, a dostęp SSH musi być dozwolony. Po potwierdzeniu ujawnienia zabezpiecz klucz i zmień go.

## OneDrive

W systemie Windows folder OneDrive można znaleźć w `\Users\<username>\AppData\Local\Microsoft\OneDrive`. W folderze `logs\Personal` można znaleźć plik `SyncDiagnostics.log`, który zawiera interesujące dane dotyczące synchronizowanych plików:<sup>[[3]](#references)</sup>

- Rozmiar w bajtach
- Data utworzenia
- Data modyfikacji
- Liczba plików w chmurze
- Liczba plików w folderze
- **CID**: unikatowy identyfikator użytkownika OneDrive
- Czas wygenerowania raportu
- Pojemność dysku systemowego

Po znalezieniu identyfikatora CID zaleca się **wyszukać pliki zawierające ten identyfikator**. Możesz znaleźć pliki o nazwach: _**\<CID>.ini**_ i _**\<CID>.dat**_ , które mogą zawierać interesujące informacje, takie jak nazwy plików synchronizowanych z OneDrive.<sup>[[3]](#references)</sup>

## Google Drive

W przypadku starszego klienta Google Drive Backup and Sync w systemie Windows jego pliki znajdziesz w `\Users\<username>\AppData\Local\Google\Drive\user_default`. Plik `sync_log.log` rejestruje sesje synchronizacji klienta oraz zdarzenia tworzenia, modyfikowania i usuwania plików.<sup>[[4]](#references)[[6]](#references)</sup>

Plik **`Cloud_graph\Cloud_graph.db`** jest bazą danych SQLite.<sup>[[6]](#references)</sup> Zawiera tabelę **`cloud_graph_entry`**. W tej tabeli można znaleźć **nazwy** **synchronizowanych** **plików**, datę modyfikacji, rozmiar i sumę kontrolną MD5 plików.

Powiązana tabela **`cloud_entry`** w bazie danych **`snapshot.db`** może zachowywać usunięte rekordy z nazwami plików, znacznikami czasu, rozmiarami i sumami kontrolnymi.<sup>[[4]](#references)</sup>

Dane z tabeli bazy danych **`Sync_config.db`** zawierają adres e-mail konta, ścieżki folderów udostępnionych oraz wersję Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox używa **baz danych SQLite** do zarządzania plikami.<sup>[[2]](#references)</sup> W tym\
Bazy danych można znaleźć w folderach:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Główne bazy danych to:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

Rozszerzenie „.dbx” oznacza, że **bazy danych** są **szyfrowane**. Dropbox używa **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Aby lepiej zrozumieć szyfrowanie stosowane przez Dropbox, przeczytaj [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Najważniejsze informacje to jednak:<sup>[[1]](#references)</sup>

- **Entropia**: d114a55212655f74bd772e37e64aee9b
- **Sól**: 0D638C092E8B82FC452883F95F355B8E
- **Algorytm**: PBKDF2
- **Liczba iteracji**: 1066

Oprócz tych informacji do odszyfrowania baz danych potrzebne są jeszcze:<sup>[[2]](#references)</sup>

- **Zaszyfrowany klucz DPAPI**: można go znaleźć w rejestrze w `NTUSER.DAT\Software\Dropbox\ks\client` (wyeksportuj te dane w formacie binarnym)
- Hivy **`SYSTEM`** i **`SECURITY`**
- **Klucze główne DPAPI**: można je znaleźć w `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- **Nazwa użytkownika** i **hasło** użytkownika systemu Windows

Następnie możesz użyć narzędzia [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive - Dropbox: Następnie możesz użyć narzędzia DataProtectionDecryptor](<../../../images/image (443).png>)

Jeśli wszystko przebiegnie zgodnie z oczekiwaniami, narzędzie wskaże **klucz podstawowy** , którego **należy użyć do odzyskania oryginalnego klucza**. Aby odzyskać oryginalny klucz, użyj tego [przepisu CyberChef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) wprowadzając klucz podstawowy jako „hasło” w przepisie.

Wynikowy ciąg szesnastkowy jest ostatecznym kluczem używanym do szyfrowania baz danych, które można odszyfrować za pomocą:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

Baza danych **`config.dbx`** zawiera:

- **Email**: adres e-mail użytkownika
- **usernamedisplayname**: nazwa użytkownika
- **dropbox_path**: ścieżka do folderu Dropbox
- **Host_id: Hash** używany do uwierzytelniania w chmurze. Można go unieważnić wyłącznie przez witrynę internetową.
- **Root_ns**: identyfikator użytkownika

Baza danych **`filecache.db`** zawiera informacje o wszystkich plikach i folderach synchronizowanych z Dropboxem. Tabela `File_journal` zawiera najbardziej przydatne informacje:<sup>[[5]](#references)</sup>

- **Server_path**: ścieżka pliku na serwerze (jest poprzedzona identyfikatorem `host_id` klienta).
- **local_sjid**: wersja pliku
- **local_mtime**: data modyfikacji
- **local_ctime**: data utworzenia

Pozostałe tabele w tej bazie danych zawierają więcej interesujących informacji:

- **block_cache**: skróty wszystkich plików i folderów Dropboxa
- **block_ref**: łączy identyfikator skrótu z tabeli `block_cache` z identyfikatorem pliku w tabeli `file_journal`
- **mount_table**: udostępnione foldery Dropboxa
- **deleted_fields**: usunięte pliki Dropboxa
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Krytyczna analiza bezpieczeństwa oprogramowania Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Odświeżenie wiedzy na temat odszyfrowywania DBX Dropboxa](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Analiza kryminalistyczna pamięci masowej w chmurze (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Przypadek wycieku danych NIST CFReDS: odpowiedzi dotyczące wycieku](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Analiza kryminalistyczna Dropboxa](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Ślady korzystania z Google Drive w systemie Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
