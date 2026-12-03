# <span class="translation-source-anchor" id="local-cloud-storage"></span>Yerel Bulut Depolama

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Yerel depolama öykünücüleri ve hesap anahtarları

Bir kapsayıcıda çalışan Azure uyumlu bir Blob öykünücüsüne, depolama hizmeti dışarıya açılmamış olsa bile ana makinesinden veya köprü ağından erişilebilir. Hesap adını ve anahtarını bulmak için okunabilir yerel yapılandırmaları ve yedekleme dosyası meta verilerini inceleyin; rutin listeleme sırasında anahtarı yazdırmayın. [Azurite özel yerel hesap anahtarlarını destekler](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite); [Paylaşılan Anahtar yetkilendirmesi](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access), eşleşen hesabın verilerine geniş kapsamlı erişim sağlayabilir. Tek başına bir anahtar dosyası yetki yükseltildiğini göstermez: uç noktaya erişilebildiğini, hesap ve anahtarın kabul edildiğini ve ilgili blob'un gerçekten daha yüksek ayrıcalıklı bir kimlik için kullanılabilir kimlik bilgisi içerdiğini doğrulayın. Dosya bir SSH özel anahtarı içeriyorsa, karşılık gelen açık anahtarın da söz konusu kimlik için yetkilendirilmiş ve SSH erişimine izin verilmiş olması gerekir. Anahtarın açığa çıktığı doğrulanırsa anahtarı koruyun ve yenileyin.

## OneDrive

Windows'ta OneDrive klasörünü `\Users\<username>\AppData\Local\Microsoft\OneDrive` içinde bulabilirsiniz. Ayrıca `logs\Personal` içinde eşitlenen dosyalarla ilgili bazı ilginç veriler içeren `SyncDiagnostics.log` dosyasını bulabilirsiniz:<sup>[[3]](#references)</sup>

- Bayt cinsinden boyut
- Oluşturulma tarihi
- Değiştirilme tarihi
- Buluttaki dosya sayısı
- Klasördeki dosya sayısı
- **CID**: OneDrive kullanıcısının benzersiz kimliği
- Rapor oluşturma zamanı
- İşletim sisteminin sabit disk boyutu

CID'yi bulduktan sonra, **bu kimliği içeren dosyaları aramanız** önerilir. OneDrive ile eşitlenen dosyaların adları gibi ilginç bilgiler içerebilecek _**\<CID>.ini**_ ve _**\<CID>.dat**_ adlı dosyalar bulabilirsiniz. OneDrive ile eşitlenen.<sup>[[3]](#references)</sup>

## Google Drive

Windows'taki eski Google Drive Backup and Sync istemcisi için dosya kalıntılarını `\Users\<username>\AppData\Local\Google\Drive\user_default` içinde bulun. `sync_log.log` dosyası; istemcinin eşitleme oturumlarını ve dosya oluşturma, değiştirme ve silme olaylarını kaydeder.<sup>[[4]](#references)[[6]](#references)</sup>

**`Cloud_graph\Cloud_graph.db`** dosyası bir SQLite veritabanıdır.<sup>[[6]](#references)</sup> İçinde **`cloud_graph_entry`** tablosu bulunur. Bu tabloda **eşitlenen** **dosyaların** **adını** , değiştirilme zamanını, boyutunu ve dosyaların MD5 sağlama toplamını bulabilirsiniz.

İlgili **`snapshot.db`** veritabanının **`cloud_entry`** tablosu; dosya adları, zaman damgaları, boyutlar ve sağlama toplamlarıyla birlikte silinmiş kayıtları tutabilir.<sup>[[4]](#references)</sup>

**`Sync_config.db`** veritabanının tablo verileri, hesabın e-posta adresini, paylaşılan klasörlerin yolunu ve Google Drive sürümünü içerir.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Dropbox, dosyaları yönetmek için **SQLite veritabanları** kullanır.<sup>[[2]](#references)</sup> Bunda\
veritabanlarını şu klasörlerde bulabilirsiniz:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Başlıca veritabanları şunlardır:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

“.dbx” uzantısı, **veritabanlarının** **şifrelendiği** anlamına gelir. Dropbox, **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)) kullanır.<sup>[[1]](#references)</sup>

Dropbox'ın kullandığı şifrelemeyi daha iyi anlamak için [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html) okuyabilirsiniz.<sup>[[1]](#references)[[2]](#references)</sup>

Ancak temel bilgiler şunlardır:<sup>[[1]](#references)</sup>

- **Entropi**: d114a55212655f74bd772e37e64aee9b
- **Tuz**: 0D638C092E8B82FC452883F95F355B8E
- **Algoritma**: PBKDF2
- **Yineleme sayısı**: 1066

Bu bilgilere ek olarak, veritabanlarının şifresini çözmek için şunlara da ihtiyacınız var:<sup>[[2]](#references)</sup>

- **Şifrelenmiş DPAPI anahtarı**: Bunu kayıt defterinde `NTUSER.DAT\Software\Dropbox\ks\client` içinde bulabilirsiniz (bu veriyi ikili dosya olarak dışa aktarın).
- **`SYSTEM`** ve **`SECURITY`** kovanları
- **DPAPI ana anahtarları**: Bunlar `\Users\<username>\AppData\Roaming\Microsoft\Protect` konumunda bulunabilir.
- Windows kullanıcısının **kullanıcı adı** ve **parolası**

Ardından [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:** aracını kullanabilirsiniz.

![Google Drive - Dropbox: Ardından DataProtectionDecryptor aracını kullanabilirsiniz](<../../../images/image (443).png>)

Her şey beklendiği gibi giderse araç, **orijinal anahtarı kurtarmak için kullanmanız** gereken **birincil anahtarı** belirtir. Orijinal anahtarı kurtarmak için bu [CyberChef tarifini](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) kullanın birincil anahtarı tarifin içindeki “parola” alanına girin.

Ortaya çıkan onaltılık değer, veritabanlarını şifrelemek için kullanılan son anahtardır; veritabanlarının şifresi şu şekilde çözülebilir:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

**`config.dbx`** veritabanı şunları içerir:

- **E-posta**: Kullanıcının e-posta adresi
- **usernamedisplayname**: Kullanıcının adı
- **dropbox_path**: Dropbox klasörünün bulunduğu yol
- **Host_id: Hash** : Bulutta kimlik doğrulamak için kullanılır. Bu yalnızca web üzerinden iptal edilebilir.
- **Root_ns**: Kullanıcı tanımlayıcısı

**`filecache.db`** veritabanı, Dropbox ile eşitlenen tüm dosya ve klasörler hakkında bilgi içerir. `File_journal` tablosu en yararlı bilgileri içerir:<sup>[[5]](#references)</sup>

- **Server_path**: Dosyanın sunucuda bulunduğu yol (bu yolun önünde istemcinin `host_id` değeri bulunur).
- **local_sjid**: Dosyanın sürümü
- **local_mtime**: Değiştirilme tarihi
- **local_ctime**: Oluşturulma tarihi

Bu veritabanındaki diğer tablolar daha ilgi çekici bilgiler içerir:

- **block_cache**: Dropbox'taki tüm dosya ve klasörlerin karması
- **block_ref**: `block_cache` tablosunun karma kimliğini `file_journal` tablosundaki dosya kimliğiyle ilişkilendirir
- **mount_table**: Dropbox'ta paylaşılan klasörler
- **deleted_fields**: Dropbox'tan silinen dosyalar
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Dropbox yazılım güvenliğinin eleştirel analizi (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Dropbox DBX şifre çözme bilginizi tazeleyin](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Bulut Depolama Adli İncelemesi (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [NIST CFReDS Veri Sızıntısı Vakası: Sızıntı Yanıtları](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Dropbox Adli İncelemesi](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Windows'ta Google Drive Kullanımının İzleri](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
