# <span class="translation-source-anchor" id="macos-keychain"></span>macOS Anahtar Zinciri

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Başlıca Anahtar Zincirleri

- **Kullanıcı Anahtar Zinciri** (`~/Library/Keychains/login.keychain-db`), uygulama parolaları, internet parolaları, kullanıcı tarafından oluşturulan sertifikalar, ağ parolaları ve kullanıcı tarafından oluşturulan genel/özel anahtarlar gibi **kullanıcıya özel kimlik bilgilerini** depolamak için kullanılır.
- **Sistem Anahtar Zinciri** (`/Library/Keychains/System.keychain`), WiFi parolaları, sistem kök sertifikaları, sistem özel anahtarları ve sistem uygulaması parolaları gibi **sistem genelindeki kimlik bilgilerini** depolar.<sup>[[1]](#references)</sup>
  - `/System/Library/Keychains/*` içinde sertifikalar gibi başka bileşenler de bulunabilir.
- Kullanıcı başına **veri koruma anahtar zinciri** , Anahtar Zinciri Erişimi'nde **Yerel Öğeler** veya **iCloud** olarak görünür. `login.keychain-db`'den ayrıdır ve yalnızca yerel olan öğelerin yanı sıra eşzamanlanabilir öğeleri de içerir; `security` öncelikle dosya tabanlı bir anahtar zinciri aracıdır; bu nedenle `dump-keychain` çıktısının kısa olması, burada kimlik bilgileri bulunmadığı anlamına gelmez.<sup>[[5]](#references)</sup>
- **iOS** 'te `/private/var/Keychains/` konumunda yalnızca bir **Anahtar Zinciri** bulunur. Bu klasörde ayrıca `TrustStore`, sertifika yetkilileri (`caissuercache`) ve OSCP girdileri (`ocspache`) için veritabanları da bulunur.
  - Uygulamalar, anahtar zincirinde uygulama tanımlayıcılarına göre yalnızca kendilerine ait özel alanla sınırlandırılır.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Parola Anahtar Zinciri Erişimi

Kopyalanmış **dosya tabanlı** bir anahtar zinciri düz metin değildir. Korunan öğelerinin çevrimdışı şifresini çözmek için anahtar zinciri parolası veya eşdeğer anahtar malzemesi gerekir; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) bu biçimi hedefler.<sup>[[1]](#references)</sup> Bu, kilidi açılmış bir kullanıcı oturumunda canlı okuma işleminden farklıdır; burada öğe erişim denetimleri, oturum açma parolasını yeniden istemeden okumaya izin verebilir veya parola istemi gösterebilir. Veri koruma anahtar zincirinin koruma ve erişim grubu modeli farklıdır.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Anahtar Zinciri Girdilerinin Korunması

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>Dosya tabanlı anahtar zinciri ACL'leri

Aşağıdaki `SecAccess` ACL ve bölüm listesi kuralları **dosya tabanlı** anahtar zincirlerini açıklar. Veri koruma anahtarı zinciri öğeleri bunun yerine kod imzalama erişim gruplarını ve isteğe bağlı `SecAccessControl` koşullarını kullanır; dosya tabanlı bir ACL dökümünden bunların erişilebilirliği hakkında çıkarım yapmayın.<sup>[[5]](#references)</sup>

Dosya tabanlı bir anahtar zincirindeki her girdi, anahtar zinciri girdisinde kimin hangi işlemleri gerçekleştirebileceğini belirleyen **Erişim Denetimi Listeleri (ACL'ler)** tarafından yönetilir. Bu işlemler şunları içerir:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Yetki sahibinin gizli bilginin düz metnini almasına izin verir.
- **`kSecACLAuthorizationExportWrapped`**: Yetki sahibinin, gizli bilginin sağlanan başka bir parolayla şifrelenmiş hâlini almasına izin verir.
- **`kSecACLAuthorizationAny`**: Yetki sahibinin herhangi bir işlemi gerçekleştirmesine izin verir.

ACL'lere ayrıca, bu işlemleri istem gösterilmeden gerçekleştirebilecek **güvenilir uygulamaların listesi** eşlik eder. Bu liste şu değerlerden biri olabilir:<sup>[[1]](#references)</sup>

- **N`il`** (yetkilendirme gerekmez, **herkes güvenilirdir**)
- **Boş** bir liste (**hiç kimse** güvenilir değildir)
- Belirli **uygulamaların** **listesi** .

Ayrıca giriş, **teamid, apple** ve **cdhash** değerlerini belirlemek için kullanılan **`kSecACLAuthorizationPartitionID`** anahtarını içerebilir.<sup>[[1]](#references)[[2]](#references)</sup>

- **teamid** belirtilmişse, uygulamanın **aynı teamid** değerine sahip olması, **giriş değerine** **bir** **istem** olmadan erişebilmesi için gerekir.
- **apple** belirtilmişse, uygulamanın **Apple** tarafından **imzalanmış** olması gerekir.
- **cdhash** belirtilmişse, **uygulamanın** belirtilen **cdhash** değerine sahip olması gerekir.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Dosya tabanlı bir anahtarlık girdisi oluşturma

**`Keychain Access.app`** kullanılarak **yeni** bir **girdi** oluşturulduğunda şu kurallar geçerlidir:<sup>[[1]](#references)</sup>

- Tüm uygulamalar şifreleme yapabilir.
- **Hiçbir uygulama** , kullanıcıdan onay almadan dışa aktarma/şifre çözme işlemi yapamaz.
- Tüm uygulamalar bütünlük denetimini görebilir.
- Hiçbir uygulama ACL'leri değiştiremez.
- **partitionID** , **`apple`** olarak ayarlanır.

**Bir uygulama anahtarlıkta bir girdi oluşturduğunda** kurallar biraz farklıdır:<sup>[[1]](#references)</sup>

- Tüm uygulamalar şifreleme yapabilir.
- Yalnızca **girdiyi oluşturan uygulama** (veya açıkça eklenen diğer uygulamalar) kullanıcıdan onay almadan dışa aktarma/şifre çözme işlemi yapabilir.
- Tüm uygulamalar bütünlük denetimini görebilir.
- Hiçbir uygulama ACL'leri değiştiremez.
- **partitionID** , **`teamid:[teamID here]`** olarak ayarlanır.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Anahtarlığa erişim

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S`, öğenin bölüm listesini ayarlar; `-k` ise bu değişikliği yapmak için gereken mevcut Anahtarlık parolasını sağlar. Parola alan seçenek kullanımdan kaldırılmıştır.<sup>[[4]](#references)</sup> Başarılı bir güncelleme, daha sonraki bir okuma işleminin sessizce gerçekleşeceğini kanıtlamaz: gözlemlenen, devre dışı bir prototip, öğeyi `Security.framework` aracılığıyla sorguladığında yine de bir onay istemi gösterdi. Eşleşen bir bölüm kimliği, yukarıda açıklanan ACL ve güvenilir uygulama denetimlerinin yalnızca bir parçasıdır; bu nedenle gerçek okuma yolunu doğrulayın.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API'ler

> [!TIP]
> **istem oluşturmayacak** sırların **anahtarlıkta listelenmesi ve dökümünün alınması** [**LockSmith**](https://github.com/its-a-feature/LockSmith) aracıyla yapılabilir.
>
> Diğer API uç noktaları [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html) kaynak kodunda bulunabilir.

Her bir anahtar zinciri girdisi hakkında **bilgi** almak ve bunları listelemek için **Güvenlik Çerçevesi** 'ni kullanabilir veya Apple'ın açık kaynaklı komut satırı aracına da göz atabilirsiniz: [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Bazı API örnekleri:<sup>[[1]](#references)</sup>

- **`SecItemCopyMatching`** API'si her girdi hakkında bilgi sağlar ve bu API'yi kullanırken ayarlayabileceğiniz bazı öznitelikler vardır:
  - **`kSecReturnData`**: True ise verilerin şifresini çözmeye çalışır (olası açılır pencereleri önlemek için false olarak ayarlayın)
  - **`kSecReturnRef`**: Bir anahtar, sertifika veya kimlik için nesne başvurusu alır; parola öğeleri bu nesne gösterimine sahip değildir. Daha sonra hedefli bir sorguda parolayı belirlemek için `kSecReturnPersistentRef` kullanın.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Girdiler hakkındaki meta verileri alır
  - **`kSecMatchLimit`**: Döndürülecek sonuç sayısı
  - **`kSecClass`**: Anahtar zinciri girdisinin türü

Her girdinin **ACL'lerini** alın:<sup>[[1]](#references)</sup>

- **`SecAccessCopyACLList`** API'siyle **anahtar zinciri öğesinin ACL'sini** alabilirsiniz. Bu API, her girdisi şunları içeren bir ACL listesi döndürür (örneğin `kSecACLAuthorizationExportClear` ve daha önce bahsedilen diğerleri):<sup>[[1]](#references)[[2]](#references)</sup>
  - Açıklama
  - **Güvenilir Uygulama Listesi**. Bu şunlardan biri olabilir:
    - Bir uygulama: /Applications/Slack.app
    - Bir ikili dosya: /usr/libexec/airportd
    - Bir grup: group://AirPort

Verileri dışa aktarın:<sup>[[1]](#references)</sup>

- **`SecKeychainItemCopyContent`** API'si düz metni alır
- **`SecItemExport`** API'si anahtarları ve sertifikaları dışa aktarır; ancak içeriği şifrelenmiş olarak dışa aktarmak için parola ayarlamak gerekebilir

Bunlar, **bir sırrı istem göstermeden dışa aktarabilmek** için gereken **koşullardır** :<sup>[[1]](#references)</sup>

- Listede **1 veya daha fazla güvenilir** uygulama varsa:
  - Uygun **yetkilere** sahip olmak gerekir (**`Nil`** veya gizli bilgilere erişim yetkilendirmesindeki izin verilen uygulamalar listesinin **parçası** olmak)
  - Kod imzasının **PartitionID** ile eşleşmesi gerekir
  - Kod imzasının **güvenilir uygulamalardan** biriyle eşleşmesi (veya doğru KeychainAccessGroup'un üyesi olması) gerekir
- **Tüm uygulamalar güvenilirse**:
  - Uygun **yetkilendirmeler** gerekir
  - Kod imzasının **PartitionID** ile eşleşmesi gerekir
    - **PartitionID yoksa** buna gerek yoktur

> [!CAUTION]
> Dolayısıyla, **listelenen 1 uygulama** varsa, **bu uygulamaya kod enjekte etmeniz** gerekir.
>
> **apple** , **partitionID** içinde belirtilmişse **`osascript`** ile erişebilirsiniz; böylece partitionID'sinde apple bulunan tüm uygulamalara güvenilir. Bunun için **`Python`** da kullanılabilir.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>İki ek öznitelik

- **Invisible**: Bu, girdiyi Keychain uygulamasının **kullanıcı arayüzünden** **gizlemek** için kullanılan bir boole bayrağıdır<sup>[[1]](#references)</sup>
- **General**: **Üst verileri** depolamak içindir (yani ŞİFRELENMEZ)<sup>[[1]](#references)</sup>
  - Microsoft, hassas uç noktalara erişmek için kullanılan tüm yenileme belirteçlerini düz metin olarak depoluyordu.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Veri korumalı anahtar zinciri: öğeleri listeleyin, ardından bir öğeyi sorgulayın

`SecItemCopyMatching` işlevini, hedef kullanıcının oturum bağlamında çalışan **imzalı bir uygulamadan** `kSecUseDataProtectionKeychain: true` ile çağırın; `security dump-keychain` komutunun veya varsayılan bir SecItem sorgusunun bu depoyu taradığını varsaymayın. Çağıran yalnızca yetkilendirilmiş erişim gruplarını görebilir.<sup>[[5]](#references)</sup>

Test kodu başka bir işlem içinde çalışıyorsa, veri korumalı anahtar zincirine erişimi ana makine yürütülebilir dosyasının yetkilerine bağlıdır. Gerçek imzalı yetkileri `codesign -d --entitlements - /path/to/Target.app` ile inceleyin ve ilgili kontroller için [macOS kod imzalama yetkileri](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) sayfasına bakın.<sup>[[7]](#references)</sup>

Önce bir öğe sınıfı için yalnızca **öznitelikleri** isteyin. `kSecAttrSynchronizableAny`, hem yerel hem de iCloud ile eşzamanlanabilir eşleşmeleri içerir; bu seçeneği belirtmemek eşzamanlanabilir öğeleri hariç tutar.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip`, korumalı eşleşmeleri atlama pahasına, geniş kapsamlı listeleme sırasında kimlik doğrulama arayüzünün açılmasını önler.<sup>[[9]](#references)</sup> Gerekirse `kSecClassInternetPassword` ile tekrarlayın.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

İzin verilen bir gizli veri okuması için seçilen öğeye yönelik **yeni** ve dar kapsamlı bir sorgu oluşturun (örneğin sınıf, hizmet ve hesap); `kSecReturnData: true` ve `kSecMatchLimit: kSecMatchLimitOne` değerlerini ayarlayın ve öğeye özel kimlik doğrulaması ya da hata bekleyin. Parola öğeleri için `kSecReturnData` ile `kSecMatchLimitAll` değerlerini **birlikte kullanmayın** .<sup>[[10]](#references)</sup> `errSecItemNotFound` sonucu, kimlik bilgisinin bulunmamasından ziyade yanlış depodan, eşzamanlama filtresinden, veya eksik erişim grubu yetkisinden de kaynaklanabilir.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [#OBTS v5.0: "macOS Anahtar Zincirini Kilitle Açmak" - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple Geliştirici — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - MacSync macOS hırsız yazılımının yeni sürümü kripto meraklılarını ve geliştiricileri hedefliyor](https://securelist.com/macsync-new-version/121383/)
- [4] [Apple security(1) kılavuz sayfası yansısı](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Mac anahtar zinciri API’leri ve uygulamaları hakkında](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple Geliştirici Forumları — SecItem: Temel bilgiler](https://developer.apple.com/forums/thread/724023)
- [7] [Apple Geliştirici Forumları — SecItem: Tuzaklar ve en iyi uygulamalar](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Geliştirici — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Geliştirici — Anahtar zinciri öğelerine Face ID veya Touch ID ile erişme](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Geliştirici — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
