# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Kerberos Çift Atlama Sorunu

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>Giriş

Kerberos kimlik doğrulamasının **iki** **atlama** boyunca kullanılmasıyla ortaya çıkan “Çift Atlama” sorunu; örneğin **PowerShell**/**WinRM** kullanırken görülür.

**Kimlik doğrulama** **Kerberos** aracılığıyla gerçekleştiğinde, **kimlik bilgileri** **bellekte** **önbelleğe alınmaz** . Bu nedenle, mimikatz'ı çalıştırırsanız, kullanıcı işlem çalıştırıyor olsa bile makinede kullanıcıya ait **kimlik bilgilerini bulamazsınız** .

Bunun nedeni, Kerberos ile bağlantı kurarken şu adımların izlenmesidir:<sup>[[1]](#references)</sup>

1. User1 kimlik bilgilerini sağlar ve **etki alanı denetleyicisi** , User1'e bir Kerberos **TGT** döndürür.
2. User1, Server1'e **bağlanmak** için **TGT** 'yi kullanarak bir **hizmet bileti** ister.
3. User1, **Server1** 'e **bağlanır** ve **hizmet biletini** sağlar.
4. **Server1** 'de User1'in **kimlik bilgileri** veya User1'in **TGT** 'si önbelleğe alınmış **değildir** . Bu nedenle, Server1'deki User1 ikinci bir sunucuda oturum açmaya çalıştığında **kimlik doğrulaması yapamaz**.

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Kısıtlanmamış Yetkilendirme

Bilgisayarda **kısıtlamasız temsilci ataması** etkinse bu durum yaşanmaz; çünkü **Sunucu** , kendisine erişen her kullanıcının **TGT** 'sini **alır** . Ayrıca, kısıtlamasız temsilci ataması kullanılıyorsa, bu yolla **Etki Alanı Denetleyicisini ele geçirebilirsiniz** .\
[**Kısıtlamasız temsilci ataması sayfasında daha fazla bilgi**](unconstrained-delegation.md).

### CredSSP

Bu sorunu çözmenin bir başka, [**belirgin biçimde güvensiz**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7) yolu da **Credential Security Support Provider**'dır. Microsoft'un açıklaması:

> CredSSP kimlik doğrulaması, kullanıcının kimlik bilgilerini yerel bilgisayardan uzak bilgisayara devreder. Bu uygulama, uzak işlemin güvenlik riskini artırır. Uzak bilgisayarın güvenliği ihlal edilirse, kimlik bilgileri ona aktarıldığında bu bilgiler ağ oturumunu denetlemek için kullanılabilir.

Güvenlik kaygıları nedeniyle, üretim sistemlerinde, hassas ağlarda ve benzer ortamlarda **CredSSP** 'nin devre dışı bırakılması önemle tavsiye edilir. **CredSSP** 'nin etkin olup olmadığını belirlemek için `Get-WSManCredSSP` komutu çalıştırılabilir. Bu komut, **CredSSP durumunun denetlenmesini** sağlar ve **WinRM** etkin olduğu sürece uzaktan da çalıştırılabilir.

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>Uzak Kimlik Bilgisi Koruması (RCG)

**Uzak Kimlik Bilgisi Koruması** , RDP oturumunun sonraki atlamada yeni Kerberos hizmet biletleri istemesine olanak tanırken kullanıcının TGT'sini kaynak iş istasyonunda tutar. **Bilgisayar Yapılandırması > Yönetim Şablonları > Sistem > Kimlik Bilgisi Temsilcisi > Kimlik bilgilerinin uzak sunuculara temsilci olarak verilmesini kısıtla** ayarını etkinleştirin ve **Uzak Kimlik Bilgisi Koruması'nı zorunlu kıl** seçeneğini belirleyin, ardından CredSSP'ye geri dönmek yerine `mstsc.exe /remoteGuard /v:server1` ile bağlanın.

Microsoft, Windows 11 22H2 ve sonraki sürümlerde çok atlamalı erişim için RCG'yi **Nisan 2024 toplu güncelleştirmelerine** (KB5036896/KB5036899/KB5036894) kadar bozmuştu. İstemciye ve aracı sunucuya yamayı yükleyin; yoksa ikinci atlama yine başarısız olur.<sup>[[5]](#references)</sup> Hızlı düzeltme denetimi:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

Bu derlemeler yüklendiğinde RDP atlaması, ilk sunucuda yeniden kullanılabilir sırları açığa çıkarmadan aşağı akıştaki Kerberos sorgulamalarını karşılayabilir.

## <span class="translation-source-anchor" id="workarounds"></span>Geçici çözümler

### <span class="translation-source-anchor" id="invoke-command"></span>Komutu Çağır

Çift atlama sorununu gidermek için iç içe bir `Invoke-Command` kullanan bir yöntem sunulmuştur. Bu yöntem sorunu doğrudan çözmez, ancak özel yapılandırmalar gerektirmeyen bir geçici çözüm sunar. Bu yaklaşım, ilk saldırı makinesinden yürütülen bir PowerShell komutu veya ilk sunucuyla önceden oluşturulmuş bir PS-Session aracılığıyla ikincil sunucuda (`hostname`) komutunun çalıştırılmasını sağlar. Şu şekilde yapılır:<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

Alternatif olarak, ilk sunucuyla bir PS-Session kurup görevleri merkezileştirmek için `$cred` kullanarak `Invoke-Command` çalıştırılması önerilir.

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>PSSession Yapılandırmasını Kaydetme

Çift atlama sorununu aşmanın bir çözümü, `Register-PSSessionConfiguration` komutunu `Enter-PSSession` ile birlikte kullanmayı içerir. Bu yöntem, `evil-winrm`'den farklı bir yaklaşım gerektirir ve çift atlama sınırlamasından etkilenmeyen bir oturum sağlar.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>Bağlantı Noktası Yönlendirme

Aracı hedefteki yerel yöneticiler için bağlantı noktası yönlendirme, isteklerin son sunucuya gönderilmesini sağlar. `netsh` kullanılarak bağlantı noktası yönlendirme kuralının yanı sıra yönlendirilen bağlantı noktasına izin veren bir Windows Güvenlik Duvarı kuralı eklenebilir.<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

WinRM isteklerini yönlendirmek için `winrs.exe` kullanılabilir; PowerShell izlemesi endişe kaynağıysa bu, tespit edilmesi daha zor bir seçenek olabilir.<sup>[[2]](#references)</sup> Aşağıdaki komut kullanımını gösterir:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

İlk sunucuya OpenSSH yüklemek, özellikle atlama kutusu senaryolarında kullanışlı olan çift atlama sorununa yönelik bir geçici çözüm sağlar. Bu yöntem, OpenSSH for Windows'ın komut satırı üzerinden yüklenmesini ve kurulumunu gerektirir. Parola Kimlik Doğrulaması için yapılandırıldığında, aracı sunucunun kullanıcı adına bir TGT almasını sağlar.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>OpenSSH Yükleme Adımları

1. En son OpenSSH sürümünün zip dosyasını indirin ve hedef sunucuya taşıyın.
2. Dosyaları çıkarın ve `Install-sshd.ps1` betiğini çalıştırın.
3. 22 numaralı bağlantı noktasını açmak için bir güvenlik duvarı kuralı ekleyin ve SSH hizmetlerinin çalıştığını doğrulayın.

`Connection reset` hatalarını çözmek için OpenSSH dizininde herkese okuma ve yürütme erişimi vermek üzere izinlerin güncellenmesi gerekebilir.

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon (Gelişmiş)

**LSA Whisperer** (2024), yeni bir oturum oluşturmak için `LogonUser` kullanmak yerine mevcut bir *ağ oturum açma* oturumuna bilinen bir NT karması ekleyebilmeniz için `msv1_0!CacheLogon` paket çağrısını kullanıma açar. Karmayı WinRM/PowerShell'in 1. atlamada zaten açtığı oturum açma oturumuna enjekte ederek bu ana bilgisayarın açık kimlik bilgilerini depolamadan veya ek 4624 olayları oluşturmadan 2. atlamada kimlik doğrulaması yapmasını sağlayabilirsiniz.<sup>[[6]](#references)</sup>

1. LSASS içinde kod yürütme elde edin (PPL'yi devre dışı bırakın/kötüye kullanın veya kontrol ettiğiniz bir laboratuvar VM'sinde çalıştırın).
2. Oturum açma oturumlarını listeleyin (ör. `lsa.exe sessions`) ve uzaktan bağlantı bağlamınıza karşılık gelen LUID'yi alın.
3. NT karmasını önceden hesaplayıp `CacheLogon`'a verin, işiniz bitince de temizleyin.

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

Önbelleğe karmayı ekledikten sonra 1. atlamadan `Invoke-Command`/`New-PSSession` komutunu yeniden çalıştırın: LSASS, ikinci atlamaya yönelik Kerberos/NTLM sorgularını karşılamak için enjekte edilen karmayı yeniden kullanarak çift atlama kısıtlamasını kolayca aşar. Bunun karşılığında daha yoğun telemetri (LSASS içinde kod yürütme) oluşur; bu nedenle bu yöntemi CredSSP/RCG'nin yasak olduğu, kısıtlamaların yoğun olduğu ortamlara saklayın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Kerberos Çift Atlamasını Anlama - Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Kerberos Çift Atlama Geçici Çözümleri](https://posts.slayerlabs.com/double-hop/)
- [3] [Çok atlamalı PowerShell uzaktan bağlantısı için başka bir çözüm](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [CredSSP kullanmadan PowerShell çok atlama sorununu çözme](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [9 Nisan 2024—KB5036896 (İS Derlemesi 17763.5696)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA Whisperer](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
