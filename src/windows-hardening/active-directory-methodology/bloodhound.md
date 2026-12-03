# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound ve Diğer Active Directory Numaralandırma Araçları

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> NOT: Bu sayfa, Active Directory ilişkilerini **numaralandırmak** ve **görselleştirmek** için en kullanışlı araçlardan bazılarını bir araya getirir. Gizli **Active Directory Web Services (ADWS)** kanalı üzerinden veri toplama için yukarıdaki başvuruya bakın.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals), şunları yapmanıza olanak tanıyan gelişmiş bir **AD görüntüleyici ve düzenleyicisidir** :

* Dizin ağacına GUI üzerinden göz atma
* Nesne özniteliklerini ve güvenlik tanımlayıcılarını düzenleme
* Çevrimdışı analiz için anlık görüntü oluşturma / karşılaştırma

### <span class="translation-source-anchor" id="quick-usage"></span>Hızlı kullanım

1. Aracı başlatın ve herhangi bir etki alanı kimlik bilgisiyle `dc01.corp.local` adresine bağlanın.
2. `File ➜ Create Snapshot` yolunu izleyerek çevrimdışı bir anlık görüntü oluşturun.
3. İzinlerdeki değişiklikleri tespit etmek için `File ➜ Compare` ile iki anlık görüntüyü karşılaştırın.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon), bir etki alanından çok sayıda yapıtı (ACL'ler, GPO'lar, güven ilişkileri, CA şablonları …) çıkarır ve bir **Excel raporu** oluşturur.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (graf görselleştirme)

[BloodHound](https://github.com/SpecterOps/BloodHound), şirket içi AD, Entra ID ve OpenGraph aracılığıyla içe aktardığınız ek saldırı yüzeyi verileri içindeki gizli ayrıcalık ilişkilerini ortaya çıkarmak için çizge teorisinden yararlanır.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Dağıtım (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Toplayıcılar

* `SharpHound.exe` / `Invoke-BloodHound` – yerel ya da PowerShell sürümü
* `RustHound-CE` – Linux, macOS ve Windows için platformlar arası CE toplayıcısı
* `NetExec --bloodhound` – Linux'tan LDAP tabanlı hızlı veri toplama
* `AzureHound` – Entra ID numaralandırması
* **SoaPy + BOFHound** – ADWS üzerinden veri toplama (yukarıdaki bağlantıya bakın)

> BloodHound CE `v8+`, OpenGraph'in kullanıma sunulmasıyla toplayıcı çıktı biçimini değiştirdi. Eski BloodHound'dan veya daha eski CE kurulumlarından yükseltme yaptıktan sonra, verileri içe aktarmadan önce güncel toplayıcılarla keşif işlemini yeniden çalıştırın.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Yaygın SharpHound kipleri

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Toplayıcılar, BloodHound GUI aracılığıyla içe aktarılan JSON verileri oluşturur.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>Etki alanına katılmamış bir Windows ana bilgisayarından SharpHound

Operatör VM’niz hedef etki alanına katılmamışsa DNS’i bir DC’ye yönlendirin, **ağ üzerinden** bir kabuk başlatın, bir DC’de `SYSVOL`/`NETLOGON` paylaşımlarını görebildiğinizi doğrulayın ve ardından uzak etki alanında toplama yapın:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Bu yöntem, etki alanına katılmaması gereken geçici sıçrama makineleri veya operatör iş istasyonları için kullanışlıdır.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Linux/macOS üzerinden platformlar arası veri toplama

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

Windows dışı bir ana bilgisayardan CE uyumlu çıktı almak istediğinizde `RustHound-CE` iyi bir varsayılan seçenektir.<sup>[[2]](#references)</sup> LDAP doğrulaması veya parola püskürtme için zaten `NetExec` kullanıyorsanız ve grafiği hızlıca içe aktarmak istiyorsanız kullanışlıdır. AD dışı veri kümelerinde BloodHound OpenGraph, [ShareHound](../../network-services-pentesting/pentesting-smb/README.md) gibi toplayıcılarla genişletilebilir.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (OpenGraph yol önceliklendirmesi)

Grafik elle inceleyerek gezinilemeyecek kadar büyük olduğunda, [ADPathFinder](https://github.com/NetSPI/AD-PathFinder) BloodHound CE/OpenGraph’ın üzerine eklenir. Yalnızca bir sorumlunun bir hedefe erişip erişemeyeceğini sormak yerine, düşük ayrıcalıklı çok sayıda kullanıcı ve bilgisayardan yüksek değerli nesnelere giden en kısa yolları hesaplar, aynı kenarları yeniden kullanan yolları gruplandırır, ve önce düzeltilmesi gereken ortak darboğazı ortaya çıkarır.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

`MSSQLHound` ve `ConfigManBearPig` verileri içe aktarıldığında, tek bir bulgu [AD CS](ad-certificates.md), [MSSQL AD kötüye kullanımı](abusing-ad-mssql.md), ve [SCCM saldırı yollarını](sccm-management-point-relay-sql-policy-secrets.md) birbirinden ayrı ipuçları olarak bırakmak yerine birleştirebilir.<sup>[[4]](#references)</sup> Ortak yol örneği:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Her kenardaki **etkin güvenlik bağlamını** izleyin. Bir geçiş ayrıcalıklı bir etki alanı kimliğiyle çalıştığı anda, yol normal bir kullanıcıdan başlamış olsa bile etki alanı açısından kritik hâle gelir.
- Gruplandırılmış bulgular, **darboğazı giderme** için idealdir: tek bir SQL kimliğine bürünme iznini, bağlı sunucu güven ilişkisini, sertifika şablonunun kötüye kullanım yolunu veya SCCM atamasını kaldırmak birçok en kısa yolu aynı anda ortadan kaldırabilir.
- **Grafik bağlamını** kullanarak "orta" önem düzeyindeki bulguları yeniden önceliklendirin. SMB imzalamanın devre dışı olması, WebClient’a maruz kalma, temsilci atama hataları veya NTLM geçişine açık SQL sunucuları; ele geçirilmiş düğümden Etki Alanı Yöneticilerine, Etki Alanı Denetleyicilerine, CA’lere veya SCCM site sunucularına giden devam yolları varsa daha yüksek öncelik taşımalıdır.
- Ayrıca `NTDS.dit` çıktınız ve bir hashcat potfile’ınız varsa, `--pwd` kırılmış parolaları BloodHound özellikleriyle ilişkilendirerek sıradan parola tekrar kullanımını; ayrıcalıklı, Kerberoast’a veya AS-REP roast’a açık ya da saldırı yollarıyla ilişkili hesaplarda kırılmış kimlik bilgilerinden hızla ayırmanızı sağlar.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Ayrıcalık ve oturum açma hakkı toplama

Windows **belirteç ayrıcalıkları** (ör. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) DACL denetimlerini atlayabilir; bu nedenle bunların etki alanı genelinde eşlenmesi, yalnızca ACL kullanan grafiklerin gözden kaçırdığı yerel LPE kenarlarını ortaya çıkarır. **Oturum açma hakları** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` ve bunların `SeDeny*` karşılıkları), henüz bir belirteç bile oluşturulmadan LSA tarafından uygulanır; ve reddetme hakları önceliklidir; bu nedenle yanal hareketi (RDP/SMB/zamanlanmış görev/hizmet oturumu açma) önemli ölçüde kısıtlar.<sup>[[3]](#references)</sup>

Mümkün olduğunda **toplayıcıları yükseltilmiş ayrıcalıklarla çalıştırın** : UAC, etkileşimli yöneticiler için (`NtFilterToken` aracılığıyla) filtrelenmiş bir belirteç oluşturur; hassas ayrıcalıkları çıkarır ve yönetici SID’lerini yalnızca reddetme amaçlı olarak işaretler. Ayrıcalıkları yükseltilmemiş bir kabuktan sıralarsanız yüksek değerli ayrıcalıklar görünmez olur ve BloodHound bu kenarları içe aktaramaz.<sup>[[3]](#references)</sup>

Artık birbirini tamamlayan iki SharpHound toplama stratejisi mevcut:<sup>[[3]](#references)</sup>

- **GPO/SYSVOL ayrıştırması (gizli, düşük ayrıcalıklı):**
  1. GPO'ları LDAP üzerinden numaralandırın (`(objectCategory=groupPolicyContainer)`) ve her birinin `gPCFileSysPath` değerini okuyun.
  2. SYSVOL'den `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` dosyasını alın ve ayrıcalık/oturum açma hakkı adlarını SID'lerle eşleyen `[Privilege Rights]` bölümünü ayrıştırın.
  3. OU/site/etki alanlarındaki `gPLink` üzerinden GPO bağlantılarını çözümleyin, bağlantılı kapsayıcılardaki bilgisayarları listeleyin ve hakları bu makinelere atayın.
  4. Avantajı: normal bir kullanıcı hesabıyla çalışır ve sessizdir; dezavantajı: yalnızca GPO üzerinden dağıtılan hakları görür (yerel değişiklikler gözden kaçar).

- **LSA RPC numaralandırması (gürültülü, doğru):**
  - Hedefte yerel yönetici yetkisine sahip olduğunuz bir bağlamdan Yerel Güvenlik İlkesini açın ve RPC üzerinden atanmış sorumluları numaralandırmak için her ayrıcalık/oturum açma hakkı için `LsaEnumerateAccountsWithUserRight` çağrısını yapın.
  - Avantajı: yerel olarak veya GPO dışında ayarlanan hakları da yakalar; dezavantajı: ağ trafiği gürültülüdür ve her ana bilgisayarda yönetici yetkisi gerekir.

**Bu kenarların ortaya çıkardığı örnek kötüye kullanım yolu:** `CanRDP` ➜ kullanıcınızın aynı zamanda `SeBackupPrivilege` yetkisine sahip olduğu ana bilgisayar ➜ filtrelenmiş belirteçlerden kaçınmak için yükseltilmiş bir kabuk başlatın ➜ yedekleme semantiğini kullanarak `SAM` ve `SYSTEM` kovanlarını kısıtlayıcı DACL'lere rağmen okuyun ➜ dışarı aktarın ve yanal hareket/ayrıcalık yükseltme için yerel Administrator NT karmasını kurtarmak üzere çevrimdışı `secretsdump.py` çalıştırın.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>BloodHound ile Kerberoasting'e öncelik verme

Kerberoasting girişimlerini hedefli tutmak için grafik bağlamını kullanın:

1. ADWS uyumlu bir toplayıcıyla verileri bir kez toplayın ve çevrimdışı çalışın:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. ZIP dosyasını içe aktarın, ele geçirilmiş sorumluyu sahip olarak işaretleyin ve SPN hesabı olup yönetici/altyapı haklarına sahip olanları ortaya çıkarmak için yerleşik sorguları (*Kerberoast edilebilir Kullanıcılar*, *Etki Alanı Yöneticilerine En Kısa Yollar*) çalıştırın.
3. SPN'lere etki alanlarına göre öncelik verin; kırma işleminden önce `pwdLastSet`, `lastLogon` ve izin verilen şifreleme türlerini inceleyin.
4. Yalnızca seçilen biletleri isteyin, çevrimdışı kırın ve ardından yeni erişimle BloodHound'u yeniden sorgulayın:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r), **Grup İlkesi Nesnelerini** numaralandırır ve hatalı yapılandırmaları vurgular.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/), Active Directory için bir **sağlık kontrolü** gerçekleştirir ve risk puanlaması içeren bir HTML raporu oluşturur.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [BloodHound Community Edition v8, OpenGraph ile Yayında: Active Directory ve Entra ID'nin Ötesinde Kimlik Saldırı Yolları](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [ACL'lerin Ötesinde: BloodHound ile Windows Ayrıcalık Yükseltme Yollarını Haritalama](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: BloodHound CE'de OpenGraph Saldırı Yollarını Haritalama](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
