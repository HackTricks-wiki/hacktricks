# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

**MACF** , bilgisayarınızı korumaya yardımcı olmak için işletim sistemine yerleşik bir güvenlik sistemi olan **Mandatory Access Control Framework** ifadesinin kısaltmasıdır. Dosyalar, uygulamalar ve sistem kaynakları gibi belirli bölümlere kimlerin veya nelerin erişebileceğine ilişkin **katı kurallar belirleyerek** çalışır. MACF, bu kuralları otomatik olarak uygulayarak yalnızca yetkili kullanıcıların ve işlemlerin belirli eylemleri gerçekleştirebilmesini sağlar ve yetkisiz erişim ya da kötü amaçlı etkinlik riskini azaltır.

MACF'nin aslında karar vermediğini unutmayın; yalnızca eylemleri **yakalar** . Kararları, çağırdığı `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` ve `mcxalr.kext` gibi **ilke modüllerine** (çekirdek uzantılarına) bırakır.

- Bir ilke, yaptırım uygulayıcı olabilir (bazı işlemlerde 0 dışında bir değer döndürür).
- Bir ilke, izleme amaçlı olabilir (itiraz etmemek için 0 döndürür, ancak bir şey yapmak üzere kancadan yararlanır).
- Statik MACF ilkesi önyükleme sırasında yüklenir ve ASLA kaldırılmaz.
- Dinamik MACF ilkesi bir KEXT tarafından yüklenir (kextload) ve varsayımsal olarak kextunload ile kaldırılabilir.
- iOS'ta yalnızca statik ilkelere, macOS'ta ise statik ve dinamik ilkelere izin verilir.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>İşleyiş

1. İşlem bir sistem çağrısı/Mach tuzağı gerçekleştirir.
2. Çekirdek içinde ilgili işlev çağrılır.
3. İşlev MACF'yi çağırır.
4. MACF, ilke modüllerinin ilkelerinde ilgili işlev için kanca kurma isteğinde bulunup bulunmadığını denetler.
5. MACF ilgili ilkeleri çağırır.
6. İlkeler, eyleme izin verip vermediklerini belirtir.

> [!CAUTION]
> MAC Framework KPI'yi yalnızca Apple kullanabilir.

Genellikle MACF ile izinleri denetleyen işlevler `MAC_CHECK` makrosunu çağırır. Örneğin, bir soket oluşturmaya yönelik sistem çağrısında, `mac_socket_check_create` işlevini çağıran işlev çağrılır ve bu işlev `MAC_CHECK(socket_check_create, cred, domain, type, protocol);` çağrısını yapar. Ayrıca `MAC_CHECK` makrosu, security/mac_internal.h içinde şöyle tanımlanmıştır:<sup>[[3]](#references)</sup>
```c
Resolver tambien MAC_POLICY_ITERATE, MAC_CHECK_CALL, MAC_CHECK_RSLT


#define MAC_CHECK(check, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {                   \
	            MAC_CHECK_CALL(check, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            MAC_CHECK_RSLT(check, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

`check` ifadesini `socket_check_create` ile ve `args...` ifadesini `(cred, domain, type, protocol)` ile değiştirince şunu elde ettiğinizi unutmayın:

```c
// Note the "##" just get the param name and append it to the prefix
#define MAC_CHECK(socket_check_create, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_socket_check_create != NULL) {                   \
	            MAC_CHECK_CALL(socket_check_create, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_socket_check_create (args); \
	            MAC_CHECK_RSLT(socket_check_create, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

Yardımcı makrolar genişletildiğinde somut denetim akışı görülür:

```c
do {                                                // MAC_CHECK
    error = 0;
    do {                                            // MAC_POLICY_ITERATE
        struct mac_policy_conf *mpc;
        u_int i;
        for (i = 0; i < mac_policy_list.staticmax; i++) {
            mpc = mac_policy_list.entries[i].mpc;
            if (mpc == NULL) {
                continue;
            }
            if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                DTRACE_MACF3(mac__call__socket_check_create,
                    void *, mpc, int, error, int, MAC_ITERATE_CHECK); // MAC_CHECK_CALL
                int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                DTRACE_MACF2(mac__rslt__socket_check_create,
                    void *, mpc, int, __step_err);                    // MAC_CHECK_RSLT
                error = mac_error_select(__step_err, error);
            }
        }
        if (mac_policy_list_conditional_busy() != 0) {
            for (; i <= mac_policy_list.maxindex; i++) {
                mpc = mac_policy_list.entries[i].mpc;
                if (mpc == NULL) {
                    continue;
                }
                if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                    DTRACE_MACF3(mac__call__socket_check_create,
                        void *, mpc, int, error, int, MAC_ITERATE_CHECK);
                    int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                    DTRACE_MACF2(mac__rslt__socket_check_create,
                        void *, mpc, int, __step_err);
                    error = mac_error_select(__step_err, error);
                }
            }
            mac_policy_list_unbusy();
        }
    } while (0);
} while (0);
```

Başka bir deyişle, `MAC_CHECK(socket_check_create, ...)` önce statik ilkeleri dolaşır, ardından dinamik ilkeler için koşullu olarak kilit alıp bunları yineler, her kancanın çevresinde DTrace problarını çalıştırır ve her kancanın dönüş kodunu `mac_error_select()` aracılığıyla tek bir `error` sonucunda birleştirir.


### <span class="translation-source-anchor" id="labels"></span>Etiketler

MACF, daha sonra herhangi bir erişime izin verilip verilmeyeceğini denetleyen ilkelerin kullanacağı **etiketleri** kullanır. Etiketler struct'ının bildirim kodunu [burada bulabilirsiniz](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), daha sonra **`struct ucred`** içinde, [**burada**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), **`cr_label`** bölümünde kullanılır. Etiket; bayraklar ve **MACF ilkelerinin işaretçiler ayırmak için kullanabileceği** bir dizi **yuva** içerir. Örneğin Sanbox, kapsayıcı profiline işaret eder.

## <span class="translation-source-anchor" id="macf-policies"></span>MACF İlkeleri

Bir MACF ilkesi, belirli çekirdek işlemlerinde uygulanacak **kuralı ve koşulları tanımlar**.

Bir çekirdek uzantısı `mac_policy_conf` struct'ını yapılandırabilir ve ardından `mac_policy_register` çağrısı yaparak kaydedebilir. [Buradan](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

```c
 #define mpc_t	struct mac_policy_conf *

/**
  @brief Mac policy configuration

  This structure specifies the configuration information for a
  MAC policy module.  A policy module developer must supply
  a short unique policy name, a more descriptive full name, a list of label
  namespaces and count, a pointer to the registered entry-point operations,
  any load time flags, and optionally, a pointer to a label slot identifier.

  The Framework will update the runtime flags (mpc_runtime_flags) to
  indicate that the module has been registered.

  If the label slot identifier (mpc_field_off) is NULL, the Framework
  will not provide label storage for the policy.  Otherwise, the
  Framework will store the label location (slot) in this field.

  The mpc_list field is used by the Framework and should not be
  modified by policies.
*/
/* XXX - reorder these for better alignment on 64bit platforms */
struct mac_policy_conf {
	const char		*mpc_name;		/** policy name */
	const char		*mpc_fullname;		/** full name */
	const char		**mpc_labelnames;	/** managed label namespaces */
	unsigned int		 mpc_labelname_count;	/** number of managed label namespaces */
	struct mac_policy_ops	*mpc_ops;		/** operation vector */
	int			 mpc_loadtime_flags;	/** load time flags */
	int			*mpc_field_off;		/** label slot */
	int			 mpc_runtime_flags;	/** run time flags */
	mpc_t			 mpc_list;		/** List reference */
	void			*mpc_data;		/** module data */
};
```

Bu ilkeleri yapılandıran çekirdek uzantılarını, `mac_policy_register` çağrılarını denetleyerek kolayca belirleyebilirsiniz. Ayrıca, uzantının derlemesini inceleyerek kullanılan `mac_policy_conf` struct'ını da bulmak mümkündür.

MACF ilkelerinin **dinamik olarak** da kaydedilip kayıttan çıkarılabileceğini unutmayın.

`mac_policy_conf` yapısının başlıca alanlarından biri **`mpc_ops`** alanıdır. Bu alan, ilginin hangi işlemlerde olduğunu belirtir. Yüzlerce işlem bulunduğundan, tüm girdileri sıfırlayıp yalnızca ilkenin ihtiyaç duyduklarını seçmek mümkündür. Şuradan [buraya](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

```c
struct mac_policy_ops {
	mpo_audit_check_postselect_t		*mpo_audit_check_postselect;
	mpo_audit_check_preselect_t		*mpo_audit_check_preselect;
	mpo_bpfdesc_label_associate_t		*mpo_bpfdesc_label_associate;
	mpo_bpfdesc_label_destroy_t		*mpo_bpfdesc_label_destroy;
	mpo_bpfdesc_label_init_t		*mpo_bpfdesc_label_init;
	mpo_bpfdesc_check_receive_t		*mpo_bpfdesc_check_receive;
	mpo_cred_check_label_update_execve_t	*mpo_cred_check_label_update_execve;
	mpo_cred_check_label_update_t		*mpo_cred_check_label_update;
[...]
```

Bu işlemlerden biri yakalandığında, MACF neredeyse tüm kancaları geri çağırır. Ancak **`mpo_policy_*`** kancaları istisnadır; çünkü `mpo_hook_policy_init()`, kayıt sırasında (yani `mac_policy_register()` çağrısından sonra) çağrılan bir geri çağrıdır ve `mpo_hook_policy_initbsd()`, BSD alt sistemi düzgün biçimde başlatıldıktan sonra geç kayıt sırasında çağrılır.

Ayrıca **`mpo_policy_syscall`** kancası, özel bir **ioctl** tarzı çağrı **arayüzü** sunmak üzere herhangi bir kext tarafından kaydedilebilir. Böylece bir kullanıcı istemcisi, parametre olarak **ilke adını** , bir tamsayı **kodu** ve isteğe bağlı **bağımsız değişkenleri** belirterek `mac_syscall` (#381) çağrısı yapabilir.\
Örneğin **`Sandbox.kext`** bunu çok sık kullanır.

Kext'in **`__DATA.__const*`** bölümünü inceleyerek ilke kaydedilirken kullanılan `mac_policy_ops` yapısını belirlemek mümkündür. İşaretçisi `mpo_policy_conf` içinde belirli bir uzaklıkta bulunduğu ve bu alanda çok sayıda NULL işaretçisi yer aldığı için yapı bulunabilir.

Ayrıca, bellekteki **`_mac_policy_list`** struct'ını dökerek ilke yapılandırmış kext'lerin listesini almak da mümkündür; kayıt edilen her ilkeyle bu liste güncellenir.

Sistemde kayıtlı tüm ilkeleri dökmek için `xnoop` aracını da kullanabilirsiniz:

```bash
xnoop offline .

Xn👀p> macp
mac_policy_list(@0xfffffff0447159b8): 3 Mac Policies@0xfffffff0447153f0
	0: 0xfffffff044886f18:
		mpc_name: AppleImage4
		mpc_fullName: AppleImage4 hooks
		mpc_ops: mac_policy_ops@0xfffffff044886f68
	1: 0xfffffff0448d7d40:
		mpc_name: AMFI
		mpc_fullName: Apple Mobile File Integrity
		mpc_ops: mac_policy_ops@0xfffffff0448d72c8
	2: 0xfffffff044b0b950:
		mpc_name: Sandbox
		mpc_fullName: Seatbelt sandbox policy
		mpc_ops: mac_policy_ops@0xfffffff044b0b9b0
Xn👀p> dump mac_policy_opns@0xfffffff0448d72c8
Type 'struct mac_policy_opns' is unrecognized - dumping as raw 64 bytes
Dumping 64 bytes from 0xfffffff0448d72c8 
```

Ardından, ilke denetimlerinin tümünü şu komutla dökebilirsiniz:

```bash
Xn👀p> dump mac_policy_ops@0xfffffff044b0b9b0
Dumping 2696 bytes from 0xfffffff044b0b9b0 (as struct mac_policy_ops)

mpo_cred_check_label_update_execve(@0x30): 0xfffffff046d7fb54(PACed)
mpo_cred_check_label_update(@0x38): 0xfffffff046d7348c(PACed)
mpo_cred_label_associate(@0x58): 0xfffffff046d733f0(PACed)
mpo_cred_label_destroy(@0x68): 0xfffffff046d733e4(PACed)
mpo_cred_label_update_execve(@0x90): 0xfffffff046d7fb60(PACed)
mpo_cred_label_update(@0x98): 0xfffffff046d73370(PACed)
mpo_file_check_fcntl(@0xe8): 0xfffffff046d73164(PACed)
mpo_file_check_lock(@0x110): 0xfffffff046d7309c(PACed)
mpo_file_check_mmap(@0x120): 0xfffffff046d72fc4(PACed)
mpo_file_check_set(@0x130): 0xfffffff046d72f2c(PACed)
mpo_reserved08(@0x168): 0xfffffff046d72e3c(PACed)
mpo_reserved09(@0x170): 0xfffffff046d72e34(PACed)
mpo_necp_check_open(@0x1f0): 0xfffffff046d72d9c(PACed)
mpo_necp_check_client_action(@0x1f8): 0xfffffff046d72cf8(PACed)
mpo_vnode_notify_setextattr(@0x218): 0xfffffff046d72ca4(PACed)
mpo_vnode_notify_setflags(@0x220): 0xfffffff046d72c84(PACed)
mpo_proc_check_get_task_special_port(@0x250): 0xfffffff046d72b98(PACed)
mpo_proc_check_set_task_special_port(@0x258): 0xfffffff046d72ab4(PACed)
mpo_vnode_notify_unlink(@0x268): 0xfffffff046d72958(PACed)
mpo_vnode_check_copyfile(@0x290): 0xfffffff046d726c0(PACed)
mpo_mount_check_quotactl(@0x298): 0xfffffff046d725c4(PACed)
...
```

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>XNU'da MACF başlatılması

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Erken önyükleme ve mac_policy_init()

- MACF çok erken bir aşamada başlatılır. XNU, `bootstrap_thread` içinde (XNU başlangıç kodunda), `ipc_bootstrap` sonrasında `mac_policy_init()` çağrısını yapar (`mac_base.c` içinde).  
- `mac_policy_init()`, genel `mac_policy_list`'i (ilke yuvalarından oluşan bir dizi veya liste) başlatır ve XNU içinde MAC (Zorunlu Erişim Denetimi) altyapısını kurar.  
- Daha sonra, yerleşik veya paketlenmiş ilkeler için ilke kaydının çekirdek tarafını yöneten `mac_policy_initmach()` çağrılır.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` ve “güvenlik uzantılarının” yüklenmesi

- `mac_policy_initmach()`, önceden yüklenmiş (veya bir “ilke enjeksiyonu” listesinde bulunan) çekirdek uzantılarını (kext) inceler ve Info.plist dosyalarında `AppleSecurityExtension` anahtarını arar.  
- Info.plist dosyalarında `<key>AppleSecurityExtension</key>` (veya `true`) bildiren kext'ler, “güvenlik uzantıları” olarak kabul edilir; yani bir MAC ilkesi uygulayan veya MACF altyapısına bağlanan uzantılardır.  
- Bu anahtara sahip Apple kext'lerine **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, örnek olarak verilebilir; bunların yanı sıra **AppleSystemPolicy.kext** de vardır (daha önce listelediğiniz gibi).  
- Çekirdek, bu kext'lerin erken yüklenmesini sağlar, ardından önyükleme sırasında kayıt yordamlarını (`mac_policy_register` aracılığıyla) çağırarak onları `mac_policy_list`'e ekler.

  - Her ilke modülü (kext), çeşitli MAC işlemleri (vnode denetimleri, exec denetimleri, etiket güncellemeleri vb.) için kancalar (`mpc_ops`) içeren bir `mac_policy_conf` yapısı sağlar.  
  - Yükleme zamanı bayrakları arasında, “erken yüklenmesi gerekir” anlamına gelen `MPC_LOADTIME_FLAG_NOTLATE` bulunabilir (bu durumda geç kayıt girişimleri reddedilir).  
  - Kaydedildikten sonra her modül bir tutamaç alır ve `mac_policy_list` içinde bir yuva işgal eder.  
  - Daha sonra bir MAC kancası çağrıldığında (örneğin vnode erişimi, exec vb. sırasında), MACF ortak kararlar almak için kayıtlı tüm ilkeleri yineler.

- Özellikle **AMFI** (Apple Mobile File Integrity) böyle bir güvenlik uzantısıdır. Info.plist dosyasında, onu bir güvenlik ilkesi olarak işaretleyen `AppleSecurityExtension` bulunur. 
- Çekirdek önyüklemesinin bir parçası olarak, çekirdeğin yükleme mantığı birçok alt sistem ona bağımlı hâle gelmeden önce “güvenlik ilkesinin” (AMFI vb.) etkin olmasını sağlar. Örneğin çekirdek, “AppleMobileFileIntegrity (AMFI), Sandbox ve Quarantine ilkesi de dahil olmak üzere … güvenlik ilkesini yükleyerek sonraki görevler için hazırlık yapar.” 

```bash
cd /System/Library/Extensions
find . -name Info.plist | xargs grep AppleSecurityExtension 2>/dev/null

./AppleImage4.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./ALF.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./CoreTrust.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleMobileFileIntegrity.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Quarantine.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Sandbox.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleSystemPolicy.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
```

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>MAC ilke kext'lerinde KPI bağımlılığı ve com.apple.kpi.dsep

MAC çerçevesini kullanan (yani `mac_policy_register()` vb. çağıran) bir kext yazarken, kext bağlayıcısının (kxld) bu simgeleri çözümleyebilmesi için KPI'lara (Çekirdek Programlama Arayüzleri) bağımlılık belirtmeniz gerekir. Dolayısıyla bir `kext`'in MACF'ye bağımlı olduğunu belirtmek için bunu `Info.plist` dosyasında `com.apple.kpi.dsep` ile belirtmeniz gerekir (`find . Info.plist | grep AppleSecurityExtension`); ardından kext, `mac_policy_register` gibi simgelere başvurur, `mac_policy_unregister` simgesine ve MAC kancası işlev işaretçilerine de başvurur. Bunları çözümlemek için `com.apple.kpi.dsep`'i bağımlılık olarak listelemeniz gerekir.

Örnek Info.plist parçası (.kext'inizin içinde):

```xml
<key>OSBundleLibraries</key>
<dict>
  <key>com.apple.kpi.dsep</key>
  <string>18.0</string>
  <key>com.apple.kpi.libkern</key>
  <string>18.0</string>
  <key>com.apple.kpi.bsd</key>
  <string>18.0</string>
  <key>com.apple.kpi.mach</key>
  <string>18.0</string>
  … (other kpi dependencies as needed)
</dict>
```



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>Modern macOS sürümlerinde MACF

Modern macOS'te Apple güvenlik ilkelerine genellikle bağımsız, gelişigüzel `.kext` paketleri olarak yaklaşmak en doğru yöntem değildir. **macOS 11**'den bu yana çekirdek uzantıları **çekirdek koleksiyonları** içinde bağlanır; **Apple Silicon** 'da ayrı bir **SystemKC** yoktur ve üçüncü taraf kext'ler ancak **Yardımcı Çekirdek Koleksiyonu'na (AuxKC)** eklenip yeniden başlatıldıktan sonra yüklenebilir. MACF araştırmaları açısından bunun anlamı, **Sandbox**, **AMFI**, **AppleSystemPolicy**, gibi yerleşik ilkelerin **CoreTrust** veya **Quarantine** gibi yerleşik ilkeleri, `kmutil` ile listelemek genellikle `kextstat` gibi kullanımdan kaldırılmış araçlarla listelemekten daha kolaydır.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Apple Silicon'da bir güvenlik kext'i BootKC'de yoksa, sıradaki kontrol etmeniz gereken yer AuxKC'dir. Bu, `/System/Library/Extensions` altında bağımsız bir paket aramaktan genellikle daha yararlıdır.

## <span class="translation-source-anchor" id="macf-callouts"></span>MACF Çağrıları

MACF'ye yapılan çağrıların şu tür kodlardaki **`#if CONFIG_MAC`** koşullu bloklarda tanımlanması yaygındır. Ayrıca bu bloklarda, belirli eylemleri gerçekleştirme izinlerini **denetlemek** üzere MACF'yi çağıran `mac_proc_check*` çağrılarına rastlanabilir. Ayrıca MACF çağrılarının biçimi şöyledir: **`mac_<object>_<opType>_opName`**.

Nesne şunlardan biridir: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` genellikle eyleme izin vermek ya da eylemi reddetmek için kullanılacak olan check değeridir. Ancak kext'in belirtilen eyleme tepki vermesini sağlayan `notify` değerine de rastlamak mümkündür.

Bir örneği şurada bulabilirsiniz: [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621)

<pre class="language-c"><code class="lang-c">int
mmap(proc_t p, struct mmap_args *uap, user_addr_t *retval)
{
[...]
#if CONFIG_MACF
<strong>			error = mac_file_check_mmap(vfs_context_ucred(ctx),
</strong>			    fp->fp_glob, prot, flags, file_pos + pageoff,
			    &maxprot);
			if (error) {
				(void)vnode_put(vp);
				goto bad;
			}
#endif /* MAC */
[...]
</code></pre>

Ardından [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174) içinde `mac_file_check_mmap` kodunu bulabilirsiniz.

```c
mac_file_check_mmap(struct ucred *cred, struct fileglob *fg, int prot,
    int flags, uint64_t offset, int *maxprot)
{
	int error;
	int maxp;

	maxp = *maxprot;
	MAC_CHECK(file_check_mmap, cred, fg, NULL, prot, flags, offset, &maxp);
	if ((maxp | *maxprot) != *maxprot) {
		panic("file_check_mmap increased max protections");
	}
	*maxprot = maxp;
	return error;
}
```

Bu, kodu şu adreste bulunan `MAC_CHECK` makrosunu çağırır: [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

```c
/*
 * MAC_CHECK performs the designated check by walking the policy
 * module list and checking with each as to how it feels about the
 * request.  Note that it returns its value via 'error' in the scope
 * of the caller.
 */
#define MAC_CHECK(check, args...) do {                              \
    error = 0;                                                      \
    MAC_POLICY_ITERATE({                                            \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {              \
	            DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_CHECK); \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_err); \
	            error = mac_error_select(__step_err, error);         \
	    }                                                           \
    });                                                             \
} while (0)
```

Bu işlem, kayıtlı ilkeler üzerinde dolaşır ve sonuçlarını `mac_error_select()` ile birleştirir. Sonraki bir denetimin sıfır döndürmesi, önceki bir reddi geçersiz kılamaz; birden fazla ilke reddederse işlev, öncelik sırasına göre hata kodunu seçer (örneğin `EACCES`, `EPERM`'den önce gelir).<sup>[[2]](#references)</sup>

> [!TIP]
> Ancak MACF çağrılarının hepsinin yalnızca eylemleri reddetmek için kullanılmadığını unutmayın. Örneğin `mac_priv_grant`, [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274) makrosunu çağırır; herhangi bir ilke 0 yanıtını verirse istenen ayrıcalık tanınır:
>
> ```c
> /*
> * MAC_GRANT performs the designated check by walking the policy
> * module list and checking with each as to how it feels about the
> * request.  Unlike MAC_CHECK, it grants if any policies return '0',
> * and otherwise returns EPERM.  Note that it returns its value via
> * 'error' in the scope of the caller.
> */
> #define MAC_GRANT(check, args...) do {                              \
>    error = EPERM;                                                  \
>    MAC_POLICY_ITERATE({                                            \
> 	if (mpc->mpc_ops->mpo_ ## check != NULL) {                  \
> 	        DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_GRANT); \
> 	        int __step_res = mpc->mpc_ops->mpo_ ## check (args); \
> 	        if (__step_res == 0) {                              \
> 	                error = 0;                                  \
> 	        }                                                   \
> 	        DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_res); \
> 	    }                                                           \
>    });                                                             \
> } while (0)
> ```

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check ve priv_grant

Bu çağrılar, [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h) içinde tanımlanan onlarca **ayrıcalığı** denetlemek ve sağlamak için kullanılır.\
Bazı çekirdek kodları, sürecin KAuth kimlik bilgileriyle birlikte [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) içindeki `priv_check_cred()` işlevini çağırır ve ayrıcalık kodlarından birini geçirir. Bu kod ayrıcalığın verilmesini herhangi bir ilkenin **reddedip** reddetmediğini görmek için `mac_priv_check` işlevini çağırır; ardından herhangi bir ilkenin `privilege`'ı tanıyıp tanımadığını görmek için `mac_priv_grant` işlevini çağırır.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Bu kanca, tüm sistem çağrılarını yakalamayı sağlar. `bsd/dev/[i386|arm]/systemcalls.c` içinde, şu kodu içeren [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25) işlevinin tanımlandığı görülebilir:

```c
#if CONFIG_MACF
	if (__improbable(proc_syscall_filter_mask(proc) != NULL && !bitstr_test(proc_syscall_filter_mask(proc), syscode))) {
		error = mac_proc_check_syscall_unix(proc, syscode);
		if (error) {
			goto skip_syscall;
		}
	}
#endif /* CONFIG_MACF */
```

Bu kod, geçerli sistem çağrısının `mac_proc_check_syscall_unix` işlevini çağırıp çağırmaması gerektiğini görmek için çağıran sürecin **bit maskesini** denetler. Bunun nedeni, sistem çağrılarının çok sık yapılması ve `mac_proc_check_syscall_unix` işlevini her seferinde çağırmaktan kaçınmanın yararlı olmasıdır.

Sandbox'ın korumalı süreçlerde maskeleri ayarlamak için çağırdığı ve bir süreçteki sistem çağrılarının bit maskesini ayarlayan `proc_set_syscall_filter_mask()` işlevinin kullanıldığını unutmayın.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>MACF tarafından sunulan sistem çağrıları

[security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151) içinde tanımlanan bazı sistem çağrıları aracılığıyla MACF ile etkileşim kurmak mümkündür:

```c
/*
 * Extended non-POSIX.1e interfaces that offer additional services
 * available from the userland and kernel MAC frameworks.
 */
#ifdef __APPLE_API_PRIVATE
__BEGIN_DECLS
int      __mac_execve(char *fname, char **argv, char **envv, mac_t _label);
int      __mac_get_fd(int _fd, mac_t _label);
int      __mac_get_file(const char *_path, mac_t _label);
int      __mac_get_link(const char *_path, mac_t _label);
int      __mac_get_pid(pid_t _pid, mac_t _label);
int      __mac_get_proc(mac_t _label);
int      __mac_set_fd(int _fildes, const mac_t _label);
int      __mac_set_file(const char *_path, mac_t _label);
int      __mac_set_link(const char *_path, mac_t _label);
int      __mac_mount(const char *type, const char *path, int flags, void *data,
    struct mac *label);
int      __mac_get_mount(const char *path, struct mac *label);
int      __mac_set_proc(const mac_t _label);
int      __mac_syscall(const char *_policyname, int _call, void *_arg);
__END_DECLS
#endif /*__APPLE_API_PRIVATE*/
```

Saldırı amaçlı tersine mühendislikte **`__mac_syscall`** hâlâ kullanıcı alanındaki en iyi darboğazlardan biridir. Bu çağrı, **ilke adını** (örneğin `"Sandbox"` veya `"AMFI"`), **ilkeye özgü bir seçiciyi/kodu** ve `mpo_policy_syscall` tarafından işlenecek **opak bağımsız değişken bloğuna** yönelik bir işaretçiyi taşır. Bu, belgelenmemiş işlemleri önce kullanıcı alanından tersine mühendislikle incelerken ve ancak daha sonra çekirdek uygulamasına geçerken çok kullanışlıdır. Sandbox bu çağrıya genellikle `__sandbox_ms` üzerinden ulaşır; AMFI ise dyld ilke kararları için aynı mekanizmayı kullanır.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Saldırı amaçlı araştırmalara yönelik pratik notlar

Yakın tarihli macOS açıkları nadiren doğrudan "MACF'yi bozar". Bunun yerine genellikle **bir MACF / Sandbox / TCC kararı ile daha sonra gerçekleşen ayrıcalıklı eylem arasındaki eşzamanlama bozukluğundan** yararlanırlar.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>MACF girdisi olarak ilkeye özgü süreç başlatma öznitelikleri

`posix_spawnattr_setmacpolicyinfo_np()`, bir ilke adını ve opak baytları `posix_spawn()` isteğine ekler. XNU, bu baytları kayıtlı her ilkenin `mpc_name` değerine göre arar ve ilkenin exec etiketi kancasına iletir; başlatma kısıtları kancası da eşleşen baytları okur. Bu, `__mac_syscall`'dan ayrı, saldırganın denetimindeki bir MACF girdi yoludur. İlkenin bu baytları *ek bir kısıtlama* olarak mı ele aldığını, yoksa üst sürecin veya yürütülebilir dosyanın mevcut ilkesinin yerine mi koyduğunu denetleyin.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Denetimli bir test için kısıtlı bir üst süreçle başlayın ve aynı alt süreci ilkeye özgü bir öznitelik **olmadan** ve **olacak şekilde** başlatın. Alt sürecin, üst sürecin kullanamadığı bir kaynağa erişim durumunu karşılaştırın; yalnızca sürecin başarıyla başlatılmış olması, bir sınırın aşıldığını kanıtlamaz.<sup>[[12]](#references)[[13]](#references)</sup>

İlkeyi tersine mühendislikle incelerken `mpo_cred_label_update_execve` ve `mpo_proc_check_launch_constraints` işlevlerini izleyin, ardından çağıranın özniteliği sağlayıp sağlayamayacağını denetleyin.<sup>[[10]](#references)[[11]](#references)</sup> AMFI geçmişte yerleşik başlatma kısıtları yerine sağlanan kısıtları kabul ediyordu; Sandbox, üst sürecin kısıtlamalarını korumak yerine adlandırılmış yerleşik bir profili alt sürece uygulayabiliyordu.<sup>[[13]](#references)[[12]](#references)</sup> Her iki davranış da yamayla giderildi; bu nedenle güncel sistemlerde bunlardan herhangi birinin geçerli olduğunu varsaymayın.<sup>[[13]](#references)[[12]](#references)</sup>

AMFI örneği için [başlatma kısıtları analizine](macos-launch-environment-constraints.md), alt sürecin etkin ilkesini test etmek için [Sandbox hata ayıklama](macos-sandbox/macos-sandbox-debug-and-bypass/) sayfasına bakın.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Aracı yol denetimleri ile gerçek ayrıcalıklı eylem

Tekrarlanan bir örüntüde, ayrıcalıklı bir arka plan programı bir yolun bir sürümü üzerinde **kullanıcı alanında ön denetim** (örneğin `sandbox_check_by_audit_token()`) gerçekleştirir, ardından gerçek ayrıcalıklı işlemi **farklı veya kanonik olmayan, saldırgan denetimindeki bir yolla** yürütür. Yakın tarihli `diskarbitrationd` / `storagekitd` araştırması buna iyi bir örnektir: **dizin geçişi** ve **sembolik bağlantı değişimleri** , saldırganın arka plan programının Sandbox doğrulamasını geçmesine ve ardından `~/Library/Application Support/com.apple.TCC` gibi hassas konumların üzerine bağlama yapmasına olanak tanır; böylece seçilen bağlama noktasına bağlı olarak açık **Sandbox'tan kaçışa**, **yerel ayrıcalık yükseltmesine** veya **TCC atlatmasına** dönüşür.<sup>[[6]](#references)</sup>

Sandbox içinden erişilebilen kök aracılarını denetlerken önce şunları grep ile arayın:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, yol kanonikleştirme yardımcıları
- `mount`, `rename`, `copyfile` gibi ayrıcalıklı hedefler, yardımcı araç XPC yöntemleri veya sonradan root olarak saldırganın denetimindeki yollara dokunan her şey

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Özel yetkilere sahip güvenilir vekiller

Bir başka pratik yaklaşım, MACF kancalarına doğrudan saldırmaktan kaçınmak ve bunun yerine sınırı aşmak için gereken haklara zaten sahip olan bir **güvenilir süreci** kötüye kullanmaktır. Yakın tarihli Safari/TCC araştırması buna iyi bir örnektir: ilginç olanak, "çekirdekte TCC'yi devre dışı bırakmak" değildi, Apple imzalı bir sürecin hassas işlemi sizin adınıza gerçekleştirmesini sağlamak için yerel ilkeyi/yapılandırmayı değiştirmekti: **`com.apple.private.tcc.allow`** <sup>[[8]](#references)</sup>. Uygulamada, yüksek değerli denetim hedefleri şu özellikleri bir arada barındıran Apple daemon'ları/uygulamalarıdır:

- **özel yetkiler** veya FDA benzeri erişim
- yazılabilir bir yapılandırma / veritabanı / bağlama noktası / ilke dosyası
- daha sonra **Sandbox**, **AMFI**, **TCC** veya başka bir MACF ilkesi tarafından denetlenen hassas bir işlem

Ürüne özel tersine mühendislik hakkında daha fazla bilgi için [macOS Sandbox](macos-sandbox/README.md) ve [macOS TCC](macos-tcc/README.md) hakkındaki özel sayfalara göz atın.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [XNU — `security/mac_policy.h` (MACF ilke işlemlerinin tüm vektörü)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (`MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE` makroları)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (`priv_check`/`priv_grant` tarafından kullanılan ayrıcalık kodları)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [AMFI Sistem Çağrısı (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Apple Güvenlik Açıklarını Ortaya Çıkarma: diskarbitrationd ve storagekitd Denetimi, Bölüm 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — XNU Çapraz Referans aracı](https://newosxbook.com/xxr/index.php)
- [8] [Yeni macOS güvenlik açığı "HM Surf", yetkisiz veri erişimine yol açabilir (Microsoft Güvenlik Blogu)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — posix_spawn ilke özniteliği ayarlayıcısı](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — ilkeye özgü exec-label öznitelik dağıtımı](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — başlatma kısıtları ilke dağıtımı](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Bir Yürütülebilir Dosya Başlatarak Apple Sandbox'ından Kaçış](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [macOS'ta Başlatma Kısıtlarını Aşma](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
