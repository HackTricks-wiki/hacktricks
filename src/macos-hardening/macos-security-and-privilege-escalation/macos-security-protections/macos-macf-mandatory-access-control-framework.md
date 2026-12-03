# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

**MACF** је скраћеница за **Mandatory Access Control Framework**, безбедносни систем уграђен у оперативни систем који помаже у заштити рачунара. Функционише тако што поставља **строга правила о томе ко или шта може да приступи одређеним деловима система**, као што су датотеке, апликације и системски ресурси. Аутоматским спровођењем ових правила, MACF осигурава да само овлашћени корисници и процеси могу да обављају одређене радње, чиме се смањује ризик од неовлашћеног приступа или злонамерних активности.

Имајте на уму да MACF заправо не доноси никакве одлуке, већ само **пресреће** радње; одлучивање препушта **модулима смерница** (екстензијама језгра) које позива, као што су `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` и `mcxalr.kext`.

- Смерница може да спроводи контролу (враћа вредност која није 0 за неке операције).
- Смерница може да надгледа (враћа 0 како се не би успротивила, већ да би се прикључила куки и обавила нешто).
- Статичка MACF смерница инсталира се при покретању и НИКАДА се не уклања.
- Динамичку MACF смерницу инсталира KEXT (kextload) и теоретски се може уклонити помоћу kextunload-а.
- У iOS-у су дозвољене само статичке смернице, а у macOS-у статичке и динамичке.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Tok

1. Процес извршава системски позив или Mach trap.
2. Одговарајућа функција се позива унутар језгра.
3. Функција позива MACF.
4. MACF проверава модуле смерница који су у својој смерници затражили да закаче ту функцију.
5. MACF позива одговарајуће смернице.
6. Смернице показују да ли дозвољавају или одбијају радњу.

> [!CAUTION]
> Само Apple може да користи MAC Framework KPI.

Функције које проверавају дозволе помоћу MACF-а обично позивају макро `MAC_CHECK`. На пример, у случају системског позива за креирање утичнице, позива се функција `mac_socket_check_create`, која позива `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. Поред тога, макро `MAC_CHECK` је дефинисан у security/mac_internal.h овако:<sup>[[3]](#references)</sup>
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

Имајте на уму да се заменом `check` са `socket_check_create`, а `args...` са `(cred, domain, type, protocol)`, добија:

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

Развијањем помоћних макроа види се конкретан ток управљања:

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

Другим речима, `MAC_CHECK(socket_check_create, ...)` прво пролази кроз статичке политике, условно закључава и пролази кроз динамичке политике, емитује DTrace probe око сваке удице и своди повратне кодове свих удица на један резултат `error` помоћу функције `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Ознаке

MACF користи **ознаке** које затим користе политике приликом провере да ли треба да одобре приступ. Код декларације структуре ознака можете [пронаћи овде](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), која се затим користи унутар **`struct ucred`** , у делу [**овде**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), у пољу **`cr_label`** . Ознака садржи заставице и одређени број **слотова** које могу да користе **MACF политике за смештање показивача**. На пример, Sandbox указује на профил контејнера.

## <span class="translation-source-anchor" id="macf-policies"></span>MACF политике

MACF политика дефинише **правила и услове који се примењују током одређених операција језгра**.

Екстензија језгра може да конфигурише структуру `mac_policy_conf`, а затим да је региструје позивом функције `mac_policy_register`. Из [овог места](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

Лако је идентификовати екстензије језгра које конфигуришу ове политике тако што се провере позиви функције `mac_policy_register`. Поред тога, анализом асемблираног кода екстензије могуће је пронаћи и коришћену структуру `mac_policy_conf`.

Имајте на уму да MACF политике могу да се региструју и одјављују и **динамички**.

Једно од главних поља структуре `mac_policy_conf` је **`mpc_ops`**. Ово поље одређује које су операције од интереса за политику. Има их на стотине, па је могуће нулирати све уносе, а затим изабрати само оне које су потребне политици. Од [овде](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

MACF ће позвати готово све удице када пресретне неку од тих операција. Међутим, удице **`mpo_policy_*`** су изузетак, јер је `mpo_hook_policy_init()` повратни позив који се извршава приликом регистрације (дакле, после `mac_policy_register()`), а `mpo_hook_policy_initbsd()` се позива током касније регистрације, када се BSD подсистем исправно иницијализује.

Поред тога, удицу **`mpo_policy_syscall`** свака kext екстензија може да региструје како би изложила приватни **ioctl** -сличан **интерфејс** за позиве. Затим ће кориснички клијент моћи да позове `mac_syscall` (#381) и као параметре наведе **назив политике** , целобројни **код** и опционе **аргументе**.\
На пример, **`Sandbox.kext`** често користи ову могућност.

Прегледом одељка **`__DATA.__const*`** kext екстензије могуће је идентификовати структуру `mac_policy_ops` која се користи при регистрацији политике. Могуће ју је пронаћи зато што се њен показивач налази на одређеном помаку унутар `mpo_policy_conf`, као и на основу броја NULL показивача у том делу.

Поред тога, листу kext екстензија које су конфигурисале политику могуће је добити и тако што се из меморије избаци структура **`_mac_policy_list`** , која се ажурира сваки пут када се региструје нека политика.

Можете користити и алатку `xnoop` да избаците све политике регистроване у систему:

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

Затим избаците све провере политике помоћу:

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

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Inicijalizacija MACF-a u XNU-u

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Rano pokretanje i mac_policy_init()

- MACF se inicijalizuje veoma rano. U `bootstrap_thread` (u XNU kodu za pokretanje), nakon `ipc_bootstrap`, XNU poziva `mac_policy_init()` (u `mac_base.c`).  
- `mac_policy_init()` inicijalizuje globalni `mac_policy_list` (niz ili listu slotova za politike) i uspostavlja infrastrukturu za MAC (obaveznu kontrolu pristupa) u okviru XNU-a.  
- Kasnije se poziva `mac_policy_initmach()`, koji obrađuje registraciju politika na strani jezgra za ugrađene ili objedinjene politike.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` i učitavanje „bezbednosnih proširenja“

- `mac_policy_initmach()` ispituje unapred učitana proširenja jezgra (kext-ove) (ili ona na listi „ubacivanja politika“) i proverava da li se u njihovom Info.plist-u nalazi ključ `AppleSecurityExtension`.  
- Kext-ovi koji u svom Info.plist-u navode `<key>AppleSecurityExtension</key>` (ili `true`) smatraju se „bezbednosnim proširenjima“ — tj. onima koja implementiraju MAC politiku ili se povezuju sa MACF infrastrukturom.  
- Primeri Appleovih kext-ova koji imaju taj ključ obuhvataju **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext** i druge (kao što ste već naveli).  
- Jezgro obezbeđuje da se ti kext-ovi učitaju rano, a zatim tokom pokretanja poziva njihove rutine za registraciju (putem funkcije `mac_policy_register`), dodajući ih u `mac_policy_list`.

  - Svaki modul politike (kext) obezbeđuje strukturu `mac_policy_conf`, sa priključnim funkcijama (`mpc_ops`) za razne MAC operacije (provere vnode-a, provere izvršavanja, ažuriranja oznaka itd.).  
  - Zastavice vremena učitavanja mogu da obuhvataju `MPC_LOADTIME_FLAG_NOTLATE`, što znači „mora da se učita rano“ (pa se kasniji pokušaji registracije odbijaju).  
  - Nakon registracije, svaki modul dobija ručicu i zauzima slot u `mac_policy_list`.  
  - Kada se kasnije pozove MAC priključna funkcija (na primer, za pristup vnode-u, izvršavanje itd.), MACF prolazi kroz sve registrovane politike da bi doneo zajedničku odluku.

- Konkretno, **AMFI** (Apple Mobile File Integrity) je takvo bezbednosno proširenje. Njegov Info.plist sadrži `AppleSecurityExtension`, čime se označava kao bezbednosna politika. 
- Tokom pokretanja jezgra, logika za učitavanje jezgra obezbeđuje da je „bezbednosna politika“ (AMFI itd.) već aktivna pre nego što se mnogi podsistemi oslone na nju. Na primer, jezgro se „priprema za predstojeće zadatke učitavanjem … bezbednosne politike, uključujući AppleMobileFileIntegrity (AMFI), Sandbox i Quarantine policy“. 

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

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>KPI zavisnost i com.apple.kpi.dsep u kext-ovima MAC politika

Kada pišete kext koji koristi MAC okvir (tj. poziva `mac_policy_register()` itd.), morate da navedete zavisnosti od KPI-ja (interfejsa za programiranje jezgra) kako bi povezivač kext-ova (kxld) mogao da razreši te simbole. Dakle, da biste naveli da `kext` zavisi od MACF-a, morate to naznačiti u `Info.plist`-u pomoću `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`); zatim će se kext pozivati na simbole poput `mac_policy_register`, `mac_policy_unregister` i pokazivače na funkcije MAC priključnih tačaka. Da biste ih razrešili, morate da navedete `com.apple.kpi.dsep` kao zavisnost.

Primer isečka Info.plist datoteke (unutar vašeg .kext-a):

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



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>MACF u savremenim izdanjima macOS-a

Na savremenom macOS-u, Apple-ovim bezbednosnim pravilima obično nije najbolje pristupati kao labavim, samostalnim paketima `.kext`. Od **macOS-a 11**, ekstenzije jezgra povezuju se u **kolekcije jezgra**; na uređajima sa **Apple Silicon** čipom ne postoji zaseban **SystemKC**, a kext-ovi trećih strana mogu da se učitaju tek kada se ugrade u **Auxiliary Kernel Collection (AuxKC)** i nakon ponovnog pokretanja. Za istraživanje MACF-a to znači da se ugrađena pravila, kao što su **Sandbox**, **AMFI**, **AppleSystemPolicy**, **CoreTrust** ili **Quarantine** , obično lakše mogu izlistati pomoću `kmutil` nego zastarelim alatima kao što je `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Na uređajima sa Apple Silicon čipom, ako se bezbednosni kext ne nalazi u BootKC-u, sledeće proverite AuxKC. To je obično korisnije nego tražiti samostalni paket u direktorijumu `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>MACF pozivi

Često se u kodu mogu pronaći pozivi ka MACF-u definisani u uslovnim blokovima: **`#if CONFIG_MAC`** . Pored toga, unutar ovih blokova mogu se pronaći pozivi `mac_proc_check*`, koji pozivaju MACF da **proveri dozvole** za izvršavanje određenih radnji. Pored toga, format MACF poziva je: **`mac_<object>_<opType>_opName`**.

Objekat je jedan od sledećih: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` je obično check, koji se koristi za dozvoljavanje ili odbijanje radnje. Međutim, može se naići i na `notify`, koji omogućava kext-u da reaguje na datu radnju.

Primer možete pronaći u [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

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

Zatim je moguće pronaći kod funkcije `mac_file_check_mmap` u [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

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

Ona poziva makro `MAC_CHECK`, čiji se kod može pronaći na [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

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

Ova funkcija prolazi kroz registrovana pravila i objedinjuje njihove rezultate pomoću `mac_error_select()`. Nulta povratna vrednost kasnije provere ne može da poništi ranije odbijanje; ako više pravila odbije zahtev, funkcija bira grešku prema prioritetu (na primer, `EACCES` pre `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Međutim, imajte na umu da se svi MACF pozivi ne koriste samo za odbijanje radnji. Na primer, `mac_priv_grant` poziva makro [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), koji dodeljuje traženu privilegiju ako bilo koje pravilo vrati 0:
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

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check i priv_grant

Ovi pozivi služe za proveru i dodelu desetina **privilegija** definisanih u [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Deo koda jezgra poziva `priv_check_cred()` iz [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) sa KAuth akreditivima procesa i jednim od kodova privilegija, koji će pozvati `mac_priv_check` da proveri da li neko pravilo **odbija** dodelu privilegije, a zatim pozvati `mac_priv_grant` da proveri da li neko pravilo dodeljuje `privilege`.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Ova kuka omogućava presretanje svih sistemskih poziva. U datoteci `bsd/dev/[i386|arm]/systemcalls.c` može se videti deklarisana funkcija [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), koja sadrži sledeći kod:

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

On proverava **bitmasku** pozivajućeg procesa da bi utvrdio da li trenutni sistemski poziv treba da pozove `mac_proc_check_syscall_unix`. Razlog je to što se sistemski pozivi izvršavaju veoma često, pa je korisno izbeći pozivanje funkcije `mac_proc_check_syscall_unix` svaki put.

Imajte na umu da funkciju `proc_set_syscall_filter_mask()`, koja postavlja bitmasku sistemskih poziva u procesu, poziva Sandbox da bi postavio maske na sandboxovane procese.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Izloženi MACF sistemski pozivi

Moguće je komunicirati sa MACF-om preko nekih sistemskih poziva definisanih u [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151):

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

Za ofanzivni reverzni inženjering, **`__mac_syscall`** je i dalje jedna od najboljih tačaka uskog grla u korisničkom prostoru. Prenosi **naziv politike** (na primer `"Sandbox"` ili `"AMFI"`), **selektor/kod specifičan za politiku** i pokazivač na **neprozirni blok argumenata** kojim će rukovati `mpo_policy_syscall`. Ovo je veoma korisno za reverzno analiziranje nedokumentovanih operacija najpre iz korisničkog prostora, a tek kasnije za prelazak na implementaciju u jezgru. Sandbox mu obično pristupa preko `__sandbox_ms`, a AMFI koristi isti mehanizam za odluke o dyld politici.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Praktične beleške za ofanzivno istraživanje

Nedavne greške u macOS-u retko direktno „zaobilaze MACF“. Umesto toga, obično zloupotrebljavaju **desinhronizaciju između odluke MACF-a / Sandbox-a / TCC-a i privilegovane radnje koja se izvršava kasnije**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Atributi pokretanja specifični za politiku kao MACF ulaz

`posix_spawnattr_setmacpolicyinfo_np()` pridružuje naziv politike i neprozirne bajtove zahtevu za `posix_spawn()`. XNU pronalazi te bajtove prema `mpc_name` svake registrovane politike i prosleđuje ih njenoj exec-label kuki; kuka za ograničenja pokretanja takođe čita odgovarajuće bajtove. Ovo je zaseban MACF ulazni put pod kontrolom napadača, odvojen od `__mac_syscall`. Proverite da li politika te bajtove tretira kao *dodatno ograničenje* ili im dozvoljava da zamene postojeću politiku roditelja ili izvršne datoteke.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Za kontrolisani test, počnite sa ograničenim roditeljskim procesom i pokrenite isto dete **bez** i **sa** atributom specifičnim za politiku. Uporedite efektivni pristup deteta resursu koji roditeljski proces ne može da koristi; samo uspešno pokretanje ne dokazuje da je granica probijena.<sup>[[12]](#references)[[13]](#references)</sup>

Prilikom reverznog analiziranja politike, pratite `mpo_cred_label_update_execve` i `mpo_proc_check_launch_constraints`, a zatim proverite da li pozivalac može da prosledi atribut.<sup>[[10]](#references)[[11]](#references)</sup> AMFI je ranije prihvatao prosleđena ograničenja pokretanja umesto ugrađenih; Sandbox je mogao da primeni imenovani ugrađeni profil na dete umesto da sačuva ograničenja roditeljskog procesa.<sup>[[13]](#references)[[12]](#references)</sup> Oba ponašanja su ispravljena, zato nemojte pretpostavljati da se bilo koje od njih javlja na aktuelnim sistemima.<sup>[[13]](#references)[[12]](#references)</sup>

Pogledajte [analizu ograničenja pokretanja](macos-launch-environment-constraints.md) za slučaj AMFI-ja i [otklanjanje grešaka u Sandbox-u](macos-sandbox/macos-sandbox-debug-and-bypass/) za testiranje efektivne politike deteta.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Provere putanja posredničkog procesa naspram stvarne privilegovane radnje

Čest obrazac je da privilegovani demon izvrši **proveru u korisničkom prostoru** (na primer `sandbox_check_by_audit_token()`) nad jednom verzijom putanje, a kasnije izvrši stvarnu privilegovanu radnju koristeći **drugačiju ili nek canonicalizovanu putanju pod kontrolom napadača**. Nedavna istraživanja procesa `diskarbitrationd` / `storagekitd` dobar su primer: **prolazak kroz direktorijume** uz **zamenu simboličkih veza** omogućava napadaču da prođe sandbox validaciju demona, a zatim montira preko osetljivih lokacija kao što je `~/Library/Application Support/com.apple.TCC`, pretvarajući grešku u **izlazak iz sandboxa**, **lokalno podizanje privilegija** ili **zaobilaženje TCC-a** , u zavisnosti od izabrane tačke montiranja.<sup>[[6]](#references)</sup>

Prilikom provere privilegovanih posredničkih procesa dostupnih iz sandboxa, najpre pretražite:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, pomoćne funkcije za kanonikalizaciju putanja
- privilegovani odredišni pozivi kao što su `mount`, `rename`, `copyfile`, XPC metode pomoćnih alata ili bilo šta što kasnije, kao root, pristupa putanjama pod kontrolom napadača

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Pouzdani posrednici sa privatnim ovlašćenjima

Drugi praktičan obrazac je izbegavanje direktnog napada na MACF kuke i umesto toga zloupotreba **pouzdanog procesa** koji već poseduje prava potrebna za prelazak granice. Nedavno istraživanje Safarija/TCC-a dobar je primer: zanimljiva primitiva nije bila „onemogućiti TCC u kernelu“, već izmeniti lokalnu politiku/konfiguraciju tako da Apple-ov proces sa potpisom, koji poseduje **`com.apple.private.tcc.allow`** , obavi osetljivu radnju u vaše ime.<sup>[[8]](#references)</sup> U praksi, mete od velike vrednosti za reviziju jesu Apple-ovi demoni/aplikacije koji objedinjuju:

- **privatna ovlašćenja** ili pristup sličan FDA-u
- konfiguraciju / bazu podataka / tačku montiranja / datoteku politike u koju se može pisati
- kasniju osetljivu operaciju posredovanu kroz **Sandbox**, **AMFI**, **TCC** ili drugu MACF politiku

Za detaljnije obrnuto inženjerstvo specifično za proizvod pogledajte posebne stranice o [macOS Sandbox-u](macos-sandbox/README.md) i [macOS TCC-u](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [XNU — `security/mac_policy.h` (vektor svih operacija MACF politike)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (makroi `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (kodovi privilegija koje koriste `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [AMFI sistemski poziv (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Otkrivanje Apple-ovih ranjivosti: revizija diskarbitrationd-a i storagekitd-a, 2. deo](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — alat za unakrsno referenciranje XNU-a](https://newosxbook.com/xxr/index.php)
- [8] [Nova ranjivost u macOS-u, „HM Surf“, mogla bi da omogući neovlašćeni pristup podacima (Microsoft Security Blog)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — postavljač atributa politike za posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — raspodela atributa exec-label specifičnih za politiku](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — raspodela politike ograničenja pokretanja](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Izlazak iz Apple Sandbox-a pokretanjem izvršne datoteke](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Zaobilaženje ograničenja pokretanja u macOS-u](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
