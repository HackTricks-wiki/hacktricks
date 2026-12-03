# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

**MACF** to skrót od **Mandatory Access Control Framework**, systemu bezpieczeństwa wbudowanego w system operacyjny, który pomaga chronić komputer. Działa poprzez ustanawianie **ścisłych zasad określających, kto lub co może uzyskiwać dostęp do określonych części systemu**, takich jak pliki, aplikacje i zasoby systemowe. Automatycznie egzekwując te zasady, MACF gwarantuje, że tylko upoważnieni użytkownicy i procesy mogą wykonywać określone działania, zmniejszając ryzyko nieautoryzowanego dostępu lub złośliwych działań.

Należy pamiętać, że MACF tak naprawdę nie podejmuje żadnych decyzji, a jedynie **przechwytuje** działania; decyzje pozostawia wywoływanym przez siebie **modułom zasad** (rozszerzeniom jądra), takim jak `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` i `mcxalr.kext`.

- Zasada może być egzekwowana (zwracać wartość różną od 0 dla niektórych operacji).
- Zasada może monitorować (zwracać 0, aby nie zgłaszać sprzeciwu, ale wykorzystać punkt zaczepienia do wykonania jakiegoś działania).
- Statyczna zasada MACF jest instalowana podczas rozruchu i NIGDY nie zostanie usunięta.
- Dynamiczna zasada MACF jest instalowana przez KEXT (kextload) i teoretycznie można ją usunąć za pomocą kextunload.
- W systemie iOS dozwolone są tylko zasady statyczne, a w macOS — statyczne i dynamiczne.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Przebieg

1. Proces wykonuje wywołanie systemowe lub pułapkę Mach.
2. W jądrze wywoływana jest odpowiednia funkcja.
3. Funkcja wywołuje MACF.
4. MACF sprawdza moduły zasad, które zażądały podpięcia się do tej funkcji w ramach swoich zasad.
5. MACF wywołuje odpowiednie zasady.
6. Zasady wskazują, czy zezwalają na działanie, czy je odrzucają.

> [!CAUTION]
> Apple jest jedyną firmą, która może korzystać z KPI platformy MAC Framework.

Funkcje sprawdzające uprawnienia za pomocą MACF zwykle wywołują makro `MAC_CHECK`. Tak jest na przykład w przypadku wywołania systemowego tworzącego gniazdo, które wywołuje funkcję `mac_socket_check_create`, a ta wywołuje `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. Ponadto makro `MAC_CHECK` jest zdefiniowane w pliku security/mac_internal.h w następujący sposób:<sup>[[3]](#references)</sup>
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

Zamieniając `check` na `socket_check_create`, a `args...` na `(cred, domain, type, protocol)`, otrzymujemy:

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

Rozwinięcie makr pomocniczych pokazuje konkretny przebieg sterowania:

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

Innymi słowy, `MAC_CHECK(socket_check_create, ...)` najpierw przegląda polityki statyczne, warunkowo blokuje dostęp i iteruje po politykach dynamicznych, emituje sondy DTrace wokół każdego hooka i sprowadza kody zwrotne wszystkich hooków do pojedynczego wyniku `error` za pomocą `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Etykiety

MACF używa **etykiet** , z których następnie korzystają polityki, sprawdzając, czy powinny przyznać dostęp. Kod deklaracji struktury etykiet można [znaleźć tutaj](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), która jest następnie używana w **`struct ucred`** w [**tym miejscu**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), w części **`cr_label`** . Etykieta zawiera flagi oraz pewną liczbę **slotów** , których **polityki MACF mogą używać do przechowywania wskaźników**. Na przykład Sandbox wskazuje profil kontenera

## <span class="translation-source-anchor" id="macf-policies"></span>Polityki MACF

Polityka MACF definiuje **reguły i warunki, które należy zastosować podczas określonych operacji jądra**.

Rozszerzenie jądra może skonfigurować strukturę `mac_policy_conf`, a następnie ją zarejestrować, wywołując `mac_policy_register`. [Tutaj](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

Rozszerzenia jądra konfigurujące te polityki można łatwo zidentyfikować, sprawdzając wywołania `mac_policy_register`. Ponadto, analizując deasemblację rozszerzenia, można również znaleźć używaną strukturę `mac_policy_conf`.

Pamiętaj, że polityki MACF można rejestrować i wyrejestrowywać również **dynamicznie**.

Jednym z głównych pól struktury `mac_policy_conf` jest **`mpc_ops`**. To pole określa, które operacje interesują daną politykę. Jest ich setki, więc można wyzerować wszystkie wpisy, a następnie wybrać tylko te, których potrzebuje polityka. Z [tego miejsca](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

MACF wywoła niemal wszystkie hooki, gdy przechwyci jedną z tych operacji. Wyjątkiem są jednak hooki **`mpo_policy_*`** , ponieważ `mpo_hook_policy_init()` to funkcja zwrotna wywoływana podczas rejestracji (czyli po `mac_policy_register()`), a `mpo_hook_policy_initbsd()` jest wywoływana podczas późnej rejestracji, gdy podsystem BSD został już prawidłowo zainicjowany.

Ponadto hook **`mpo_policy_syscall`** może zostać zarejestrowany przez dowolny kext, aby udostępnić prywatny interfejs wywołań w stylu **ioctl** **interface**. Następnie klient użytkownika będzie mógł wywołać `mac_syscall` (#381), podając jako parametry **nazwę polityki** , całkowitą **wartość kodu** i opcjonalne **argumenty**.\
Na przykład **`Sandbox.kext`** często z tego korzysta.

Sprawdzając **`__DATA.__const*`** kexta, można zidentyfikować strukturę `mac_policy_ops` używaną podczas rejestrowania polityki. Można ją znaleźć, ponieważ jej wskaźnik znajduje się pod określonym przesunięciem w strukturze `mpo_policy_conf`, a także dzięki dużej liczbie wskaźników NULL w tym obszarze.

Ponadto można też uzyskać listę kextów, które skonfigurowały politykę, zrzucając z pamięci strukturę **`_mac_policy_list`** , aktualizowaną po zarejestrowaniu każdej polityki.

Możesz też użyć narzędzia `xnoop`, aby zrzucić wszystkie polityki zarejestrowane w systemie:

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

Następnie zrzut wszystkich kontroli polityk można uzyskać za pomocą:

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

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Inicjalizacja MACF w XNU

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Wczesne uruchamianie i mac_policy_init()

- MACF jest inicjowany bardzo wcześnie. W `bootstrap_thread` (w kodzie startowym XNU), po `ipc_bootstrap`, XNU wywołuje `mac_policy_init()` (w `mac_base.c`).  
- `mac_policy_init()` inicjuje globalną `mac_policy_list` (tablicę lub listę gniazd na polityki) i konfiguruje w XNU infrastrukturę MAC (obowiązkowej kontroli dostępu).  
- Później wywoływana jest funkcja `mac_policy_initmach()`, która obsługuje rejestrowanie polityk po stronie jądra dla polityk wbudowanych lub dołączonych.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` i ładowanie „rozszerzeń zabezpieczeń”

- `mac_policy_initmach()` analizuje rozszerzenia jądra (kexty), które są wstępnie załadowane (lub znajdują się na liście „wstrzykiwania polityk”), i sprawdza w ich plikach Info.plist klucz `AppleSecurityExtension`.  
- Kexty, które deklarują `<key>AppleSecurityExtension</key>` (lub `true`) w pliku Info.plist, są uznawane za „rozszerzenia zabezpieczeń” — czyli takie, które implementują politykę MAC lub podłączają się do infrastruktury MACF.  
- Przykłady kextów Apple zawierających ten klucz to **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext** i inne, które zostały już wymienione.  
- Jądro dba o wczesne załadowanie tych kextów, a następnie podczas rozruchu wywołuje ich procedury rejestracji (za pośrednictwem `mac_policy_register`), dodając je do `mac_policy_list`.

  - Każdy moduł polityki (kext) udostępnia strukturę `mac_policy_conf` z zaczepami (`mpc_ops`) dla różnych operacji MAC (kontrole vnode, kontrole exec, aktualizacje etykiet itd.).  
  - Flagi czasu ładowania mogą zawierać `MPC_LOADTIME_FLAG_NOTLATE`, co oznacza „musi zostać załadowany wcześnie” (a więc późniejsze próby rejestracji zostaną odrzucone).  
  - Po zarejestrowaniu każdy moduł otrzymuje uchwyt i zajmuje miejsce w `mac_policy_list`.  
  - Gdy później wywoływany jest zaczep MAC (na przykład przy dostępie do vnode, operacji exec itd.), MACF iteruje po wszystkich zarejestrowanych politykach, aby podejmować wspólne decyzje.

- W szczególności **AMFI** (Apple Mobile File Integrity) jest takim rozszerzeniem zabezpieczeń. Jego plik Info.plist zawiera `AppleSecurityExtension`, oznaczający go jako politykę zabezpieczeń. 
- Podczas rozruchu jądra mechanizm ładowania jądra zapewnia, że „polityka zabezpieczeń” (AMFI itd.) jest już aktywna, zanim zaczną od niej zależeć liczne podsystemy. Na przykład jądro „przygotowuje się do nadchodzących zadań, ładując … politykę zabezpieczeń, w tym AppleMobileFileIntegrity (AMFI), Sandbox i politykę Quarantine”. 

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

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>Zależność od KPI i com.apple.kpi.dsep w kextach polityk MAC

Podczas pisania kexta korzystającego z frameworka MAC (tj. wywołującego `mac_policy_register()` itd.) należy zadeklarować zależności od KPI (interfejsów programistycznych jądra), aby linker kextów (kxld) mógł rozpoznać te symbole. Aby więc zadeklarować, że `kext` zależy od MACF, trzeba wskazać to w pliku `Info.plist`, dodając `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`); kext będzie wtedy odwoływał się do symboli takich jak `mac_policy_register`, `mac_policy_unregister` oraz wskaźniki funkcji zaczepów MAC. Aby je rozpoznać, należy wymienić `com.apple.kpi.dsep` jako zależność.

Przykładowy fragment Info.plist (wewnątrz pliku .kext):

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



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>MACF w nowoczesnych wydaniach macOS

We współczesnym macOS do zasad bezpieczeństwa Apple zwykle nie należy podchodzić jak do luźnych, samodzielnych pakietów `.kext`. Od **macOS 11** rozszerzenia jądra są łączone w **kolekcje jądra**; na urządzeniach z **Apple Silicon** nie ma osobnej kolekcji **SystemKC**, a kexty innych firm można załadować dopiero po wbudowaniu ich do **pomocniczej kolekcji jądra (AuxKC)** i ponownym uruchomieniu komputera. W przypadku badań MACF oznacza to, że wbudowane zasady, takie jak **Sandbox**, **AMFI**, **AppleSystemPolicy**, **CoreTrust** czy **Quarantine** , zwykle łatwiej wyliczyć za pomocą `kmutil` niż przestarzałych narzędzi, takich jak `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Na urządzeniach z Apple Silicon, jeśli rozszerzenia kext związanych z bezpieczeństwem nie ma w BootKC, sprawdź AuxKC. Zwykle jest to bardziej przydatne niż szukanie samodzielnego pakietu w `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>Wywołania zwrotne MACF

Wywołania zwrotne MACF często znajdują się w kodzie z blokami warunkowymi **`#if CONFIG_MAC`** . Ponadto wewnątrz tych bloków można znaleźć wywołania `mac_proc_check*`, które wywołują MACF, aby **sprawdzić uprawnienia** do wykonania określonych działań. Ponadto format wywołań zwrotnych MACF jest następujący: **`mac_<object>_<opType>_opName`**.

Obiekt jest jednym z następujących: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` ma zwykle wartość check, która służy do zezwalania na działanie lub jego blokowania. Można jednak również znaleźć `notify`, które pozwala kextowi zareagować na dane działanie.

Przykład można znaleźć w [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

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

Następnie można znaleźć kod `mac_file_check_mmap` w [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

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

Wywołuje on makro `MAC_CHECK`, którego kod można znaleźć w [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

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

Makro to przechodzi przez zarejestrowane zasady i łączy ich wyniki za pomocą `mac_error_select()`. Zerowa wartość zwracana przez późniejszą kontrolę nie może unieważnić wcześniejszej odmowy; jeśli kilka zasad odmawia, funkcja wybiera błąd według priorytetu (na przykład `EACCES` przed `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Pamiętaj jednak, że nie wszystkie wywołania zwrotne MACF służą wyłącznie do blokowania działań. Na przykład `mac_priv_grant` wywołuje makro [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), które przyznaje żądane uprawnienie, jeśli którakolwiek z zasad zwróci 0:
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

Wywołania te służą do sprawdzania i przyznawania (dziesiątek) **uprawnień** zdefiniowanych w [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Część kodu jądra wywołuje `priv_check_cred()` z pliku [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c), przekazując dane uwierzytelniające KAuth procesu oraz kod jednego z uprawnień, który wywoła `mac_priv_check`, aby sprawdzić, czy którakolwiek z zasad **odmawia** przyznania uprawnienia, a następnie wywoła `mac_priv_grant`, aby sprawdzić, czy którakolwiek z zasad przyznaje `privilege`.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Ten punkt przechwytywania umożliwia przechwytywanie wszystkich wywołań systemowych. W pliku `bsd/dev/[i386|arm]/systemcalls.c` można znaleźć deklarację funkcji [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), zawierającej następujący kod:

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

Kod sprawdza w **masce bitowej** procesu wywołującego, czy bieżące wywołanie systemowe powinno wywołać `mac_proc_check_syscall_unix`. Dzieje się tak dlatego, że wywołania systemowe są wykonywane tak często, że warto uniknąć wywoływania `mac_proc_check_syscall_unix` za każdym razem.

Należy zauważyć, że funkcja `proc_set_syscall_filter_mask()`, która ustawia maskę bitową wywołań systemowych w procesie, jest wywoływana przez Sandbox w celu ustawienia masek dla procesów działających w sandboxie.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Wywołania systemowe MACF dostępne dla użytkownika

Za pomocą niektórych wywołań systemowych zdefiniowanych w [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151) można komunikować się z MACF:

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

W przypadku analizy wstecznej pod kątem wykorzystania luk **`__mac_syscall`** nadal jest jednym z najlepszych punktów wejścia z poziomu przestrzeni użytkownika. Przekazuje **nazwę polityki** (na przykład `"Sandbox"` lub `"AMFI"`), **selektor/kod specyficzny dla polityki** oraz wskaźnik do **nieprzejrzystego bloku argumentów** , który zostanie obsłużony przez `mpo_policy_syscall`. Jest to bardzo przydatne przy analizowaniu niezudokumentowanych operacji najpierw z poziomu przestrzeni użytkownika, a dopiero później przechodzeniu do implementacji w jądrze. Sandbox często korzysta z niego za pośrednictwem `__sandbox_ms`, a AMFI używa tego samego mechanizmu do podejmowania decyzji dotyczących polityki dyld.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Praktyczne uwagi dotyczące badań nad wykorzystaniem luk

Najnowsze błędy w macOS rzadko polegają na bezpośrednim „złamaniu MACF”. Zamiast tego zazwyczaj wykorzystują **rozbieżność między decyzją MACF / Sandbox / TCC a późniejszym działaniem wykonywanym z podwyższonymi uprawnieniami**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Atrybuty uruchamiania specyficzne dla polityki jako dane wejściowe MACF

`posix_spawnattr_setmacpolicyinfo_np()` dołącza nazwę polityki i nieprzejrzyste bajty do żądania `posix_spawn()`. XNU wyszukuje te bajty na podstawie `mpc_name` każdej zarejestrowanej polityki i przekazuje je do jej procedury obsługi etykietowania przy uruchamianiu; procedura obsługi ograniczeń uruchamiania również odczytuje odpowiadające im bajty. Jest to odrębna od `__mac_syscall` ścieżka danych wejściowych MACF kontrolowana przez atakującego. Sprawdź, czy polityka traktuje te bajty jako *dodatkowe ograniczenie* , czy pozwala im zastąpić istniejącą politykę procesu nadrzędnego lub pliku wykonywalnego.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

W kontrolowanym teście rozpocznij od procesu nadrzędnego z ograniczeniami, a następnie uruchom ten sam proces potomny **bez** atrybutu specyficznego dla polityki i **z** nim. Porównaj efektywny dostęp procesu potomnego do zasobu, z którego proces nadrzędny nie może korzystać; samo pomyślne uruchomienie nie dowodzi przekroczenia granicy zabezpieczeń.<sup>[[12]](#references)[[13]](#references)</sup>

Podczas analizy wstecznej polityki prześledź `mpo_cred_label_update_execve` i `mpo_proc_check_launch_constraints`, a następnie sprawdź, czy wywołujący może przekazać atrybut.<sup>[[10]](#references)[[11]](#references)</sup> Historycznie AMFI akceptował przekazane ograniczenia uruchamiania zamiast wbudowanych; Sandbox mógł zastosować do procesu potomnego wskazany wbudowany profil zamiast zachowywać ograniczenia procesu nadrzędnego.<sup>[[13]](#references)[[12]](#references)</sup> Oba te zachowania zostały poprawione, więc nie zakładaj, że występują w obecnych systemach.<sup>[[13]](#references)[[12]](#references)</sup>

Zobacz [analizę ograniczeń uruchamiania](macos-launch-environment-constraints.md) dotyczącą AMFI oraz [debugowanie Sandbox](macos-sandbox/macos-sandbox-debug-and-bypass/), aby sprawdzić efektywną politykę procesu potomnego.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Sprawdzanie ścieżek przez brokera a rzeczywiste działanie z podwyższonymi uprawnieniami

Powtarzającym się schematem jest sytuacja, w której uprzywilejowany demon wykonuje **wstępne sprawdzenie w przestrzeni użytkownika** (na przykład `sandbox_check_by_audit_token()`) dla jednej wersji ścieżki, a następnie wykonuje właściwą operację uprzywilejowaną, używając **innej lub niekanonicznej ścieżki kontrolowanej przez atakującego**. Dobrym przykładem są niedawne badania nad `diskarbitrationd` / `storagekitd`: **przechodzenie między katalogami** w połączeniu z **podmianą dowiązań symbolicznych** pozwala atakującemu przejść walidację sandboxa demona, a następnie zamontować system plików w wrażliwych lokalizacjach, takich jak `~/Library/Application Support/com.apple.TCC`, zamieniając błąd w **ucieczkę z sandboxa**, **lokalne podniesienie uprawnień** lub **obejście TCC** , zależnie od wybranego punktu montowania.<sup>[[6]](#references)</sup>

Podczas audytu uprzywilejowanych brokerów dostępnych z sandboxa zacznij od wyszukania:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, funkcje pomocnicze do kanonikalizacji ścieżek
- uprzywilejowane operacje docelowe, takie jak `mount`, `rename`, `copyfile`, metody XPC narzędzi pomocniczych lub wszystko, co później jako root korzysta ze ścieżek kontrolowanych przez atakującego

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Zaufane procesy pośredniczące z prywatnymi uprawnieniami

Innym praktycznym podejściem jest unikanie bezpośredniego atakowania punktów zaczepienia MACF i zamiast tego wykorzystanie **zaufanego procesu** , który już ma uprawnienia niezbędne do przekroczenia granicy. Niedawne badania nad Safari/TCC są dobrym przykładem: interesującym prymitywem nie było „wyłączenie TCC w jądrze”, lecz modyfikacja lokalnej polityki/konfiguracji, aby proces podpisany przez Apple, mający uprawnienie **`com.apple.private.tcc.allow`** , wykonał wrażliwe działanie w Twoim imieniu.<sup>[[8]](#references)</sup> W praktyce celami audytu o wysokiej wartości są demony/aplikacje Apple łączące:

- **prywatne uprawnienia** lub zakres dostępu podobny do FDA
- zapisywalną konfigurację / bazę danych / punkt montowania / plik polityki
- późniejszą wrażliwą operację kontrolowaną przez **Sandbox**, **AMFI**, **TCC** lub inną politykę MACF

W celu dokładniejszej analizy konkretnego produktu zapoznaj się ze specjalnymi stronami poświęconymi [Sandboxowi w macOS](macos-sandbox/README.md) i [TCC w macOS](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [XNU — `security/mac_policy.h` (pełny wektor operacji polityki MACF)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (makra `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (kody uprawnień używane przez `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [Wywołanie systemowe AMFI (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Odkrywanie luk w zabezpieczeniach Apple: audyt diskarbitrationd i storagekitd, część 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — narzędzie do przeglądania odwołań w XNU](https://newosxbook.com/xxr/index.php)
- [8] [Nowa luka w zabezpieczeniach macOS „HM Surf” może prowadzić do nieautoryzowanego dostępu do danych (blog Microsoft Security)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — ustawianie atrybutu polityki posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — obsługa atrybutów etykiety exec specyficznych dla polityki](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — obsługa polityki ograniczeń uruchamiania](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Ucieczka z piaskownicy Apple przez uruchomienie pliku wykonywalnego](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Omijanie ograniczeń uruchamiania w macOS](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
