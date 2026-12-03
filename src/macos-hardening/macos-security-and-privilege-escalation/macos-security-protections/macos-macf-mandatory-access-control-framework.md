# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

**MACF** — це скорочення від **Mandatory Access Control Framework**, системи безпеки, вбудованої в операційну систему для захисту комп’ютера. Вона встановлює **суворі правила щодо того, хто або що може отримувати доступ до певних частин системи**, як-от файлів, програм і системних ресурсів. Автоматично забезпечуючи дотримання цих правил, MACF гарантує, що лише авторизовані користувачі й процеси можуть виконувати певні дії, знижуючи ризик несанкціонованого доступу або зловмисних дій.

Зауважте, що MACF насправді не ухвалює жодних рішень, а лише **перехоплює** дії; рішення залишає за **модулями політик** (розширеннями ядра), які викликає, як-от `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` і `mcxalr.kext`.

- Політика може застосовувати обмеження (повертати ненульове значення для певної операції).
- Політика може здійснювати моніторинг (повертати 0, щоб не заперечувати, а використовувати перехоплення для виконання певних дій).
- Статична політика MACF встановлюється під час завантаження й НІКОЛИ не видаляється.
- Динамічна політика MACF встановлюється KEXT (kextload) і теоретично може бути вивантажена командою kextunload.
- В iOS дозволені лише статичні політики, а в macOS — статичні й динамічні.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Послідовність дій

1. Процес виконує системний виклик/пастку Mach.
2. У ядрі викликається відповідна функція.
3. Функція викликає MACF.
4. MACF перевіряє модулі політик, які у своїй політиці запросили перехоплення цієї функції.
5. MACF викликає відповідні політики.
6. Політики вказують, чи дозволяють вони цю дію, чи забороняють її.

> [!CAUTION]
> Лише Apple може використовувати KPI MAC Framework.

Зазвичай функції, що перевіряють дозволи за допомогою MACF, викликають макрос `MAC_CHECK`. Наприклад, у разі системного виклику для створення сокета буде викликано функцію `mac_socket_check_create`, яка викликає `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. Крім того, макрос `MAC_CHECK` визначено в security/mac_internal.h так:<sup>[[3]](#references)</sup>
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

Якщо замінити `check` на `socket_check_create`, а `args...` на `(cred, domain, type, protocol)`, отримаємо:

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

Розгортання допоміжних макросів показує фактичний потік керування:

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

Іншими словами, `MAC_CHECK(socket_check_create, ...)` спочатку проходить статичні політики, за потреби блокує доступ і перебирає динамічні політики, генерує проби DTrace навколо кожного перехоплювача й зводить код повернення кожного перехоплювача до єдиного результату `error` за допомогою `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Мітки

У MACF використовуються **мітки** , якими потім послуговуються політики, перевіряючи, чи слід надати певний доступ. Код оголошення структури міток можна [знайти тут](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), яка потім використовується всередині **`struct ucred`** у [**цьому місці**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), у частині **`cr_label`** . Мітка містить прапорці та певну кількість **слотів** , які можуть використовуватися **політиками MACF для виділення вказівників**. Наприклад, Sandbox вказуватиме на профіль контейнера.

## <span class="translation-source-anchor" id="macf-policies"></span>Політики MACF

Політика MACF визначає **правила й умови, які застосовуються під час певних операцій ядра**.

Розширення ядра може налаштувати структуру `mac_policy_conf`, а потім зареєструвати її, викликавши `mac_policy_register`. Звідси [тут](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

Розширення ядра, що налаштовують ці політики, легко виявити, перевіривши виклики `mac_policy_register`. Крім того, аналіз дизасембльованого коду розширення також дає змогу знайти використовувану структуру `mac_policy_conf`.

Зауважте, що політики MACF можна також реєструвати й скасовувати **динамічно**.

Одне з основних полів `mac_policy_conf` — це **`mpc_ops`**. У цьому полі зазначено, які операції цікавлять політику. Їх сотні, тому можна обнулити всі елементи, а потім вибрати лише ті, які потрібні політиці. Звідси [тут](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

MACF викликає майже всі перехоплювачі у відповідь на перехоплення однієї з цих операцій. Однак перехоплювачі **`mpo_policy_*`** є винятком: `mpo_hook_policy_init()` — це функція зворотного виклику, яка викликається під час реєстрації (тобто після `mac_policy_register()`), а `mpo_hook_policy_initbsd()` викликається під час пізньої реєстрації, коли підсистема BSD належним чином ініціалізується.

Крім того, перехоплювач **`mpo_policy_syscall`** може бути зареєстрований будь-яким kext, щоб надати приватний **інтерфейс** викликів у стилі **ioctl**. Тоді клієнт користувача зможе викликати `mac_syscall` (#381), указавши як параметри **назву політики** , ціле число **коду** та необов’язкові **аргументи**.\
Наприклад, **`Sandbox.kext`** часто це використовує.

Перевіривши **`__DATA.__const*`** kext, можна визначити структуру `mac_policy_ops`, що використовується під час реєстрації політики. Її можна знайти, оскільки її вказівник розташований за певним зміщенням усередині `mpo_policy_conf`, а також за кількістю нульових вказівників у цій ділянці.

Крім того, можна отримати список kext, які налаштували політику, вивантаживши з пам’яті структуру **`_mac_policy_list`** , що оновлюється під час реєстрації кожної політики.

Також можна скористатися інструментом `xnoop`, щоб вивантажити список усіх зареєстрованих у системі політик:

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

А потім вивантажити всі перевірки політик за допомогою:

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

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Ініціалізація MACF в XNU

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Раннє завантаження та mac_policy_init()

- MACF ініціалізується дуже рано. У `bootstrap_thread` (у коді запуску XNU), після `ipc_bootstrap`, XNU викликає `mac_policy_init()` (у `mac_base.c`).  
- `mac_policy_init()` ініціалізує глобальний `mac_policy_list` (масив або список слотів політик) і налаштовує інфраструктуру MAC (обов’язкового контролю доступу) в XNU.  
- Пізніше викликається `mac_policy_initmach()`, яка обробляє реєстрацію політик на рівні ядра для вбудованих або пакетних політик.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` і завантаження «розширень безпеки»

- `mac_policy_initmach()` перевіряє попередньо завантажені розширення ядра (kext) (або ті, що містяться у списку «впровадження політик»), переглядаючи їхні файли Info.plist на наявність ключа `AppleSecurityExtension`.  
- Kext, у чиїх файлах Info.plist указано `<key>AppleSecurityExtension</key>` (або `true`), вважаються «розширеннями безпеки» — тобто такими, що реалізують політику MAC або під’єднуються до інфраструктури MACF.  
- Приклади kext Apple із цим ключем: **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext** та інші, як ви вже зазначали.  
- Ядро забезпечує раннє завантаження цих kext, а потім під час запуску викликає їхні процедури реєстрації (через `mac_policy_register`), додаючи їх до `mac_policy_list`.

  - Кожен модуль політики (kext) надає структуру `mac_policy_conf` із хуками (`mpc_ops`) для різних операцій MAC (перевірки vnode, перевірки виконання, оновлення міток тощо).  
  - Прапорці часу завантаження можуть містити `MPC_LOADTIME_FLAG_NOTLATE`, що означає «має бути завантажено рано» (тому спроби пізньої реєстрації відхиляються).  
  - Після реєстрації кожен модуль отримує дескриптор і займає слот у `mac_policy_list`.  
  - Коли пізніше викликається хук MAC (наприклад, для доступу до vnode, виконання тощо), MACF перебирає всі зареєстровані політики, щоб ухвалити спільне рішення.

- Зокрема, **AMFI** (Apple Mobile File Integrity) є таким розширенням безпеки. У його файлі Info.plist є `AppleSecurityExtension`, що позначає його як політику безпеки. 
- Під час завантаження ядра логіка завантаження гарантує, що «політика безпеки» (AMFI тощо) вже активна до того, як на неї почнуть покладатися багато підсистем. Наприклад, ядро «заздалегідь готується до подальших завдань, завантажуючи … політику безпеки, зокрема AppleMobileFileIntegrity (AMFI), Sandbox і політику Quarantine». 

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

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>Залежність від KPI та com.apple.kpi.dsep у kext політик MAC

Під час написання kext, що використовує фреймворк MAC (тобто викликає `mac_policy_register()` тощо), потрібно оголосити залежності від KPI (інтерфейсів програмування ядра), щоб компонувальник kext (kxld) міг знайти ці символи. Отже, щоб оголосити, що `kext` залежить від MACF, потрібно вказати це у файлі `Info.plist` за допомогою `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`), після чого kext посилатиметься на такі символи, як `mac_policy_register`, `mac_policy_unregister` і вказівники на функції хуків MAC. Щоб ці символи вдалося знайти, потрібно вказати `com.apple.kpi.dsep` як залежність.

Приклад фрагмента Info.plist (усередині вашого .kext):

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



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>MACF у сучасних версіях macOS

У сучасній macOS до політик безпеки Apple зазвичай не варто підходити як до окремих розрізнених пакетів `.kext`. Починаючи з **macOS 11**, розширення ядра компонуються в **колекції ядра**; на **Apple Silicon** окремої **SystemKC** немає, а сторонні kext можна завантажити лише після їх додавання до **допоміжної колекції ядра (AuxKC)** та перезавантаження. Для дослідження MACF це означає, що вбудовані політики, як-от **Sandbox**, **AMFI**, **AppleSystemPolicy**, **CoreTrust** або **Quarantine** , зазвичай простіше перелічити за допомогою `kmutil`, ніж застарілими інструментами на кшталт `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> На Apple Silicon, якщо розширення ядра безпеки немає в BootKC, перевірте AuxKC. Зазвичай це корисніше, ніж шукати окремий пакет у `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>Виклики MACF

Виклики до MACF часто можна знайти в коді в умовних блоках **`#if CONFIG_MAC`** . Крім того, у цих блоках можна знайти виклики `mac_proc_check*`, які звертаються до MACF, щоб **перевірити дозволи** на виконання певних дій. Крім того, формат викликів MACF такий: **`mac_<object>_<opType>_opName`**.

Об’єкт належить до одного з таких типів: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` зазвичай дорівнює check; це значення використовуватиметься, щоб дозволити або заборонити дію. Однак також можна зустріти `notify`, що дає змогу kext реагувати на відповідну дію.

Приклад можна знайти в [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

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

Потім можна знайти код `mac_file_check_mmap` у [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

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

Він викликає макрос `MAC_CHECK`, код якого можна знайти в [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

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

Цей код перебирає зареєстровані політики й об’єднує результати за допомогою `mac_error_select()`. Нульове значення, повернуте під час пізнішої перевірки, не може скасувати попередню відмову; якщо відмову повертають кілька політик, функція вибирає помилку за пріоритетом (наприклад, `EACCES` має пріоритет над `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Однак пам’ятайте, що не всі виклики MACF використовуються лише для заборони дій. Наприклад, `mac_priv_grant` викликає макрос [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), який надає запитаний привілей, якщо будь-яка політика повертає 0:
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

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check і priv_grant

Ці виклики призначені для перевірки та надання десятків **привілеїв** , визначених у [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Деякий код ядра викликає `priv_check_cred()` з [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c), передаючи облікові дані KAuth процесу та код одного з привілеїв; цей код викликає `mac_priv_check`, щоб з’ясувати, чи якась політика **забороняє** надання привілею, а потім викликає `mac_priv_grant`, щоб перевірити, чи надає якась політика `privilege`.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Цей хук дає змогу перехоплювати всі системні виклики. У `bsd/dev/[i386|arm]/systemcalls.c` можна побачити оголошену функцію [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), яка містить такий код:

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

Він перевіряє **бітову маску** процесу, що викликає функцію, і з’ясовує, чи має поточний системний виклик звернутися до `mac_proc_check_syscall_unix`. Це зроблено тому, що системні виклики відбуваються дуже часто, тож доцільно не викликати `mac_proc_check_syscall_unix` щоразу.

Зверніть увагу, що функцію `proc_set_syscall_filter_mask()`, яка задає бітову маску системних викликів у процесі, викликає Sandbox, щоб встановити маски для процесів у пісочниці.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Системні виклики MACF, доступні ззовні

Взаємодіяти з MACF можна за допомогою деяких системних викликів, визначених у [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151):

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

Для реверс-аналізу з метою пошуку вразливостей **`__mac_syscall`** і досі є однією з найкращих точок входу з користувацького простору. Він передає **назву політики** (наприклад, `"Sandbox"` або `"AMFI"`), **селектор/код, специфічний для політики**, а також вказівник на **непрозорий блок аргументів** , який оброблятиме `mpo_policy_syscall`. Це дуже корисно, коли спочатку досліджують недокументовані операції з користувацького простору, а вже потім переходять до їхньої реалізації в ядрі. Sandbox зазвичай звертається до нього через `__sandbox_ms`, а AMFI використовує той самий механізм для ухвалення рішень щодо політик dyld.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Практичні нотатки з дослідження вразливостей

Уразливості macOS останнім часом рідко безпосередньо «ламають MACF». Натомість зазвичай експлуатується **розсинхронізація між рішенням MACF / Sandbox / TCC і привілейованою дією, що відбувається згодом**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Атрибути запуску, специфічні для політики, як вхідні дані MACF

`posix_spawnattr_setmacpolicyinfo_np()` додає до запиту `posix_spawn()` назву політики та непрозорі байти. XNU шукає ці байти за `mpc_name` кожної зареєстрованої політики й передає їх відповідному обробнику мітки виконання; обробник обмежень запуску також читає відповідні байти. Це окремий шлях передавання керованих зловмисником вхідних даних до MACF, відмінний від `__mac_syscall`. Перевірте, чи політика трактує ці байти як *додаткове обмеження* , чи дозволяє їм замінити наявну політику батьківського процесу або виконуваного файла.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Для контрольованої перевірки візьміть обмежений батьківський процес і запустіть той самий дочірній процес **без** і **з** атрибутом, специфічним для політики. Порівняйте ефективний доступ дочірнього процесу до ресурсу, яким батьківський процес не може користуватися; сам факт успішного запуску не доводить, що межу безпеки було порушено.<sup>[[12]](#references)[[13]](#references)</sup>

Під час реверс-аналізу політики простежте `mpo_cred_label_update_execve` і `mpo_proc_check_launch_constraints`, а потім перевірте, чи може викликач передати цей атрибут.<sup>[[10]](#references)[[11]](#references)</sup> Історично AMFI приймала передані обмеження запуску замість вбудованих; Sandbox могла застосувати до дочірнього процесу іменований вбудований профіль, а не зберегти обмеження батьківського процесу.<sup>[[13]](#references)[[12]](#references)</sup> Обидві поведінки було виправлено, тож не припускайте, що будь-яка з них можлива в сучасних системах.<sup>[[13]](#references)[[12]](#references)</sup>

Див. [аналіз обмежень запуску](macos-launch-environment-constraints.md) щодо AMFI та [налагодження Sandbox](macos-sandbox/macos-sandbox-debug-and-bypass/) для перевірки ефективної політики дочірнього процесу.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Перевірки шляхів брокером проти реальної привілейованої дії

Типовий сценарій: привілейована служба виконує **попередню перевірку в користувацькому просторі** (наприклад, `sandbox_check_by_audit_token()`) для однієї версії шляху, а потім виконує фактичну привілейовану операцію з **іншим або неканонічним шляхом, контрольованим зловмисником**. Нещодавні дослідження `diskarbitrationd` / `storagekitd` — вдалий приклад: **вихід за межі каталогу** разом із **підміною символічних посилань** дають змогу зловмиснику пройти перевірку Sandbox служби, а потім змонтувати файлову систему поверх чутливих розташувань, як-от `~/Library/Application Support/com.apple.TCC`, перетворивши вразливість на **вихід із пісочниці**, **локальне підвищення привілеїв** або **обхід TCC** — залежно від вибраної точки монтування.<sup>[[6]](#references)</sup>

Під час аудиту root-брокерів, доступних із пісочниці, спершу шукайте:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, допоміжні засоби канонізації шляхів
- привілейовані операції, як-от `mount`, `rename`, `copyfile`, методи XPC допоміжних інструментів або будь-що, що згодом працює зі шляхами, контрольованими зловмисником, від імені root

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Довірені посередники з приватними ентайтлментами

Ще один практичний підхід — не атакувати безпосередньо хуки MACF, а натомість зловживати **довіреним процесом** , який уже має права, потрібні для перетину межі. Нещодавні дослідження Safari/TCC — вдалий приклад: цікавою примітивою було не «вимкнути TCC у ядрі», а змінити локальну політику/конфігурацію, щоб процес, підписаний Apple і наділений **`com.apple.private.tcc.allow`** , виконав від вашого імені чутливу дію.<sup>[[8]](#references)</sup> На практиці цінними цілями для аудиту є демони/програми Apple, які поєднують:

- **приватні ентайтлменти** або рівень доступу, подібний до FDA
- файл конфігурації / база даних / точка монтування / файл політики з можливістю запису
- подальшу чутливу операцію, контрольовану **Sandbox**, **AMFI**, **TCC** або іншою політикою MACF

Щоб детальніше дослідити реверс-інжиніринг конкретних продуктів, перегляньте окремі сторінки про [пісочницю macOS](macos-sandbox/README.md) і [TCC у macOS](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [XNU — `security/mac_policy.h` (повний вектор операцій політик MACF)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (макроси `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (коди привілеїв, що використовуються у `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [Системний виклик AMFI (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Виявлення вразливостей Apple: аудит diskarbitrationd і storagekitd, частина 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — інструмент перехресного пошуку в XNU](https://newosxbook.com/xxr/index.php)
- [8] [Нова вразливість macOS «HM Surf» може призвести до несанкціонованого доступу до даних (блог Microsoft Security)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — встановлювач атрибутів політики posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — диспетчеризація атрибутів міток exec для конкретних політик](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — диспетчеризація політик обмежень запуску](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Вихід із пісочниці Apple шляхом запуску виконуваного файла](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Обхід обмежень запуску в macOS](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
