# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

**MACF** ni kifupi cha **Mandatory Access Control Framework** (Mfumo wa Udhibiti wa Lazima wa Ufikiaji), mfumo wa usalama uliojengewa ndani ya mfumo endeshi ili kusaidia kulinda kompyuta yako. Hufanya kazi kwa kuweka **kanuni kali kuhusu nani au nini kinachoweza kufikia sehemu fulani za mfumo**, kama vile faili, programu na rasilimali za mfumo. Kwa kutekeleza kanuni hizi kiotomatiki, MACF huhakikisha kuwa watumiaji na michakato iliyoidhinishwa pekee ndiyo inayoweza kutekeleza vitendo mahususi, na hivyo kupunguza hatari ya ufikiaji usioidhinishwa au shughuli hasidi.

Kumbuka kuwa MACF haifanyi maamuzi hasa; **hunasa** tu vitendo na kuacha maamuzi kwa **moduli za sera** (viendelezi vya kernel) inazoziita, kama vile `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` na `mcxalr.kext`.

- Sera inaweza kutekeleza vizuizi (kurudisha 0 au thamani isiyo sifuri kwa operesheni fulani)
- Sera inaweza kufuatilia (kurudisha 0 ili isipinge, lakini itumie ndoano kufanya jambo fulani)
- Sera tuli ya MACF husakinishwa wakati wa kuwasha mfumo na HAITAONDOLEWA KAMWE
- Sera badilifu ya MACF husakinishwa na KEXT (kextload) na kinadharia inaweza kuondolewa kwa kextunload
- Katika iOS, sera tuli pekee ndizo zinazoruhusiwa, na katika macOS, sera tuli na badilifu.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Mtiririko

1. Mchakato hutekeleza syscall/mach trap
2. Chaguo za kukokotoa husika huitwa ndani ya kernel
3. Chaguo za kukokotoa huiita MACF
4. MACF hukagua moduli za sera zilizoomba kunasa chaguo hilo la kukokotoa katika sera zao
5. MACF huita sera husika
6. Sera huonyesha ikiwa zinaruhusu au zinakataa kitendo hicho

> [!CAUTION]
> Apple pekee ndiyo inaweza kutumia MAC Framework KPI.

Kwa kawaida chaguo za kukokotoa zinazokagua ruhusa kwa kutumia MACF huita makro `MAC_CHECK`. Kwa mfano, katika syscall ya kuunda soketi, ambayo huita chaguo la kukokotoa `mac_socket_check_create`, nalo huita `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. Zaidi ya hayo, makro `MAC_CHECK` imefafanuliwa katika security/mac_internal.h kama ifuatavyo:<sup>[[3]](#references)</sup>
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

Kugeuza `check` kuwa `socket_check_create` na `args...` kuwa `(cred, domain, type, protocol)` hukupa:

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

Kupanua makro saidizi huonyesha mtiririko halisi wa udhibiti:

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

Kwa maneno mengine, `MAC_CHECK(socket_check_create, ...)` hupitia kwanza sera tuli, kisha hufunga kwa masharti na kupitia sera badilifu, hutoa probe za DTrace kuzunguka kila hook, na kujumuisha msimbo wa kurejesha wa kila hook kuwa matokeo moja ya `error` kupitia `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Lebo

MACF hutumia **lebo** ambazo sera hutumia kuangalia kama zinapaswa kuruhusu ufikiaji fulani au la. Msimbo wa tangazo la muundo wa lebo unaweza [kupatikana hapa](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), ambao kisha hutumika ndani ya **`struct ucred`** katika [**hapa**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86) kwenye sehemu ya **`cr_label`** . Lebo ina bendera na idadi fulani ya **nafasi** ambazo zinaweza kutumiwa na **sera za MACF kutenga viashiria**. Kwa mfano, Sandbox huelekeza kwenye wasifu wa kontena

## <span class="translation-source-anchor" id="macf-policies"></span>Sera za MACF

Sera ya MACF hufafanua **sheria na masharti yatakayotumika katika shughuli fulani za kernel**.

Kiendelezi cha kernel kinaweza kusanidi muundo wa `mac_policy_conf` na kisha kukisajili kwa kuita `mac_policy_register`. Kutoka [hapa](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

Ni rahisi kutambua viendelezi vya kernel vinavyosanidi sera hizi kwa kuangalia miito ya `mac_policy_register`. Zaidi ya hayo, kukagua disassembly ya kiendelezi pia kunaweza kusaidia kupata muundo wa `mac_policy_conf` uliotumika.

Kumbuka kuwa sera za MACF zinaweza kusajiliwa na kufutwa usajili pia **kwa nguvu**.

Mojawapo ya sehemu kuu za `mac_policy_conf` ni **`mpc_ops`**. Sehemu hii hubainisha ni shughuli zipi zinazohusu sera. Kuna mamia ya shughuli hizo, kwa hiyo inawezekana kuweka maingizo yote kuwa sifuri na kisha kuchagua yale tu ambayo sera inahitaji. Kutoka [hapa](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

Takriban hook zote zitaitwa tena na MACF wakati mojawapo ya shughuli hizo zinaponaswa. Hata hivyo, hook za **`mpo_policy_*`** ni tofauti, kwa sababu `mpo_hook_policy_init()` ni callback inayoitwa wakati wa usajili (kwa hiyo baada ya `mac_policy_register()`), na `mpo_hook_policy_initbsd()` huitwa wakati wa usajili wa hatua za mwisho, mara tu mfumo mdogo wa BSD unapoanzishwa ipasavyo.

Zaidi ya hayo, hook ya **`mpo_policy_syscall`** inaweza kusajiliwa na kext yoyote ili kufichua **ioctl** ya faragha kama **kiolesura** cha mwito. Kisha, mteja wa user client ataweza kuita `mac_syscall` (#381), akibainisha kama vigezo **jina la sera** , **msimbo** wa nambari kamili na **hoja** za hiari.\
Kwa mfano, **`Sandbox.kext`** hutumia hii mara nyingi.

Kwa kukagua **`__DATA.__const*`** ya kext, inawezekana kutambua muundo wa `mac_policy_ops` uliotumika wakati wa kusajili sera. Unaweza kuupata kwa sababu kiashiria chake kiko kwenye nafasi fulani ndani ya `mpo_policy_conf`, na pia kwa kuangalia idadi ya viashiria NULL katika eneo hilo.

Zaidi ya hayo, inawezekana pia kupata orodha ya kext ambazo zimesanidi sera kwa kutupa kutoka kwenye kumbukumbu muundo wa **`_mac_policy_list`** , ambao husasishwa kila sera inaposajiliwa.

Unaweza pia kutumia zana ya `xnoop` kutupa sera zote zilizosajiliwa kwenye mfumo:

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

Kisha tupa ukaguzi wote wa sera ya ukaguzi kwa kutumia:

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

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Uanzishaji wa MACF katika XNU

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Uanzishaji wa awali na mac_policy_init()

- MACF huanzishwa mapema sana. Katika `bootstrap_thread` (kwenye msimbo wa kuanzisha wa XNU), baada ya `ipc_bootstrap`, XNU huita `mac_policy_init()` (katika `mac_base.c`).  
- `mac_policy_init()` huanzisha `mac_policy_list` ya kimataifa (safu au orodha ya nafasi za sera) na kusanidi miundombinu ya MAC (Udhibiti wa Ufikiaji wa Lazima) ndani ya XNU.  
- Baadaye, `mac_policy_initmach()` huitwa ili kushughulikia upande wa kernel wa usajili wa sera zilizojengewa ndani au zilizofungashwa.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` na upakiaji wa “viendelezi vya usalama”

- `mac_policy_initmach()` huchunguza viendelezi vya kernel (kexts) vilivyopakiwa mapema (au vilivyo kwenye orodha ya “uingizaji wa sera”) na kukagua Info.plist zake ili kutafuta ufunguo wa `AppleSecurityExtension`.  
- Kexts zinazotangaza `<key>AppleSecurityExtension</key>` (au `true`) katika Info.plist zao huchukuliwa kuwa “viendelezi vya usalama” — yaani, vinavyotekeleza sera ya MAC au kuunganishwa na miundombinu ya MACF.  
- Mifano ya kexts za Apple zenye ufunguo huo ni pamoja na **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext**, miongoni mwa nyingine (kama ulivyoorodhesha tayari).  
- Kernel huhakikisha kexts hizo zinapakiwa mapema, kisha huita taratibu zake za usajili (kupitia `mac_policy_register`) wakati wa kuwasha, na kuziongeza kwenye `mac_policy_list`.

  - Kila moduli ya sera (kext) hutoa muundo wa `mac_policy_conf`, wenye hooks (`mpc_ops`) za shughuli mbalimbali za MAC (ukaguzi wa vnode, ukaguzi wa utekelezaji, masasisho ya lebo, n.k.).  
  - Bendera za muda wa kupakia zinaweza kujumuisha `MPC_LOADTIME_FLAG_NOTLATE`, inayomaanisha “lazima ipakie mapema” (hivyo majaribio ya usajili wa kuchelewa hukataliwa).  
  - Baada ya kusajiliwa, kila moduli hupata kishikio na kuchukua nafasi katika `mac_policy_list`.  
  - Hook ya MAC inapoitiswa baadaye (kwa mfano, ufikiaji wa vnode, utekelezaji, n.k.), MACF huzungukia sera zote zilizosajiliwa ili kufanya maamuzi ya pamoja.

- Hasa, **AMFI** (Apple Mobile File Integrity) ni kiendelezi kama hicho cha usalama. Info.plist yake ina `AppleSecurityExtension`, inayoitambulisha kama sera ya usalama. 
- Kama sehemu ya kuwasha kernel, mantiki ya upakiaji wa kernel huhakikisha kuwa “sera ya usalama” (AMFI, n.k.) tayari inatumika kabla ya mifumo mingi kuitegemea. Kwa mfano, kernel “hujiandaa kwa kazi zijazo kwa kupakia … sera ya usalama, ikijumuisha AppleMobileFileIntegrity (AMFI), Sandbox na sera ya Quarantine.” 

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

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>Utegemezi wa KPI na com.apple.kpi.dsep katika kexts za sera ya MAC

Unapoandika kext inayotumia mfumo wa MAC (yaani, inayoita `mac_policy_register()`, n.k.), lazima utangaze utegemezi wa KPIs (Miingiliano ya Utayarishaji wa Kernel) ili kiunganishi cha kext (kxld) kiweze kutatua alama hizo. KWA HIVYO, ili kutangaza kuwa `kext` inategemea MACF, unahitaji kubainisha hilo kwenye `Info.plist` kwa kutumia `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`); kisha kext itarejelea alama kama vile `mac_policy_register`, `mac_policy_unregister`, na viashiria vya vitendaji vya MAC hook. Ili kutatua alama hizo, lazima uorodheshe `com.apple.kpi.dsep` kama tegemezi.

Mfano wa kipande cha Info.plist (ndani ya .kext yako):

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



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>MACF katika matoleo ya kisasa ya macOS

Kwenye matoleo ya kisasa ya macOS, sera za usalama za Apple kwa kawaida hazishughulikiwi vyema kama vifurushi vya pekee vya `.kext`. Tangu **macOS 11**, viendelezi vya kernel huunganishwa katika **mkusanyiko wa kernel**; kwenye **Apple Silicon** hakuna **SystemKC** tofauti, na kext za wahusika wengine zinaweza kupakiwa tu baada ya kujengwa katika **Auxiliary Kernel Collection (AuxKC)** na kuwasha upya. Kwa utafiti wa MACF, hii inamaanisha kuwa sera zilizojengewa ndani kama vile **Sandbox**, **AMFI**, **AppleSystemPolicy**, **CoreTrust** au **Quarantine** kwa kawaida ni rahisi zaidi kuziorodhesha kwa kutumia `kmutil` kuliko zana zilizopitwa na wakati kama vile `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Kwenye Apple Silicon, ikiwa kext ya usalama haipo kwenye BootKC, angalia AuxKC inayofuata. Kwa kawaida hili huwa na manufaa zaidi kuliko kutafuta kifurushi cha pekee chini ya `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>Miito ya MACF

Ni kawaida kupata miito ya MACF iliyofafanuliwa katika msimbo kama vile vizuizi vya masharti vya **`#if CONFIG_MAC`** . Zaidi ya hayo, ndani ya vizuizi hivi unaweza kupata miito ya `mac_proc_check*` inayoiita MACF **kukagua ruhusa** za kutekeleza vitendo fulani. Zaidi ya hayo, muundo wa miito ya MACF ni: **`mac_<object>_<opType>_opName`**.

Kitu ni mojawapo ya hivi: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` kwa kawaida huwa ni check, ambayo hutumika kuruhusu au kukataa kitendo. Hata hivyo, unaweza pia kupata `notify`, ambayo huruhusu kext kuitikia kitendo husika.

Unaweza kupata mfano katika [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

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

Kisha, unaweza kupata msimbo wa `mac_file_check_mmap` katika [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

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

Ambayo huita makro ya `MAC_CHECK`, ambayo msimbo wake unaweza kupatikana katika [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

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

Hii hupitia sera zilizosajiliwa na kuunganisha matokeo yake kwa kutumia `mac_error_select()`. Thamani ya sifuri inayorejeshwa na ukaguzi wa baadaye haiwezi kubatilisha katazo la awali; sera kadhaa zikikataa, chaguo la kukokotoa huchagua hitilafu kulingana na kipaumbele (kwa mfano, `EACCES` kabla ya `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Hata hivyo, kumbuka kwamba si miito yote ya MACF inayotumika kukataa vitendo pekee. Kwa mfano, `mac_priv_grant` huita makro ya [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), ambayo itatoa fursa iliyoombwa ikiwa sera yoyote itajibu kwa 0:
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

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check na priv_grant

Miito hii imekusudiwa kukagua na kutoa (makumi ya) **fursa** zilizofafanuliwa katika [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Baadhi ya msimbo wa kernel huita `priv_check_cred()` kutoka [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) kwa kutumia hati tambulishi za KAuth za mchakato na mojawapo ya misimbo ya fursa, ambayo itaita `mac_priv_check` ili kuona kama sera yoyote **inakataa** kutoa fursa hiyo, kisha huita `mac_priv_grant` ili kuona kama sera yoyote inatoa `privilege` hiyo.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Hook hii huruhusu kunasa miito yote ya mfumo. Katika `bsd/dev/[i386|arm]/systemcalls.c` unaweza kuona chaguo la kukokotoa lililotangazwa la [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), lenye msimbo huu:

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

Ambayo hukagua **bitmask** katika mchakato unaoita ili kuona kama syscall ya sasa inapaswa kuita `mac_proc_check_syscall_unix`. Hii ni kwa sababu syscalls huitwa mara nyingi sana hivi kwamba ni vyema kuepuka kuita `mac_proc_check_syscall_unix` kila mara.

Kumbuka kwamba chaguo la kukokotoa `proc_set_syscall_filter_mask()`, ambalo huweka kinyago cha biti za syscalls katika mchakato, huitwa na Sandbox ili kuweka vinyago kwenye michakato iliyowekwa kwenye sandbox.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Syscalls za MACF zinazofichuliwa

Inawezekana kuingiliana na MACF kupitia baadhi ya syscalls zilizofafanuliwa katika [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151):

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

Kwa uchunguzi wa kiuhalifu wa kiufundi, **`__mac_syscall`** bado ni mojawapo ya sehemu bora zaidi za kuingilia userland. Hubeba **jina la sera** (kwa mfano `"Sandbox"` au `"AMFI"`), **kiteuzi/msimbo mahususi wa sera**, na kielekezi cha **kifurushi cha hoja kisicho wazi** kitakachoshughulikiwa na `mpo_policy_syscall`. Hili ni muhimu sana unapochunguza kwanza kutoka userland utendakazi ambao haujaandikwa, kisha baadaye kuelekea kwenye utekelezaji wa kernel. Sandbox kwa kawaida huifikia kupitia `__sandbox_ms`, na AMFI hutumia utaratibu huohuo kwa maamuzi ya sera ya dyld.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Vidokezo vya vitendo vya utafiti wa kiushambulizi

Hitilafu za hivi karibuni za macOS mara chache "huharibu MACF" moja kwa moja. Badala yake, kwa kawaida hutumia **kutolingana kati ya uamuzi wa MACF / Sandbox / TCC na kitendo chenye ruhusa za juu kinachofanyika baadaye**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Sifa za uanzishaji mahususi kwa sera kama ingizo la MACF

`posix_spawnattr_setmacpolicyinfo_np()` huambatisha jina la sera na baiti zisizo wazi kwenye ombi la `posix_spawn()`. XNU hutafuta baiti hizo kwa kutumia `mpc_name` ya kila sera iliyosajiliwa na kuziwasilisha kwa hook ya lebo ya utekelezaji ya sera hiyo; hook ya vizuizi vya uzinduzi pia husoma baiti zinazolingana. Hii ni njia tofauti ya ingizo la MACF inayodhibitiwa na mshambulizi, tofauti na `__mac_syscall`. Kagua kama sera inachukulia baiti hizo kama *kizuizi cha ziada* au inaziruhusu kuchukua nafasi ya sera iliyopo ya mzazi au inayoweza kutekelezwa.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Kwa jaribio linalodhibitiwa, anza na mzazi aliyewekewa vizuizi, kisha anzisha mtoto yuleyule **bila** na **ukiwa na** sifa mahususi ya sera. Linganisha ufikiaji halisi wa mtoto kwa rasilimali ambayo mzazi hawezi kutumia; uanzishaji uliofaulu pekee hauthibitishi kuwa mpaka wa usalama umevukwa.<sup>[[12]](#references)[[13]](#references)</sup>

Unapochunguza sera, fuatilia `mpo_cred_label_update_execve` na `mpo_proc_check_launch_constraints`, kisha hakiki kama mpigaji anaweza kutoa sifa hiyo.<sup>[[10]](#references)[[11]](#references)</sup> AMFI kihistoria ilikubali vizuizi vya uzinduzi vilivyotolewa badala ya vilivyojengewa ndani; Sandbox ingeweza kutumia wasifu uliojengewa ndani wenye jina kwa mtoto badala ya kuhifadhi vizuizi vya mzazi.<sup>[[13]](#references)[[12]](#references)</sup> Tabia zote mbili zilirekebishwa, kwa hivyo usidhani kuwa mojawapo ipo kwenye mifumo ya sasa.<sup>[[13]](#references)[[12]](#references)</sup>

Tazama [uchanganuzi wa vizuizi vya uzinduzi](macos-launch-environment-constraints.md) kwa kisa cha AMFI na [utatuzi wa Sandbox](macos-sandbox/macos-sandbox-debug-and-bypass/) kwa kupima sera halisi ya mtoto.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Ukaguzi wa njia wa wakala dhidi ya kitendo halisi chenye ruhusa za juu

Mtindo unaojirudia ni daemon yenye ruhusa za juu kufanya **ukaguzi wa awali wa userland** (kwa mfano `sandbox_check_by_audit_token()`) kwenye toleo moja la njia, kisha baadaye kutekeleza kitendo halisi chenye ruhusa za juu kwa kutumia **njia tofauti au isiyo ya kikanuni inayodhibitiwa na mshambulizi**. Utafiti wa hivi karibuni wa `diskarbitrationd` / `storagekitd` ni mfano mzuri: **kupitia saraka za juu** pamoja na **kubadilisha viungo vya ishara** humwezesha mshambulizi kupita uthibitishaji wa sandbox wa daemon kisha kupachika mfumo wa faili juu ya maeneo nyeti kama vile `~/Library/Application Support/com.apple.TCC`, na kugeuza hitilafu hiyo kuwa **kutoroka sandbox**, **kuongeza marupurupu ya ndani** au **kukwepa TCC** , kutegemea eneo lililochaguliwa la kupachika.<sup>[[6]](#references)</sup>

Unapokagua wakala wenye ruhusa za root unaoweza kufikiwa kutoka kwenye sandbox, tafuta kwanza:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, visaidizi vya kuifanya njia kuwa ya kanoni
- vituo vyenye mapendeleo kama `mount`, `rename`, `copyfile`, mbinu za XPC za zana saidizi, au chochote kinachogusa baadaye njia zinazodhibitiwa na mshambulizi kikiwa root

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Michakato wakala inayoaminika yenye haki za kipekee

Mbinu nyingine ya vitendo ni kuepuka kushambulia moja kwa moja hook za MACF, na badala yake kutumia vibaya **mchakato unaoaminika** ambao tayari una haki zinazohitajika kuvuka mpaka. Utafiti wa hivi majuzi kuhusu Safari/TCC ni mfano mzuri: primitive ya kuvutia haikuwa "kuzima TCC kwenye kernel", bali kubadilisha sera/usanidi wa ndani ili mchakato uliotiwa saini na Apple wenye **`com.apple.private.tcc.allow`** utekeleze kitendo nyeti kwa niaba yako.<sup>[[8]](#references)</sup> Kwa vitendo, malengo yenye thamani kubwa ya ukaguzi ni daemon/programu za Apple zinazochanganya:

- **haki za kipekee** au ufikiaji wa aina ya FDA
- usanidi / hifadhidata / sehemu ya kupachika / faili ya sera inayoweza kuandikwa
- operesheni nyeti inayofuata inayodhibitiwa na **Sandbox**, **AMFI**, **TCC** au sera nyingine ya MACF

Kwa uchunguzi wa kina zaidi wa bidhaa mahususi, angalia kurasa maalum kuhusu [Sandbox ya macOS](macos-sandbox/README.md) na [TCC ya macOS](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [XNU — `security/mac_policy.h` (vekta kamili ya operesheni za sera za MACF)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (makro za `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (misimbo ya mapendeleo inayotumiwa na `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [Simu ya Mfumo ya AMFI (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Kufichua Udhaifu wa Apple: Ukaguzi wa diskarbitrationd na storagekitd, Sehemu ya 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — Zana ya Marejeo Mtambuka ya XNU](https://newosxbook.com/xxr/index.php)
- [8] [Udhaifu mpya wa macOS, "HM Surf", unaweza kusababisha ufikiaji wa data bila idhini (Blogu ya Usalama ya Microsoft)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — Kiweka sifa ya sera ya posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — Uelekezaji wa sifa ya lebo ya exec mahususi kwa sera](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — Uelekezaji wa sera ya vizuizi vya uzinduzi](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Kutoroka kwenye Sandbox ya Apple kwa Kuanzisha Executable](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Kukwepa Vizuizi vya Uzinduzi kwenye macOS](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
