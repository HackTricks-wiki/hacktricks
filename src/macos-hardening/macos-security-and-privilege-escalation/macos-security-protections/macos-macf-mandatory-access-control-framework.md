# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

**MACF** का अर्थ है **अनिवार्य अभिगम नियंत्रण फ़्रेमवर्क**, जो आपके कंप्यूटर की सुरक्षा में मदद के लिए ऑपरेटिंग सिस्टम में बनाया गया एक सुरक्षा सिस्टम है। यह **इस बारे में सख्त नियम तय करके काम करता है कि सिस्टम के किन हिस्सों तक कौन या क्या पहुँच सकता है**, जैसे फ़ाइलें, ऐप्लिकेशन और सिस्टम संसाधन। इन नियमों को स्वचालित रूप से लागू करके, MACF सुनिश्चित करता है कि केवल अधिकृत उपयोगकर्ता और प्रक्रियाएँ ही विशिष्ट कार्रवाइयाँ कर सकें, जिससे अनधिकृत पहुँच या दुर्भावनापूर्ण गतिविधियों का जोखिम घटता है।

ध्यान दें कि MACF वास्तव में कोई निर्णय नहीं लेता; यह केवल कार्रवाइयों को **बीच में रोकता** है। निर्णय उन **नीति मॉड्यूलों** (कर्नेल एक्सटेंशन) पर छोड़ दिए जाते हैं जिन्हें यह कॉल करता है, जैसे `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` और `mcxalr.kext`।

- कोई नीति लागू करने वाली हो सकती है (कुछ कार्रवाइयों पर 0 के अलावा कोई मान लौटाना)
- कोई नीति निगरानी करने वाली हो सकती है (आपत्ति न करने के लिए 0 लौटाना, लेकिन कुछ करने के लिए हुक का सहारा लेना)
- MACF की स्थिर नीति बूट के दौरान इंस्टॉल होती है और उसे कभी हटाया नहीं जाएगा
- MACF की गतिशील नीति KEXT द्वारा इंस्टॉल की जाती है (kextload) और सैद्धांतिक रूप से उसे kextunload किया जा सकता है
- iOS में केवल स्थिर नीतियों की अनुमति है, जबकि macOS में स्थिर और गतिशील दोनों नीतियों की।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>प्रवाह

1. प्रक्रिया एक syscall/mach trap करती है
2. संबंधित फ़ंक्शन कर्नेल के भीतर कॉल किया जाता है
3. फ़ंक्शन MACF को कॉल करता है
4. MACF उन नीति मॉड्यूलों की जाँच करता है जिन्होंने अपनी नीति में उस फ़ंक्शन को हुक करने का अनुरोध किया है
5. MACF संबंधित नीतियों को कॉल करता है
6. नीतियाँ बताती हैं कि वे कार्रवाई की अनुमति देती हैं या उसे अस्वीकार करती हैं

> [!CAUTION]
> MAC Framework KPI का उपयोग केवल Apple ही कर सकता है।

आमतौर पर, MACF के साथ अनुमतियों की जाँच करने वाले फ़ंक्शन `MAC_CHECK` मैक्रो को कॉल करते हैं। उदाहरण के लिए, सॉकेट बनाने के लिए syscall उस फ़ंक्शन को कॉल करता है जो `mac_socket_check_create` को कॉल करता है, जो `MAC_CHECK(socket_check_create, cred, domain, type, protocol);` को कॉल करता है। इसके अलावा, `MAC_CHECK` मैक्रो security/mac_internal.h में इस तरह परिभाषित है:<sup>[[3]](#references)</sup>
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

ध्यान दें कि `check` को `socket_check_create` और `args...` को `(cred, domain, type, protocol)` में बदलने पर आपको यह मिलता है:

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

हेल्पर मैक्रो का विस्तार करने पर नियंत्रण प्रवाह का वास्तविक रूप दिखता है:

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

दूसरे शब्दों में, `MAC_CHECK(socket_check_create, ...)` पहले स्थिर नीतियों पर चलता है, फिर सशर्त रूप से लॉक करके गतिशील नीतियों पर पुनरावृत्ति करता है, हर हुक के आसपास DTrace प्रोब जारी करता है, और हर हुक के रिटर्न कोड को `mac_error_select()` के ज़रिए एकल `error` परिणाम में समेट देता है।


### <span class="translation-source-anchor" id="labels"></span>लेबल

MACF **लेबल** का उपयोग करता है, जिनका इस्तेमाल नीतियाँ यह जाँचने के लिए करती हैं कि उन्हें कोई पहुँच देनी चाहिए या नहीं। लेबल्स स्ट्रक्चर की घोषणा का कोड [यहाँ पाया जा सकता है](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), जिसका उपयोग बाद में **`struct ucred`** के अंदर [**यहाँ**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), **`cr_label`** वाले भाग में किया जाता है। लेबल में फ़्लैग और कई **स्लॉट** होते हैं, जिनका उपयोग **MACF नीतियाँ पॉइंटर आवंटित करने के लिए** कर सकती हैं। उदाहरण के लिए, Sandbox कंटेनर प्रोफ़ाइल की ओर संकेत करेगा।

## <span class="translation-source-anchor" id="macf-policies"></span>MACF नीतियाँ

MACF नीति **किसी विशिष्ट कर्नेल ऑपरेशन में लागू किए जाने वाले नियम और शर्तें** परिभाषित करती है।

कोई कर्नेल एक्सटेंशन `mac_policy_conf` स्ट्रक्चर कॉन्फ़िगर कर सकता है और फिर `mac_policy_register` को कॉल करके उसे रजिस्टर कर सकता है। [यहाँ से](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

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

इन नीतियों को कॉन्फ़िगर करने वाले कर्नेल एक्सटेंशन की पहचान करना आसान है—बस `mac_policy_register` को कॉल करने की जाँच करें। इसके अलावा, एक्सटेंशन के डिसअसेंबल की जाँच करके इस्तेमाल किया गया `mac_policy_conf` स्ट्रक्चर भी ढूँढ़ा जा सकता है।

ध्यान दें कि MACF नीतियों को **गतिशील रूप से** भी रजिस्टर और अनरजिस्टर किया जा सकता है।

`mac_policy_conf` के मुख्य फ़ील्ड में से एक **`mpc_ops`** है। यह फ़ील्ड बताता है कि नीति किन ऑपरेशनों में रुचि रखती है। ऐसे सैकड़ों ऑपरेशन हैं, इसलिए सभी प्रविष्टियों को शून्य करके केवल नीति के लिए आवश्यक प्रविष्टियाँ चुनी जा सकती हैं। [यहाँ](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html) से:<sup>[[1]](#references)</sup>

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

जब इनमें से कोई ऑपरेशन इंटरसेप्ट होता है, तो MACF लगभग सभी हुक को कॉलबैक करेगा। हालाँकि, **`mpo_policy_*`** हुक अपवाद हैं, क्योंकि `mpo_hook_policy_init()` रजिस्ट्रेशन के समय (अर्थात `mac_policy_register()` के बाद) कॉल किया जाने वाला कॉलबैक है, और `mpo_hook_policy_initbsd()` BSD सबसिस्टम के ठीक से शुरू हो जाने के बाद, देर से होने वाले रजिस्ट्रेशन के दौरान कॉल किया जाता है।

इसके अलावा, कोई भी kext **`mpo_policy_syscall`** हुक रजिस्टर करके निजी **ioctl** -शैली का कॉल **इंटरफ़ेस** उपलब्ध करा सकता है। इसके बाद, कोई यूज़र क्लाइंट पैरामीटर के रूप में **नीति का नाम** , एक पूर्णांक **कोड** और वैकल्पिक **आर्ग्युमेंट** देकर `mac_syscall` (#381) को कॉल कर सकेगा।\
उदाहरण के लिए, **`Sandbox.kext`** इसका बहुत अधिक उपयोग करता है।

kext के **`__DATA.__const*`** की जाँच करके, नीति रजिस्टर करते समय इस्तेमाल की गई `mac_policy_ops` संरचना की पहचान की जा सकती है। इसे ढूँढ़ना संभव है, क्योंकि इसका पॉइंटर `mpo_policy_conf` के भीतर एक ऑफ़सेट पर मौजूद होता है, और उस क्षेत्र में NULL पॉइंटर की संख्या भी इसकी पहचान करने में मदद करती है।

इसके अलावा, मेमोरी से **`_mac_policy_list`** स्ट्रक्चर डंप करके उन kexts की सूची भी प्राप्त की जा सकती है जिन्होंने नीति कॉन्फ़िगर की है; इसमें हर रजिस्टर की गई नीति के साथ अद्यतन किया जाता है।

सिस्टम में रजिस्टर की गई सभी नीतियों को डंप करने के लिए `xnoop` टूल का भी उपयोग किया जा सकता है:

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

फिर चेक पॉलिसी की सभी जाँचें डंप करने के लिए यह चलाएँ:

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

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>XNU में MACF का आरंभीकरण

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>प्रारंभिक बूटस्ट्रैप और mac_policy_init()

- MACF का आरंभीकरण बहुत जल्दी होता है। `bootstrap_thread` (XNU के स्टार्टअप कोड में), `ipc_bootstrap` के बाद, XNU `mac_policy_init()` ( `mac_base.c` में) को कॉल करता है।  
- `mac_policy_init()` वैश्विक `mac_policy_list` (पॉलिसी स्लॉट की एक ऐरे या सूची) को आरंभ करता है और XNU के भीतर MAC (अनिवार्य एक्सेस नियंत्रण) के लिए आधारभूत ढाँचा तैयार करता है।  
- बाद में, `mac_policy_initmach()` को लागू किया जाता है, जो अंतर्निहित या बंडल की गई पॉलिसियों के लिए पॉलिसी पंजीकरण के कर्नेल पक्ष को संभालता है।

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` और “सुरक्षा एक्सटेंशन” लोड करना

- `mac_policy_initmach()` उन कर्नेल एक्सटेंशन (kexts) की जाँच करता है जो पहले से लोड हैं (या “पॉलिसी इंजेक्शन” सूची में हैं), और उनकी Info.plist में `AppleSecurityExtension` कुंजी देखता है।  
- जिन kexts की Info.plist में `<key>AppleSecurityExtension</key>` (या `true`) घोषित होता है, उन्हें “सुरक्षा एक्सटेंशन” माना जाता है—यानी वे जो MAC पॉलिसी लागू करते हैं या MACF आधारभूत ढाँचे से जुड़ते हैं।  
- इस कुंजी वाली Apple kexts के उदाहरणों में **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext**, अन्य के अलावा (जैसा कि आपने पहले ही सूचीबद्ध किया है)।  
- कर्नेल सुनिश्चित करता है कि ये kexts जल्दी लोड हों, फिर बूट के दौरान उनके पंजीकरण रूटीन (`mac_policy_register` के माध्यम से) कॉल करता है और उन्हें `mac_policy_list` में शामिल करता है।

  - हर पॉलिसी मॉड्यूल (kext) एक `mac_policy_conf` संरचना देता है, जिसमें विभिन्न MAC ऑपरेशनों (vnode जाँच, exec जाँच, लेबल अपडेट आदि) के लिए हुक (`mpc_ops`) होते हैं।  
  - लोड समय के फ़्लैग में `MPC_LOADTIME_FLAG_NOTLATE` शामिल हो सकता है, जिसका अर्थ है “जल्दी लोड होना अनिवार्य है” (इसलिए देर से पंजीकरण के प्रयास अस्वीकार कर दिए जाते हैं)।  
  - पंजीकरण के बाद, प्रत्येक मॉड्यूल को एक हैंडल मिलता है और वह `mac_policy_list` में एक स्लॉट घेरता है।  
  - बाद में जब कोई MAC हुक लागू किया जाता है (उदाहरण के लिए, vnode एक्सेस, exec आदि), तो MACF सामूहिक निर्णय लेने के लिए सभी पंजीकृत पॉलिसियों पर क्रम से चलता है।

- विशेष रूप से, **AMFI** (Apple Mobile File Integrity) ऐसा ही एक सुरक्षा एक्सटेंशन है। इसकी Info.plist में `AppleSecurityExtension` इसे सुरक्षा पॉलिसी के रूप में चिह्नित करता है। 
- कर्नेल बूट के दौरान, कर्नेल का लोडिंग लॉजिक यह सुनिश्चित करता है कि कई सबसिस्टम के इस पर निर्भर होने से पहले “सुरक्षा पॉलिसी” (AMFI आदि) सक्रिय हो। उदाहरण के लिए, कर्नेल “आगे आने वाले कार्यों की तैयारी में … सुरक्षा पॉलिसी लोड करता है, जिसमें AppleMobileFileIntegrity (AMFI), Sandbox और Quarantine पॉलिसी शामिल हैं।” 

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

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>MAC पॉलिसी kexts में KPI निर्भरता और com.apple.kpi.dsep

MAC फ़्रेमवर्क का उपयोग करने वाली kext लिखते समय (यानी `mac_policy_register()` आदि को कॉल करते समय), आपको KPIs (Kernel Programming Interfaces) पर निर्भरताएँ घोषित करनी होंगी, ताकि kext लिंकर (kxld) उन प्रतीकों का समाधान कर सके। इसलिए, MACF पर निर्भर `kext` घोषित करने के लिए, आपको `Info.plist` में `com.apple.kpi.dsep` दर्शाना होगा (`find . Info.plist | grep AppleSecurityExtension`); इसके बाद kext `mac_policy_register` जैसे प्रतीकों का संदर्भ लेगी, `mac_policy_unregister` और MAC हुक फ़ंक्शन पॉइंटर। इनका समाधान करने के लिए, आपको `com.apple.kpi.dsep` को निर्भरता के रूप में सूचीबद्ध करना होगा।

उदाहरण के लिए Info.plist का अंश (आपकी .kext के भीतर):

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



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>macOS के आधुनिक रिलीज़ में MACF

आधुनिक macOS पर, Apple की सुरक्षा नीतियों को आम तौर पर अलग-थलग `.kext` बंडलों के रूप में देखना सबसे अच्छा तरीका नहीं है। **macOS 11** से, कर्नेल एक्सटेंशन को **कर्नेल कलेक्शन** में लिंक किया जाता है; **Apple Silicon** पर कोई अलग **SystemKC** नहीं होता, और तीसरे पक्ष के kext केवल **Auxiliary Kernel Collection (AuxKC)** में बनाए जाने और रीबूट के बाद ही लोड किए जा सकते हैं। MACF अनुसंधान के लिए इसका अर्थ है कि **Sandbox**, **AMFI**, **AppleSystemPolicy**, जैसी अंतर्निहित नीतियों की सूची बनाना आम तौर पर **CoreTrust** या **Quarantine** के लिए, पुराने टूल जैसे `kextstat` के बजाय `kmutil` से सूची बनाना आम तौर पर आसान होता है।

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Apple Silicon पर, अगर कोई सुरक्षा kext BootKC में नहीं है, तो अगला AuxKC देखें। आम तौर पर `/System/Library/Extensions` के अंतर्गत अलग बंडल ढूँढ़ने की तुलना में यह अधिक उपयोगी होता है।

## <span class="translation-source-anchor" id="macf-callouts"></span>MACF कॉलआउट

MACF के कॉलआउट को इस तरह के कोड में परिभाषित देखना आम है: **`#if CONFIG_MAC`** सशर्त ब्लॉक। इसके अलावा, इन ब्लॉकों के भीतर `mac_proc_check*` को कॉल होते देखना संभव है, जो कुछ कार्रवाइयाँ करने की **अनुमतियाँ जाँचने** के लिए MACF को कॉल करता है। इसके अलावा, MACF कॉलआउट का प्रारूप यह है: **`mac_<object>_<opType>_opName`**।

ऑब्जेक्ट निम्न में से एक होता है: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` आमतौर पर जाँच होता है, जिसका उपयोग कार्रवाई को अनुमति देने या अस्वीकार करने के लिए किया जाता है। हालाँकि, `notify` भी हो सकता है, जिससे kext दी गई कार्रवाई पर प्रतिक्रिया दे सकता है।

इसका एक उदाहरण यहाँ देखें: [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621)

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

इसके बाद, [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174) में `mac_file_check_mmap` का कोड देखा जा सकता है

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

यह `MAC_CHECK` मैक्रो को कॉल करता है, जिसका कोड यहाँ मिल सकता है [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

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

यह पंजीकृत नीतियों पर चलता है और उनके परिणामों को `mac_error_select()` के साथ संयोजित करता है। बाद की जाँच से मिला शून्य रिटर्न पहले से किए गए इनकार को पलट नहीं सकता; यदि कई नीतियाँ इनकार करती हैं, तो फ़ंक्शन प्राथमिकता के अनुसार त्रुटि चुनता है (उदाहरण के लिए, `EACCES` को `EPERM` से पहले)।<sup>[[2]](#references)</sup>

> [!TIP]
> हालाँकि, ध्यान रखें कि सभी MACF कॉलआउट केवल कार्रवाइयों को अस्वीकार करने के लिए ही उपयोग नहीं होते। उदाहरण के लिए, `mac_priv_grant` [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274) मैक्रो को कॉल करता है, जो किसी भी नीति के 0 उत्तर देने पर अनुरोधित विशेषाधिकार प्रदान करेगा:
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

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check और priv_grant

इन कॉल का उद्देश्य [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h) में परिभाषित दर्जनों **विशेषाधिकारों** की जाँच करना और उन्हें प्रदान करना है।\
कुछ कर्नेल कोड, प्रक्रिया की KAuth क्रेडेंशियल और विशेषाधिकार कोड में से एक के साथ, [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) से `priv_check_cred()` को कॉल करेगा जो `mac_priv_check` को कॉल करेगा ताकि पता चले कि कोई नीति विशेषाधिकार देने से **इनकार** करती है या नहीं; फिर यह `mac_priv_grant` को कॉल करेगा ताकि पता चले कि कोई नीति `privilege` देती है या नहीं।<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

यह हुक सभी सिस्टम कॉल को इंटरसेप्ट करने देता है। `bsd/dev/[i386|arm]/systemcalls.c` में घोषित फ़ंक्शन [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25) देखा जा सकता है, जिसमें यह कोड है:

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

यह कॉल करने वाली प्रक्रिया के **बिटमास्क** में जाँचता है कि मौजूदा सिस्टम कॉल को `mac_proc_check_syscall_unix` कॉल करना चाहिए या नहीं। ऐसा इसलिए है क्योंकि सिस्टम कॉल इतनी बार किए जाते हैं कि हर बार `mac_proc_check_syscall_unix` को कॉल करने से बचना बेहतर होता है।

ध्यान दें कि फ़ंक्शन `proc_set_syscall_filter_mask()`, जो किसी प्रक्रिया में सिस्टम कॉल के बिटमास्क सेट करता है, Sandbox द्वारा सैंडबॉक्स की गई प्रक्रियाओं पर मास्क सेट करने के लिए कॉल किया जाता है।

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>उपलब्ध MACF सिस्टम कॉल

[security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151) में परिभाषित कुछ सिस्टम कॉल के ज़रिए MACF के साथ इंटरैक्ट करना संभव है:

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

आक्रामक रिवर्स इंजीनियरिंग के लिए, **`__mac_syscall`** अब भी यूज़रस्पेस के सबसे अच्छे चोकपॉइंट्स में से एक है। यह एक **नीति का नाम** (उदाहरण के लिए `"Sandbox"` या `"AMFI"`), एक **नीति-विशिष्ट चयनकर्ता/कोड**, और `mpo_policy_syscall` द्वारा संसाधित किए जाने वाले **अपारदर्शी तर्क ब्लॉब** का पॉइंटर लेता है। यूज़रस्पेस से पहले अघोषित ऑपरेशनों को रिवर्स इंजीनियर करने और उसके बाद ही कर्नेल कार्यान्वयन तक पहुँचने के लिए यह बहुत उपयोगी है। Sandbox आम तौर पर `__sandbox_ms` के ज़रिए इस तक पहुँचता है, और AMFI dyld नीति संबंधी निर्णयों के लिए इसी तंत्र का उपयोग करता है।<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>आक्रामक अनुसंधान के व्यावहारिक नोट्स

macOS के हालिया बग शायद ही कभी सीधे "MACF को तोड़ते" हैं। इसके बजाय, वे आम तौर पर **MACF / Sandbox / TCC के निर्णय और बाद में होने वाली विशेषाधिकार-प्राप्त कार्रवाई के बीच के असमकालिकता** का दुरुपयोग करते हैं।

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>MACF इनपुट के रूप में नीति-विशिष्ट स्पॉन एट्रिब्यूट

`posix_spawnattr_setmacpolicyinfo_np()` किसी `posix_spawn()` अनुरोध के साथ नीति का नाम और अपारदर्शी बाइट्स जोड़ता है। XNU प्रत्येक पंजीकृत नीति के `mpc_name` के आधार पर उन बाइट्स को ढूँढता है और उन्हें उस नीति के exec-label हुक को देता है; launch-constraints हुक भी मेल खाने वाले बाइट्स पढ़ता है। यह `__mac_syscall` से अलग, हमलावर-नियंत्रित MACF इनपुट पथ है। जाँचें कि नीति उन बाइट्स को *अतिरिक्त प्रतिबंध* मानती है या उन्हें पैरेंट अथवा एक्ज़ीक्यूटेबल की मौजूदा नीति की जगह लेने देती है।<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

नियंत्रित परीक्षण के लिए, प्रतिबंधित पैरेंट से शुरुआत करें और उसी चाइल्ड को नीति-विशिष्ट एट्रिब्यूट के **बिना** और **साथ** स्पॉन करें। ऐसे संसाधन तक चाइल्ड की प्रभावी पहुँच की तुलना करें जिसका उपयोग पैरेंट नहीं कर सकता; केवल स्पॉन सफल होने से यह साबित नहीं होता कि सीमा पार हुई।<sup>[[12]](#references)[[13]](#references)</sup>

नीति को रिवर्स करते समय `mpo_cred_label_update_execve` और `mpo_proc_check_launch_constraints` को ट्रेस करें, फिर जाँचें कि कॉलर एट्रिब्यूट दे सकता है या नहीं।<sup>[[10]](#references)[[11]](#references)</sup> ऐतिहासिक रूप से, AMFI ने अंतर्निहित launch constraints के बजाय दिए गए launch constraints स्वीकार किए; Sandbox पैरेंट के प्रतिबंध बनाए रखने के बजाय चाइल्ड पर नामित अंतर्निहित प्रोफ़ाइल लागू कर सकता था।<sup>[[13]](#references)[[12]](#references)</sup> दोनों व्यवहारों के पैच किए जा चुके हैं, इसलिए मौजूदा सिस्टम पर इनमें से किसी को भी मौजूद न मानें।<sup>[[13]](#references)[[12]](#references)</sup>

AMFI वाले मामले के लिए [launch constraints का विश्लेषण](macos-launch-environment-constraints.md) देखें और चाइल्ड की प्रभावी नीति का परीक्षण करने के लिए [Sandbox डिबगिंग](macos-sandbox/macos-sandbox-debug-and-bypass/) देखें।

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>ब्रोकर पथ जाँच बनाम वास्तविक विशेषाधिकार-प्राप्त कार्रवाई

बार-बार दिखने वाला एक पैटर्न यह है कि कोई विशेषाधिकार-प्राप्त डेमन किसी पथ के एक रूप पर **यूज़रस्पेस में पूर्व-जाँच** (उदाहरण के लिए `sandbox_check_by_audit_token()`) करता है, और बाद में वास्तविक विशेषाधिकार-प्राप्त कार्रवाई के लिए हमलावर-नियंत्रित **अलग या गैर-कैनोनिकल पथ** का उपयोग करता है। हालिया `diskarbitrationd` / `storagekitd` अनुसंधान इसका अच्छा उदाहरण है: **डायरेक्टरी ट्रैवर्सल** और **सिमलिंक की अदला-बदली** से हमलावर डेमन की सैंडबॉक्स जाँच पार करके `~/Library/Application Support/com.apple.TCC` जैसी संवेदनशील जगहों पर माउंट कर सकता है, जिससे चुने गए माउंट पॉइंट के आधार पर बग **सैंडबॉक्स से बच निकलने**, **स्थानीय विशेषाधिकार-वृद्धि** या **TCC बायपास** में बदल जाता है।<sup>[[6]](#references)</sup>

सैंडबॉक्स से पहुँच योग्य रूट ब्रोकरों का ऑडिट करते समय, सबसे पहले इनके लिए grep करें:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, पथ कैननिकलाइज़ेशन हेल्पर्स
- `mount`, `rename`, `copyfile` जैसे विशेषाधिकार-प्राप्त सिंक, हेल्पर-टूल XPC मेथड, या ऐसा कुछ भी जो बाद में रूट के रूप में हमलावर-नियंत्रित पथों को छूता हो

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>निजी एंटाइटलमेंट वाले विश्वसनीय डिप्टी

एक अन्य व्यावहारिक तरीका MACF हुक पर सीधे हमला करने से बचना और इसके बजाय ऐसे **विश्वसनीय प्रोसेस** का दुरुपयोग करना है, जिसके पास सीमा पार करने के लिए आवश्यक अधिकार पहले से मौजूद हों। हालिया Safari/TCC शोध इसका अच्छा उदाहरण है: दिलचस्प प्रिमिटिव "कर्नेल में TCC को अक्षम करना" नहीं था, बल्कि स्थानीय नीति/कॉन्फ़िगरेशन में बदलाव करना था, ताकि **`com.apple.private.tcc.allow`** वाला Apple-हस्ताक्षरित प्रोसेस आपकी ओर से संवेदनशील कार्रवाई करे।<sup>[[8]](#references)</sup> व्यवहार में, उच्च-मूल्य वाले ऑडिट लक्ष्य वे Apple डेमन/ऐप्स हैं जिनमें ये चीज़ें एक साथ हों:

- **निजी एंटाइटलमेंट** या FDA-जैसी पहुँच
- लिखने योग्य कॉन्फ़िगरेशन / डेटाबेस / माउंट पॉइंट / नीति फ़ाइल
- बाद की संवेदनशील कार्रवाई, जिसे **Sandbox**, **AMFI**, **TCC** या किसी अन्य MACF नीति द्वारा नियंत्रित किया जाता हो

उत्पाद-विशिष्ट रिवर्सिंग की गहराई में जाने के लिए, [macOS Sandbox](macos-sandbox/README.md) और [macOS TCC](macos-tcc/README.md) पर समर्पित पृष्ठ देखें।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [XNU — `security/mac_policy.h` (MACF नीति संचालन का पूरा वेक्टर)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (`MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE` मैक्रो)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (`priv_check`/`priv_grant` द्वारा उपयोग किए जाने वाले विशेषाधिकार कोड)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [AMFI सिस्टम कॉल (आक्रामक सुरक्षा)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Apple की कमज़ोरियों का पता लगाना: diskarbitrationd और storagekitd का ऑडिट, भाग 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — XNU क्रॉस-रेफ़रेंस टूल](https://newosxbook.com/xxr/index.php)
- [8] [macOS की नई कमज़ोरी, "HM Surf", अनधिकृत डेटा पहुँच का कारण बन सकती है (Microsoft Security Blog)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — posix_spawn नीति एट्रिब्यूट सेटर](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — नीति-विशिष्ट exec-label एट्रिब्यूट डिस्पैच](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — launch-constraints नीति डिस्पैच](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [एक्ज़ीक्यूटेबल स्पॉन करके Apple Sandbox से बाहर निकलना](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [macOS पर Launch Constraints को बायपास करना](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
