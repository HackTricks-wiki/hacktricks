# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG - Mach इंटरफ़ेस जनरेटर

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

MIG को **Mach IPC कोड बनाने की प्रक्रिया सरल बनाने** के लिए बनाया गया था। यह मूलतः सर्वर और क्लाइंट के लिए दी गई परिभाषा के अनुसार संवाद करने हेतु **आवश्यक कोड तैयार** करता है। भले ही तैयार किया गया कोड भद्दा हो, डेवलपर को बस उसे इम्पोर्ट करना होगा और उसका कोड पहले से कहीं अधिक सरल होगा।<sup>[[1]](#references)</sup>

परिभाषा, `.defs` एक्सटेंशन का उपयोग करके इंटरफ़ेस डेफ़िनिशन लैंग्वेज (IDL) में निर्दिष्ट की जाती है।

इन परिभाषाओं के 5 अनुभाग होते हैं:

- **सबसिस्टम घोषणा**: सबसिस्टम कीवर्ड का उपयोग **नाम** और **ID** बताने के लिए किया जाता है। यदि सर्वर को कर्नेल में चलना हो, तो इसे **`KernelServer`** के रूप में चिह्नित करना भी संभव है।<sup>[[4]](#references)</sup>
- **समावेशन और इम्पोर्ट**: MIG, C प्रीप्रोसेसर का उपयोग करता है, इसलिए इसमें इम्पोर्ट का उपयोग किया जा सकता है। इसके अलावा, उपयोगकर्ता या सर्वर के लिए तैयार किए गए कोड में `uimport` और `simport` का उपयोग भी किया जा सकता है।
- **टाइप घोषणाएँ**: डेटा प्रकार परिभाषित करना संभव है, हालाँकि आमतौर पर यह `mach_types.defs` और `std_types.defs` इम्पोर्ट करेगा। कस्टम प्रकारों के लिए कुछ सिंटैक्स का उपयोग किया जा सकता है:
  - \[`n/out]tran`: ऐसा फ़ंक्शन जिसे आने वाले संदेश से या बाहर जाने वाले संदेश में अनुवादित करना हो
  - `c[user/server]type`: किसी अन्य C प्रकार से मैप करना।
  - `destructor`: प्रकार रिलीज़ होने पर इस फ़ंक्शन को कॉल करें।
- **ऑपरेशन**: ये RPC विधियों की परिभाषाएँ हैं। इनके 5 अलग-अलग प्रकार हैं:
  - `routine`: उत्तर की अपेक्षा करता है
  - `simpleroutine`: उत्तर की अपेक्षा नहीं करता
  - `procedure`: उत्तर की अपेक्षा करता है
  - `simpleprocedure`: उत्तर की अपेक्षा नहीं करता
  - `function`: उत्तर की अपेक्षा करता है

### <span class="translation-source-anchor" id="example"></span>उदाहरण

एक परिभाषा फ़ाइल बनाएँ; इस उदाहरण में, इसमें एक बहुत ही सरल फ़ंक्शन है:

```cpp:myipc.defs
subsystem myipc 500; // Arbitrary name and id

userprefix USERPREF;        // Prefix for created functions in the client
serverprefix SERVERPREF;    // Prefix for created functions in the server

#include <mach/mach_types.defs>
#include <mach/std_types.defs>

simpleroutine Subtract(
    server_port :  mach_port_t;
    n1          :  uint32_t;
    n2          :  uint32_t);
```

ध्यान दें कि पहला **आर्ग्युमेंट बाइंड करने वाला पोर्ट है** , और MIG **उत्तर पोर्ट को अपने-आप संभालता है** (जब तक क्लाइंट कोड में `mig_get_reply_port()` को कॉल न किया जाए)। इसके अलावा, **ऑपरेशनों की ID** बताए गए सबसिस्टम ID से शुरू होकर **क्रमिक** होंगी (इसलिए यदि किसी ऑपरेशन को अप्रचलित कर दिया जाए, तो उसे हटा दिया जाता है और उसकी ID का उपयोग जारी रखने के लिए `skip` का इस्तेमाल किया जाता है)।

अब MIG का उपयोग करके सर्वर और क्लाइंट कोड जनरेट करें, ताकि वे Subtract फ़ंक्शन को कॉल करने के लिए आपस में संचार कर सकें:

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

वर्तमान डायरेक्टरी में कई नई फ़ाइलें बनाई जाएँगी।

> [!TIP]
> आपके सिस्टम में एक अधिक जटिल उदाहरण यहाँ मिलेगा: `mdfind mach_port.defs`\
> और आप इसे उसी फ़ोल्डर से कंपाइल कर सकते हैं जिसमें फ़ाइल है: `mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

फ़ाइलों **`myipcServer.c`** और **`myipcServer.h`** में आपको स्ट्रक्चर **`SERVERPREFmyipc_subsystem`** की घोषणा और परिभाषा मिलेगी, जो मूल रूप से प्राप्त संदेश ID के आधार पर कॉल किए जाने वाले फ़ंक्शन को निर्धारित करता है (हमने शुरुआती संख्या 500 बताई थी):

{{#tabs}}
{{#tab name="myipcServer.c"}}

```c
/* Description of this subsystem, for use in direct RPC */
const struct SERVERPREFmyipc_subsystem SERVERPREFmyipc_subsystem = {
	myipc_server_routine,
	500, // start ID
	501, // end ID
	(mach_msg_size_t)sizeof(union __ReplyUnion__SERVERPREFmyipc_subsystem),
	(vm_address_t)0,
	{
          { (mig_impl_routine_t) 0,
          // Function to call
          (mig_stub_routine_t) _XSubtract, 3, 0, (routine_arg_descriptor_t)0, (mach_msg_size_t)sizeof(__Reply__Subtract_t)},
	}
};
```

{{#endtab}}

{{#tab name="myipcServer.h"}}

```c
/* Description of this subsystem, for use in direct RPC */
extern const struct SERVERPREFmyipc_subsystem {
	mig_server_routine_t	server;	/* Server routine */
	mach_msg_id_t	start;	/* Min routine number */
	mach_msg_id_t	end;	/* Max routine number + 1 */
	unsigned int	maxsize;	/* Max msg size */
	vm_address_t	reserved;	/* Reserved */
	struct routine_descriptor	/* Array of routine descriptors */
		routine[1];
} SERVERPREFmyipc_subsystem;
```

{{#endtab}}
{{#endtabs}}

पिछले स्ट्रक्चर के आधार पर, फ़ंक्शन **`myipc_server_routine`** को **संदेश ID** मिलेगा और यह कॉल करने के लिए उचित फ़ंक्शन लौटाएगा:

```c
mig_external mig_routine_t myipc_server_routine
	(mach_msg_header_t *InHeadP)
{
	int msgh_id;

	msgh_id = InHeadP->msgh_id - 500;

	if ((msgh_id > 0) || (msgh_id < 0))
		return 0;

	return SERVERPREFmyipc_subsystem.routine[msgh_id].stub_routine;
}
```

इस उदाहरण में हमने परिभाषाओं में केवल 1 फ़ंक्शन निर्धारित किया है, लेकिन यदि हमने अधिक फ़ंक्शन निर्धारित किए होते, तो वे **`SERVERPREFmyipc_subsystem`** ऐरे में होते और पहले फ़ंक्शन को ID **500**, दूसरे को ID **501**... दिया जाता

यदि फ़ंक्शन से **उत्तर** भेजने की अपेक्षा होती, तो फ़ंक्शन `mig_internal kern_return_t __MIG_check__Reply__<name>` भी मौजूद होता।

दरअसल, इस संबंध को **`myipcServer.h`** के स्ट्रक्चर **`subsystem_to_name_map_myipc`** (**`subsystem*to_name_map*\***`** अन्य फ़ाइलों में) में पहचाना जा सकता है:

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

अंत में, सर्वर को चलाने के लिए एक और महत्वपूर्ण फ़ंक्शन **`myipc_server`** है, जो वास्तव में प्राप्त ID से संबंधित **फ़ंक्शन को कॉल** करेगा:<sup>[[3]](#references)</sup>

<pre class="language-c"><code class="lang-c">mig_external boolean_t myipc_server
	(mach_msg_header_t *InHeadP, mach_msg_header_t *OutHeadP)
{
	/*
	 * typedef struct {
	 * 	mach_msg_header_t Head;
	 * 	NDR_record_t NDR;
	 * 	kern_return_t RetCode;
	 * } mig_reply_error_t;
	 */

	mig_routine_t routine;

	OutHeadP->msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REPLY(InHeadP->msgh_bits), 0);
	OutHeadP->msgh_remote_port = InHeadP->msgh_reply_port;
	/* Minimal size: routine() will update it if different */
	OutHeadP->msgh_size = (mach_msg_size_t)sizeof(mig_reply_error_t);
	OutHeadP->msgh_local_port = MACH_PORT_NULL;
	OutHeadP->msgh_id = InHeadP->msgh_id + 100;
	OutHeadP->msgh_reserved = 0;

	if ((InHeadP->msgh_id > 500) || (InHeadP->msgh_id < 500) ||
<strong>	    ((routine = SERVERPREFmyipc_subsystem.routine[InHeadP->msgh_id - 500].stub_routine) == 0)) {
</strong>		((mig_reply_error_t *)OutHeadP)->NDR = NDR_record;
		((mig_reply_error_t *)OutHeadP)->RetCode = MIG_BAD_ID;
		return FALSE;
	}
<strong>	(*routine) (InHeadP, OutHeadP);
</strong>	return TRUE;
}
</code></pre>

ID के आधार पर कॉल किए जाने वाले फ़ंक्शन तक पहुँचने वाली पहले हाइलाइट की गई पंक्तियाँ देखें।

नीचे एक सरल **सर्वर** और **क्लाइंट** बनाने का कोड दिया गया है, जहाँ क्लाइंट सर्वर से Subtract फ़ंक्शन कॉल कर सकता है:

{{#tabs}}
{{#tab name="myipc_server.c"}}

```c
// gcc myipc_server.c myipcServer.c -o myipc_server

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcServer.h"

kern_return_t SERVERPREFSubtract(mach_port_t server_port, uint32_t n1, uint32_t n2)
{
    printf("Received: %d - %d = %d\n", n1, n2, n1 - n2);
    return KERN_SUCCESS;
}

int main() {

    mach_port_t port;
    kern_return_t kr;

    // Register the mach service
    kr = bootstrap_check_in(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_check_in() failed with code 0x%x\n", kr);
        return 1;
    }

    // myipc_server is the function that handles incoming messages (check previous exlpanation)
    mach_msg_server(myipc_server, sizeof(union __RequestUnion__SERVERPREFmyipc_subsystem), port, MACH_MSG_TIMEOUT_NONE);
}
```

{{#endtab}}

{{#tab name="myipc_client.c"}}

```c
// gcc myipc_client.c myipcUser.c -o myipc_client

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcUser.h"

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Port right name %d\n", port);
    USERPREFSubtract(port, 40, 2);
}
```

{{#endtab}}
{{#endtabs}}

### <span class="translation-source-anchor" id="the-ndr_record"></span>NDR_record

NDR_record को `libsystem_kernel.dylib` एक्सपोर्ट करता है। यह एक स्ट्रक्चर है, जो MIG को **डेटा को इस तरह रूपांतरित करने देता है कि वह उस सिस्टम से स्वतंत्र रहे** जिस पर उसका उपयोग किया जा रहा है। MIG की परिकल्पना अलग-अलग सिस्टमों के बीच उपयोग के लिए की गई थी (केवल एक ही मशीन पर नहीं)।

यह दिलचस्प है, क्योंकि यदि किसी बाइनरी में `_NDR_record` एक डिपेंडेंसी के रूप में मिलता है (`jtool2 -S <binary> | grep NDR` या `nm`), तो इसका मतलब है कि वह बाइनरी MIG क्लाइंट या सर्वर है।

इसके अलावा, **MIG सर्वरों** की डिस्पैच टेबल `__DATA.__const` में होती है (या macOS कर्नेल में `__CONST.__constdata` और अन्य \*OS कर्नेल में `__DATA_CONST.__const` में)। इसे **`jtool2`** से डंप किया जा सकता है।

और **MIG क्लाइंट** , सर्वरों को `__mach_msg` के साथ संदेश भेजने के लिए `__NDR_record` का उपयोग करेंगे।

## <span class="translation-source-anchor" id="binary-analysis"></span>बाइनरी विश्लेषण

### jtool

चूँकि अब कई बाइनरी mach ports एक्सपोज़ करने के लिए MIG का उपयोग करती हैं, इसलिए यह जानना उपयोगी है कि **MIG का उपयोग हुआ है, इसकी पहचान कैसे करें** और प्रत्येक संदेश ID पर **MIG कौन-से फ़ंक्शन चलाता है**।

[**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2) Mach-O बाइनरी से MIG की जानकारी पार्स कर सकता है, जो संदेश ID बताती है और निष्पादित किए जाने वाले फ़ंक्शन की पहचान करती है:

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

इसके अलावा, MIG फ़ंक्शन उस वास्तविक फ़ंक्शन के चारों ओर रैपर होते हैं जिसे कॉल किया जाता है। इसलिए, डिसअसेंबली प्राप्त करके और `BL` खोजकर, आप कॉल किए जा रहे वास्तविक फ़ंक्शन को ढूँढ़ सकते हैं:

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>असेंबली

पहले बताया गया था कि प्राप्त संदेश ID के अनुसार **सही फ़ंक्शन को कॉल करने** वाला फ़ंक्शन `myipc_server` था। हालाँकि, आम तौर पर आपके पास बाइनरी के सिंबल (फ़ंक्शन के नाम) नहीं होंगे, इसलिए यह देखना उपयोगी है कि डीकंपाइल करने पर यह **कैसा दिखता है** , क्योंकि यह हमेशा काफ़ी मिलता-जुलता होगा (इस फ़ंक्शन का कोड एक्सपोज़ किए गए फ़ंक्शनों से स्वतंत्र होता है):

{{#tabs}}
{{#tab name="myipc_server decompiled 1"}}

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    if (*(int32_t *)(var_10 + 0x14) <= 0x1f4 && *(int32_t *)(var_10 + 0x14) >= 0x1f4) {
            rax = *(int32_t *)(var_10 + 0x14);
            // Call to sign_extend_64 that can help to identifyf this function
            // This stores in rax the pointer to the call that needs to be called
            // Check the used of the address 0x100004040 (functions addresses array)
            // 0x1f4 = 500 (the starting ID)
<strong>            rax = *(sign_extend_64(rax - 0x1f4) * 0x28 + 0x100004040);
</strong>            var_20 = rax;
            // If - else, the if returns false, while the else call the correct function and returns true
<strong>            if (rax == 0x0) {
</strong>                    *(var_18 + 0x18) = **_NDR_record;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
                    var_4 = 0x0;
            }
            else {
                    // Calculated address that calls the proper function with 2 arguments
<strong>                    (var_20)(var_10, var_18);
</strong>                    var_4 = 0x1;
            }
    }
    else {
            *(var_18 + 0x18) = **_NDR_record;
            *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
            var_4 = 0x0;
    }
    rax = var_4;
    return rax;
}
</code></pre>

{{#endtab}}

{{#tab name="myipc_server decompiled 2"}}
यह Hopper के एक अलग मुफ़्त संस्करण में डीकंपाइल किया गया वही फ़ंक्शन है:

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    r31 = r31 - 0x40;
    saved_fp = r29;
    stack[-8] = r30;
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f | 0x0;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    r8 = *(int32_t *)(var_10 + 0x14);
    r8 = r8 - 0x1f4;
    if (r8 > 0x0) {
            if (CPU_FLAGS & G) {
                    r8 = 0x1;
            }
    }
    if ((r8 & 0x1) == 0x0) {
            r8 = *(int32_t *)(var_10 + 0x14);
            r8 = r8 - 0x1f4;
            if (r8 < 0x0) {
                    if (CPU_FLAGS & L) {
                            r8 = 0x1;
                    }
            }
            if ((r8 & 0x1) == 0x0) {
                    r8 = *(int32_t *)(var_10 + 0x14);
                    // 0x1f4 = 500 (the starting ID)
<strong>                    r8 = r8 - 0x1f4;
</strong>                    asm { smaddl     x8, w8, w9, x10 };
                    r8 = *(r8 + 0x8);
                    var_20 = r8;
                    r8 = r8 - 0x0;
                    if (r8 != 0x0) {
                            if (CPU_FLAGS & NE) {
                                    r8 = 0x1;
                            }
                    }
                    // Same if else as in the previous version
                    // Check the used of the address 0x100004040 (functions addresses array)
<strong>                    if ((r8 & 0x1) == 0x0) {
</strong><strong>                            *(var_18 + 0x18) = **0x100004000;
</strong>                            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                            var_4 = 0x0;
                    }
                    else {
                            // Call to the calculated address where the function should be
<strong>                            (var_20)(var_10, var_18);
</strong>                            var_4 = 0x1;
                    }
            }
            else {
                    *(var_18 + 0x18) = **0x100004000;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                    var_4 = 0x0;
            }
    }
    else {
            *(var_18 + 0x18) = **0x100004000;
            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
            var_4 = 0x0;
    }
    r0 = var_4;
    return r0;
}

</code></pre>

{{#endtab}}
{{#endtabs}}

दरअसल, अगर आप फ़ंक्शन **`0x100004000`** पर जाएँ, तो आपको **`routine_descriptor`** स्ट्रक्चर की ऐरे मिलेगी। स्ट्रक्चर का पहला एलिमेंट वह **पता** है जहाँ **फ़ंक्शन** लागू किया गया है, और **स्ट्रक्चर 0x28 बाइट लेता है**, इसलिए हर 0x28 बाइट पर (बाइट 0 से शुरू करके) आप 8 बाइट ले सकते हैं; इससे आपको **फ़ंक्शन का पता** मिलेगा जिसे कॉल किया जाएगा:

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

यह डेटा [**इस Hopper स्क्रिप्ट का उपयोग करके**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py) निकाला जा सकता है।

स्टेटफुल MIG मैसेज सीक्वेंस को सीड और फ़ज़ करने वाले वर्कफ़्लो के लिए, [Stateful Mach IPC fuzzing](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing) देखें।

### <span class="translation-source-anchor" id="debug"></span>डीबग

MIG द्वारा जनरेट किया गया कोड एंट्री और एग्ज़िट पर ऑपरेशनों के बारे में लॉग बनाने के लिए `kernel_debug` को भी कॉल करता है। इन्हें **`trace`** या **`kdv`** का उपयोग करके देखा जा सकता है: `kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [bootstrap_cmds — `migcom.tproj` (खुद MIG कंपाइलर)](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs` (MIG सबसिस्टम परिभाषा का उदाहरण)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h` (Mach मैसेज हेडर का लेआउट)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs` (टास्क सबसिस्टम की MIG परिभाषा)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
