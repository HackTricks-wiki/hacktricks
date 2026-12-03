# <span class="translation-source-anchor" id="macos-dyld-process"></span>macOS Dyld प्रक्रिया

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

Mach-o बाइनरी का वास्तविक **एंट्री पॉइंट** डायनैमिक लिंकर है, जिसे `LC_LOAD_DYLINKER` में परिभाषित किया जाता है और जो आम तौर पर `/usr/lib/dyld` होता है।<sup>[[3]](#references)</sup>

इस लिंकर को सभी निष्पादन योग्य लाइब्रेरी ढूँढ़नी होंगी, उन्हें मेमोरी में मैप करना होगा और सभी नॉन-लेज़ी लाइब्रेरी को लिंक करना होगा। इस प्रक्रिया के बाद ही बाइनरी का एंट्री पॉइंट निष्पादित होगा।

बेशक, **`dyld`** की कोई निर्भरता नहीं होती (यह सिस्टम कॉल और libSystem के अंशों का उपयोग करता है)।

> [!CAUTION]
> अगर इस लिंकर में कोई भेद्यता हो, तो चूँकि यह किसी भी बाइनरी को निष्पादित करने से पहले (यहाँ तक कि अत्यधिक विशेषाधिकार प्राप्त बाइनरी को भी) निष्पादित होता है, इसलिए **विशेषाधिकार बढ़ाना** संभव होगा।

### <span class="translation-source-anchor" id="flow"></span>प्रवाह

Dyld को **`dyldboostrap::start`** द्वारा लोड किया जाएगा, जो **स्टैक कैनरी** जैसी चीज़ें भी लोड करेगा। ऐसा इसलिए है क्योंकि इस फ़ंक्शन को अपने **`apple`** आर्ग्युमेंट वेक्टर में यह और अन्य **संवेदनशील** **मान** प्राप्त होंगे।<sup>[[1]](#references)</sup>

**`dyls::_main()`** dyld का एंट्री पॉइंट है और इसका पहला काम `configureProcessRestrictions()` चलाना है, जो आम तौर पर **`DYLD_*`** पर्यावरण चर को प्रतिबंधित करता है, जिनकी व्याख्या यहाँ की गई है:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

इसके बाद, यह dyld साझा कैश को मैप करता है, जिसमें सभी महत्वपूर्ण सिस्टम लाइब्रेरी पहले से लिंक होती हैं। फिर यह उन लाइब्रेरी को मैप करता है जिन पर बाइनरी निर्भर करती है और जब तक सभी आवश्यक लाइब्रेरी लोड न हो जाएँ, तब तक यह प्रक्रिया पुनरावर्ती रूप से जारी रहती है। इसलिए:

1. यह `DYLD_INSERT_LIBRARIES` से प्रविष्ट की गई लाइब्रेरी लोड करना शुरू करता है (यदि अनुमति हो)
2. फिर साझा कैश वाली लाइब्रेरी
3. फिर इंपोर्ट की गई लाइब्रेरी
   1. फिर पुनरावर्ती रूप से लाइब्रेरी इंपोर्ट करना जारी रखता है

सभी लाइब्रेरी लोड हो जाने के बाद, इन लाइब्रेरी के **इनिशियलाइज़र** चलाए जाते हैं। इन्हें `LC_ROUTINES[_64]` में परिभाषित **`__attribute__((constructor))`** का उपयोग करके (अब अप्रचलित) या `S_MOD_INIT_FUNC_POINTERS` फ़्लैग वाले सेक्शन में पॉइंटर के ज़रिए कोड किया जाता है (आमतौर पर: **`__DATA.__MOD_INIT_FUNC`**)।

टर्मिनेटर को **`__attribute__((destructor))`** से कोड किया जाता है और वे `S_MOD_TERM_FUNC_POINTERS` फ़्लैग वाले सेक्शन में स्थित होते हैं (**`__DATA.__mod_term_func`**)।

यह भी देखें: [Reflective Mach-O Loading](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>स्टब्स

macOS की सभी बाइनरी डायनैमिक रूप से लिंक की जाती हैं। इसलिए, उनमें कुछ स्टब सेक्शन होते हैं, जो अलग-अलग मशीनों और संदर्भों में बाइनरी को सही कोड तक पहुँचने में मदद करते हैं। बाइनरी निष्पादित होने पर dyld ही वह मस्तिष्क है जिसे इन पतों का समाधान करना होता है (कम-से-कम नॉन-लेज़ी पतों का)।

बाइनरी में कुछ स्टब सेक्शन:

- **`__TEXT.__[auth_]stubs`**: `__DATA` सेक्शन से पॉइंटर
- **`__TEXT.__stub_helper`**: कॉल किए जाने वाले फ़ंक्शन की जानकारी के साथ डायनैमिक लिंकिंग लागू करने वाला छोटा कोड
- **`__DATA.__[auth_]got`**: ग्लोबल ऑफ़सेट टेबल (आयातित फ़ंक्शनों के पते, समाधान होने पर, (लोड समय पर बाइंड किए जाते हैं क्योंकि इन्हें `S_NON_LAZY_SYMBOL_POINTERS` फ़्लैग से चिह्नित किया गया है))
- **`__DATA.__nl_symbol_ptr`**: नॉन-लेज़ी सिम्बल पॉइंटर (लोड समय पर बाइंड किए जाते हैं क्योंकि इन्हें `S_NON_LAZY_SYMBOL_POINTERS` फ़्लैग से चिह्नित किया गया है))
- **`__DATA.__la_symbol_ptr`**: लेज़ी सिम्बल पॉइंटर (पहुँचने पर पहली बार बाइंड किए जाते हैं)

> [!WARNING]
> ध्यान दें कि "auth\_" उपसर्ग वाले पॉइंटर, सुरक्षा के लिए एक ही प्रक्रिया में एन्क्रिप्शन कुंजी (PAC) का उपयोग करते हैं। इसके अलावा, पॉइंटर को फ़ॉलो करने से पहले सत्यापित करने के लिए arm64 निर्देश `BLRA[A/B]` का उपयोग किया जा सकता है। और RET पते के बजाय RETA\[A/B] का उपयोग किया जा सकता है।\
> दरअसल, **`__TEXT.__auth_stubs`** में मौजूद कोड पॉइंटर को प्रमाणित करने के लिए अनुरोधित फ़ंक्शन को कॉल करने में **`braa`** के बजाय **`bl`** का उपयोग करेगा।
>
> यह भी ध्यान दें कि dyld के मौजूदा संस्करण **सब कुछ नॉन-लेज़ी के रूप में लोड करते हैं**।

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>लेज़ी सिम्बल ढूँढ़ना

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

डिसअसेंबली का दिलचस्प हिस्सा:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

यह देखा जा सकता है कि printf को कॉल करने के लिए जंप **`__TEXT.__stubs`** पर जाता है:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

**`__stubs`** सेक्शन के डिसअसेंबली में:

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

आप देख सकते हैं कि हम **GOT के पते पर जंप कर रहे हैं**, जिसका इस मामले में नॉन-लेज़ी समाधान हो चुका है और इसमें printf फ़ंक्शन का पता होगा।

अन्य स्थितियों में, सीधे GOT पर जंप करने के बजाय, यह **`__DATA.__la_symbol_ptr`** पर जंप कर सकता है, जो उस फ़ंक्शन को दर्शाने वाला मान लोड करेगा जिसे लोड करने की कोशिश की जा रही है, फिर **`__TEXT.__stub_helper`** पर जंप करेगा, जो **`__DATA.__nl_symbol_ptr`** पर जंप करता है। इसमें **`dyld_stub_binder`** का पता होता है, जो पैरामीटर के रूप में फ़ंक्शन की संख्या और एक पता लेता है।\
बाइंडर सिम्बल का समाधान करता है और उसके **`__DATA.__la_symbol_ptr`** स्लॉट को अपडेट करता है। बाद की कॉल में स्टब उस समाधान किए गए पॉइंटर का उपयोग करता है; इसे `__TEXT.__stub_helper` में फिर से नहीं लिखा जाता।<sup>[[5]](#references)</sup>

> [!TIP]
> हालाँकि, ध्यान दें कि dyld के मौजूदा संस्करण सब कुछ नॉन-लेज़ी के रूप में लोड करते हैं।

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Dyld ऑपकोड

अंत में, **`dyld_stub_binder`** को दर्शाया गया फ़ंक्शन ढूँढ़कर उसे उचित पते पर लिखना होता है, ताकि उसे फिर से न ढूँढ़ना पड़े। ऐसा करने के लिए, यह dyld के भीतर ऑपकोड (एक परिमित अवस्था मशीन) का उपयोग करता है।

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[] आर्ग्युमेंट वेक्टर

macOS में main फ़ंक्शन को वास्तव में 3 के बजाय 4 आर्ग्युमेंट मिलते हैं। चौथे को apple कहा जाता है और हर प्रविष्टि `key=value` के रूप में होती है। उदाहरण के लिए:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> जब तक ये मान main फ़ंक्शन तक पहुँचते हैं, तब तक इनमें से संवेदनशील जानकारी हटा दी गई होती है; अन्यथा यह डेटा लीक होता।

main में जाने से पहले डीबग करके ये सभी दिलचस्प मान देखना संभव है:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

यह dyld द्वारा एक्सपोर्ट की गई एक संरचना है, जिसमें dyld की स्थिति के बारे में जानकारी होती है। यह जानकारी [**सोर्स कोड**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h) में मिल सकती है, जैसे संस्करण, dyld_image_info ऐरे का पॉइंटर, dyld_image_notifier का पॉइंटर, क्या proc साझा कैश से अलग है, क्या libSystem initializer को कॉल किया गया था, dyls के अपने Mach हेडर का पॉइंटर, dyld संस्करण स्ट्रिंग का पॉइंटर...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>dyld एनवायरनमेंट वेरिएबल

### <span class="translation-source-anchor" id="debug-dyld"></span>dyld डीबग करें

dyld क्या कर रहा है, यह समझने में मदद करने वाले दिलचस्प एनवायरनमेंट वेरिएबल:

- **DYLD_PRINT_LIBRARIES**

लोड की गई हर लाइब्रेरी की जाँच करें:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

जाँचें कि हर लाइब्रेरी कैसे लोड की गई है:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

हर लाइब्रेरी का initializer चलते समय प्रिंट करें:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>रनटाइम लाइब्रेरी रिज़ॉल्यूशन का ट्रेस करें

जिस लॉन्च को आप नियंत्रित कर सकते हैं, उसमें कोई प्रतिस्थापन dylib रखने से पहले `@rpath` या कमज़ोर-लाइब्रेरी उम्मीदवार का ट्रेस करें। `DYLD_PRINT_SEARCHING` dyld द्वारा विचार किए गए पाथ दिखाता है, जबकि `DYLD_PRINT_LIBRARIES` वास्तव में लोड की गई इमेज दिखाता है। `DYLD_PRINT_LOADERS` `JustInTimeLoader` और `PrebuiltLoader` में अंतर बताता है और पहले से बने loader set के उपयोग की जानकारी देता है।<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

उस इमेज की पहचान करने वाली `LC_RPATH` पंक्ति देखें जिसने रन पाथ दिया, फिर `possible path(...)` उम्मीदवारों की तुलना `found: dylib-from-disk`, `found: dylib-from-cache` या अस्वीकृति से करें। उम्मीदवार पाथ इस बात का **सबूत नहीं** है कि dylib लोड हुई। अपेक्षित लाइब्रेरी से पहले मौजूद पहला उपयोगी डिस्क पाथ ऐसा है जिसकी लेखन-अनुमति और [लाइब्रेरी-वैलिडेशन प्रतिबंधों](./#library-validation) की जाँच करनी चाहिए।<sup>[[7]](#references)</sup>

पहले से बना loader, पूरा पाथ सर्च दोहराने के बजाय रिकॉर्ड की गई निर्भरता जानकारी का फिर से उपयोग कर सकता है। इसलिए, सर्च का विरल आउटपुट इस बात का सबूत नहीं है कि किसी इमेज की कोई निर्भरता नहीं है; उसके लोड कमांड `otool -l` से देखें और लाइब्रेरी सूची की तुलना करें।<sup>[[8]](#references)</sup> इन डायग्नॉस्टिक्स के लिए dyld की print-variable अनुमति भी आवश्यक है, इसलिए कोई संरक्षित टार्गेट उन्हें पूरी तरह अनदेखा कर सकता है।<sup>[[2]](#references)</sup> वास्तविक प्रतिस्थापन-लाइब्रेरी की पूर्वापेक्षाओं के लिए [Dylib Hijacking](./#dylib-hijacking) देखें।

### <span class="translation-source-anchor" id="others"></span>अन्य

नीचे दिए गए कुछ स्विच पुराने dyld रिलीज़ के लिए विशिष्ट हैं। यह मानने के बजाय कि हर वेरिएबल अब भी काम करता है, टार्गेट संस्करण में उसका समर्थन जाँचें।<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: लेज़ी बाइंडिंग का समाधान नॉन-लेज़ी बाइंडिंग के साथ किया जाता है
- `DYLD_DISABLE_PREFETCH`: \_\_DATA और \_\_LINKEDIT सामग्री की प्रीफ़ेचिंग अक्षम करें
- `DYLD_FORCE_FLAT_NAMESPACE`: सिंगल-लेवल बाइंडिंग
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: रिज़ॉल्यूशन पथ
- `DYLD_INSERT_LIBRARIES`: एक विशिष्ट लाइब्रेरी लोड करें
- `DYLD_PRINT_TO_FILE`: dyld डिबग जानकारी फ़ाइल में लिखें
- `DYLD_PRINT_APIS`: libdyld API कॉल प्रिंट करें
- `DYLD_PRINT_APIS_APP`: मुख्य प्रोग्राम द्वारा की गई libdyld API कॉल प्रिंट करें
- `DYLD_PRINT_BINDINGS`: बाइंड होने पर सिम्बल प्रिंट करें
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): वीक सिम्बल बाइंडिंग प्रिंट करें
- `DYLD_PRINT_CODE_SIGNATURES`: कोड सिग्नेचर पंजीकरण कार्रवाइयाँ प्रिंट करें
- `DYLD_PRINT_DOFS`: लोड होते समय D-Trace ऑब्जेक्ट फ़ॉर्मैट सेक्शन प्रिंट करें
- `DYLD_PRINT_ENV`: dyld द्वारा देखे गए एनवायरनमेंट वेरिएबल प्रिंट करें
- `DYLD_PRINT_INTERPOSING`: इंटरपोज़िंग कार्रवाइयाँ प्रिंट करें
- `DYLD_PRINT_LIBRARIES`: लोड की गई लाइब्रेरियाँ प्रिंट करें
- `DYLD_PRINT_OPTS`: लोड विकल्प प्रिंट करें
- `DYLD_PRINT_REBASINGS` (dyld2): सिम्बल रीबेसिंग कार्रवाइयाँ प्रिंट करें
- `DYLD_PRINT_RPATHS` (dyld2): `@rpath` के विस्तार प्रिंट करें
- `DYLD_PRINT_SEGMENTS`: Mach-O सेगमेंट की मैपिंग प्रिंट करें
- `DYLD_PRINT_STATISTICS`: समय संबंधी आँकड़े प्रिंट करें
- `DYLD_PRINT_STATISTICS_DETAILS`: समय संबंधी विस्तृत आँकड़े प्रिंट करें
- `DYLD_PRINT_WARNINGS`: चेतावनी संदेश प्रिंट करें
- `DYLD_SHARED_CACHE_DIR`: साझा लाइब्रेरी कैश के लिए उपयोग किया जाने वाला पथ
- `DYLD_SHARED_REGION`: "उपयोग", "निजी", "बचें"
- `DYLD_USE_CLOSURES`: क्लोज़र सक्षम करें

कुछ इस तरह से और जानकारी मिल सकती है:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

या [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) से dyld प्रोजेक्ट डाउनलोड करके फ़ोल्डर के भीतर यह कमांड चलाएँ:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [dyld — `dyld/dyldMain.cpp` (प्रक्रिया प्रारंभ पथ)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (प्रक्रिया/सुरक्षा कॉन्फ़िगरेशन)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (`execve` का कर्नेल पक्ष, dyld लोड करना)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (`dyld_all_image_infos` संरचना)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — लेज़ी और नॉन-लेज़ी सिम्बल पॉइंटर बाइंडिंग](https://github.com/meta/fishhook)
- [6] [dyld(1) — डायनेमिक-लिंकर डायग्नोस्टिक्स](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — रनटाइम लाइब्रेरी-पाथ खोज](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — प्रीबिल्ट और जस्ट-इन-टाइम लोडर](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — पुराने डायग्नोस्टिक वेरिएबल नाम](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
