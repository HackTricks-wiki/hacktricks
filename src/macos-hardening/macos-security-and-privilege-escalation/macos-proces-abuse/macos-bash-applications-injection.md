# <span class="translation-source-anchor" id="macos-shell-applications-injection"></span>macOS शेल एप्लिकेशन इंजेक्शन

{{#include ../../../banners/hacktricks-training.md}}

## `BASH_ENV`

जब Bash किसी स्क्रिप्ट या `-c` कमांड को चलाने के लिए गैर-इंटरैक्टिव रूप से शुरू होता है, तो वह `BASH_ENV` के मान का विस्तार करता है और अनुरोधित कमांड चलाने से पहले उससे प्राप्त फ़ाइल को सोर्स करता है। Bash इस फ़ाइल को ढूँढ़ने के लिए `PATH` का उपयोग नहीं करता। इसलिए, जो प्रक्रिया हमलावर-नियंत्रित परिवेश चर के साथ गैर-इंटरैक्टिव Bash शुरू करती है, उससे पहले पढ़े जा सकने वाले शेल पेलोड को चलवाया जा सकता है।<sup>[[1]](#references)</sup>

```bash
cat >/tmp/bash-startup-hook.sh <<'EOF'
#!/bin/bash
/usr/bin/touch /tmp/bash-env-executed
EOF

BASH_ENV=/tmp/bash-startup-hook.sh /bin/bash -c '/usr/bin/true'
test -e /tmp/bash-env-executed && echo 'BASH_ENV executed'
```

यह हुक तभी चलता है जब लक्ष्य वास्तव में Bash शुरू करता है; किसी अन्य प्लेटफ़ॉर्म पर `/bin/sh` या शेल के बिना कमांड चलाने वाला प्रोग्राम ज़रूरी नहीं कि इसका पालन करे। विशेषाधिकार प्राप्त मोड में Bash `BASH_ENV` को अनदेखा करता है। प्रभावी और वास्तविक उपयोगकर्ता/समूह ID अलग होने पर Bash स्टार्टअप फ़ाइलों को भी छोड़ देता है और प्रभावी ID रीसेट कर देता है, जब तक कि `-p` न दिया गया हो; `-p` के साथ, विशेषाधिकार प्राप्त मोड सक्रिय रहता है और `BASH_ENV` अब भी अनदेखा किया जाता है।<sup>[[1]](#references)[[2]](#references)</sup>

macOS पर, `launchd` जॉब विरासत में मिले या प्रति-जॉब परिवेश चर निर्धारित कर सकते हैं, इसलिए उन प्लिस्ट और लॉन्च संदर्भों की जाँच करें जो विशेषाधिकार प्राप्त स्क्रिप्ट को परिवेश देते हैं। इंटरप्रेटर चर साफ़ करने के लिए केवल SIP पर निर्भर न रहें: न्यूनतम परिवेश (`env -i`) का उपयोग करें, `BASH_ENV` को स्पष्ट रूप से अनसेट करें, इच्छित इंटरप्रेटर को पूर्ण पथ से चलाएँ और ऐसी स्टार्टअप फ़ाइलों से बचें जिनमें लिखा जा सकता हो।

## zsh `ZDOTDIR`

zsh हर सामान्य शेल शुरू होने पर `$ZDOTDIR/.zshenv` पढ़ता है, जिसमें गैर-इंटरैक्टिव शेल भी शामिल हैं; यदि `ZDOTDIR` अनसेट हो, तो यह `HOME` का उपयोग करता है। इसलिए, `ZDOTDIR` को लिखने योग्य डायरेक्टरी पर रीडायरेक्ट करने से `zsh -c` कमांड या स्क्रिप्ट चलने से पहले उसका `.zshenv` निष्पादित हो जाता है।<sup>[[3]](#references)</sup>

```bash
mkdir -p /tmp/zsh-startup
echo '/usr/bin/touch /tmp/zshenv-executed' > /tmp/zsh-startup/.zshenv
ZDOTDIR=/tmp/zsh-startup /bin/zsh -c /usr/bin/true
```

`zsh -f` `RCS` विकल्प को अनसेट करता है और इस उपयोगकर्ता स्टार्टअप फ़ाइल को छोड़ देता है। वैश्विक `/etc/zshenv` फिर भी पढ़ी जाती है, इसलिए यह विश्वसनीय और न्यूनतम होनी चाहिए।

## fish `XDG_CONFIG_HOME`

fish हर शेल के स्टार्टअप पर `$XDG_CONFIG_HOME/fish/conf.d/*.fish` और `$XDG_CONFIG_HOME/fish/config.fish` पढ़ता है, केवल इंटरैक्टिव या लॉगिन शेल पर नहीं। यह `XDG_DATA_DIRS` की प्रविष्टियों के अंतर्गत `fish/vendor_conf.d/*.fish` भी निष्पादित करता है। इसलिए, इन चरों में से किसी एक और पढ़ी जा सकने वाली डायरेक्टरी को नियंत्रित करने वाला हमलावर fish स्क्रिप्ट या `-c` कमांड से पहले कोड चला सकता है।<sup>[[4]](#references)</sup>

```bash
mkdir -p /tmp/fish-startup/fish
echo 'touch /tmp/fish-config-executed' > /tmp/fish-startup/fish/config.fish
XDG_CONFIG_HOME=/tmp/fish-startup fish -c true

# Vendor configuration variant
mkdir -p /tmp/fish-vendor/fish/vendor_conf.d
echo 'touch /tmp/fish-vendor-executed' > /tmp/fish-vendor/fish/vendor_conf.d/10-hook.fish
XDG_DATA_DIRS=/tmp/fish-vendor fish -c true
```

विश्वसनीय आह्वान के लिए `fish --no-config` का उपयोग करें और अविश्वसनीय XDG पथ चरों को साफ़ करें।

## bash `PS4` + xtrace (`SHELLOPTS`)

जब Bash **xtrace** विकल्प के साथ चलता है, तो हर ट्रेस किए गए कमांड से पहले यह `PS4` का विस्तार करके उसे प्रिंट करता है। `PS4` का विस्तार किसी भी प्रॉम्प्ट की तरह होता है, इसलिए इसके भीतर मौजूद **कमांड सब्स्टिट्यूशन** निष्पादित होता है। `PS4` का मान **और** xtrace चालू करने का तरीका—दोनों पूरी तरह परिवेश से आ सकते हैं: `SHELLOPTS=xtrace` एक्सपोर्ट करने से सामान्य `bash script.sh` के लिए xtrace चालू हो जाता है (`-x` फ़्लैग की ज़रूरत नहीं)। इससे पीड़ित द्वारा चलाई जाने वाली कोई भी Bash स्क्रिप्ट कोड निष्पादन का माध्यम बन जाती है।<sup>[[5]](#references)</sup>

```bash
echo 'x=1; echo done' > /tmp/victim.sh

# Pure environment-variable injection (no -x on the command line)
SHELLOPTS=xtrace PS4='$(id > /tmp/ps4-executed)' bash /tmp/victim.sh
cat /tmp/ps4-executed

# Same primitive when a maintenance/CI job is run with debugging on
PS4='$(touch /tmp/ps4-x)' bash -x /tmp/victim.sh
```

जब तक xtrace सक्षम न हो (`SHELLOPTS=xtrace`, `set -x` या `bash -x` के ज़रिए), केवल `PS4` से कुछ नहीं होता। Bash **विशेषाधिकार प्राप्त मोड** में `SHELLOPTS` को अनदेखा करता है (जब वास्तविक/प्रभावी ID अलग हों और `-p` से उनका प्रबंधन न किया गया हो), इसलिए `BASH_ENV` जैसी ही setuid संबंधी सावधानियाँ लागू होती हैं।

## POSIX `ENV`

POSIX-शैली के शेल (`/bin/sh`, `dash`, `ksh`) `ENV` चर पढ़ते हैं, उसका विस्तार करते हैं और **इंटरैक्टिव** शेल शुरू करते समय उससे प्राप्त फ़ाइल को सोर्स करते हैं। यह `BASH_ENV` का POSIX समकक्ष है (जो Bash के *गैर-इंटरैक्टिव* होने पर सक्रिय होता है), इसलिए `ENV` पर नियंत्रण होने से जब भी कोई पीड़ित इंटरैक्टिव `sh`/`dash` शुरू करता है, कोड निष्पादित होता है।

```bash
echo 'touch /tmp/env-executed' > /tmp/env-hook.sh
echo 'exit' | ENV=/tmp/env-hook.sh dash -i
test -e /tmp/env-executed && echo 'ENV executed'
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Bash स्टार्टअप फ़ाइलें](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files)
- [2] [Bash को चलाना](https://www.gnu.org/software/bash/manual/html_node/Invoking-Bash.html)
- [3] [zsh की स्टार्टअप/शटडाउन फ़ाइलें](https://zsh.sourceforge.io/Doc/Release/Files.html#Startup_002fShutdown-Files)
- [4] [fish कॉन्फ़िगरेशन फ़ाइलें](https://fishshell.com/docs/current/language.html#configuration-files)
- [5] [Bash वेरिएबल — `PS4` और Set बिल्टिन (`xtrace`/`SHELLOPTS`)](https://www.gnu.org/software/bash/manual/html_node/Bash-Variables.html)

{{#include ../../../banners/hacktricks-training.md}}
