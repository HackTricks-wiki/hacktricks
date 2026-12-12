# <span class="translation-source-anchor" id="third-party-tools-and-resources"></span>第三方工具和资源

{{#include ../banners/hacktricks-training.md}}

此页面汇集了第三方工具和服务，并非推荐的测试方法。请确认每个项目仍在维护，并且仅在你获准评估的系统上使用这些工具；OWASP Web 安全测试指南为规划 Web 测试提供了一个结构化的起点。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="blueteam"></span>蓝队

- [https://github.com/yarox24/attack_monitor](https://github.com/yarox24/attack_monitor)
- [https://capsule8.com/blog/dont-get-kicked-out-a-tale-of-rootkits-and-other-backdoors/](https://capsule8.com/blog/dont-get-kicked-out-a-tale-of-rootkits-and-other-backdoors/)
- [https://github.com/ION28/BLUESPAWN](https://github.com/ION28/BLUESPAWN)
- [https://github.com/PaperMtn/lil-pwny](https://github.com/PaperMtn/lil-pwny)：检查已泄露的账户
- [https://github.com/rabobank-cdc/DeTTECT](https://github.com/rabobank-cdc/DeTTECT)

## OSINT

- [https://github.com/3vangel1st/kamerka](https://github.com/3vangel1st/kamerka)
- [https://github.com/BullsEye0/google_dork_list](https://github.com/BullsEye0/google_dork_list)
- [https://github.com/highmeh/lure](https://github.com/highmeh/lure)
- [https://www.shodan.io/](https://www.shodan.io)
- [https://censys.io/](https://censys.io)
- [https://webmii.com/](https://webmii.com/)
- [https://viz.greynoise.io/table](https://viz.greynoise.io/table)
- [https://www.zoomeye.org](https://www.zoomeye.org)
- [https://fofa.so](https://fofa.so)
- [https://www.onyphe.io](https://www.onyphe.io)
- [https://app.binaryedge.io](https://app.binaryedge.io)
- [https://hunter.io](https://hunter.io)
- [https://wigle.net](https://wigle.net)
- [https://ghostproject.fr](https://ghostproject.fr)
- [https://www.oshadan.com/](https://www.oshadan.com)
- [https://builtwith.com/](https://builtwith.com)
- [https://www.spiderfoot.net/](https://www.spiderfoot.net)
- [https://github.com/zricethezav/gitleaks](https://github.com/zricethezav/gitleaks)
- [https://www.nmmapper.com/sys/tools/subdomainfinder/](https://www.nmmapper.com/sys/tools/subdomainfinder/)：8 款子域名查找工具，包括 sublist3r、amass 等

## **Web**

- [https://github.com/AlisamTechnology/ATSCAN](https://github.com/AlisamTechnology/ATSCAN)
- [https://github.com/momenbasel/KeyFinder](https://github.com/momenbasel/KeyFinder)
- [https://github.com/hahwul/XSpear](https://github.com/hahwul/XSpear)
- [https://github.com/BitTheByte/Monitorizer/](https://github.com/BitTheByte/Monitorizer/)
- [https://github.com/spinkham/skipfish](https://github.com/spinkham/skipfish)
- [https://github.com/blark/aiodnsbrute](https://github.com/blark/aiodnsbrute)：异步暴力枚举域名
- [https://crt.sh/?q=%.yahoo.com](https://crt.sh/?q=%.yahoo.com)：子域名暴力枚举
- [https://github.com/tomnomnom/httprobe](https://github.com/tomnomnom/httprobe)：检查域名下的 Web 服务器是否可访问
- [https://github.com/aboul3la/Sublist3r](https://github.com/aboul3la/Sublist3r)：发现子域名
- [https://github.com/gwen001/github-search/blob/master/github-subdomains.py](https://github.com/gwen001/github-search/blob/master/github-subdomains.py)：在 GitHub 中发现子域名
- [https://github.com/robertdavidgraham/masscan](https://github.com/robertdavidgraham/masscan)：快速端口扫描
- [https://github.com/Threezh1/JSFinder](https://github.com/Threezh1/JSFinder)：从网站的 JS 文件中提取子域名和 URL
- [https://github.com/C1h2e1/MyFuzzingDict](https://github.com/C1h2e1/MyFuzzingDict)：Web 文件字典
- [https://github.com/TypeError/Bookmarks/blob/master/README.md](https://github.com/TypeError/Bookmarks/blob/master/README.md)：用于避免打开数十个 Repeater 标签页的 Burp 扩展
- [https://github.com/hakluke/hakrawler](https://github.com/hakluke/hakrawler)：获取资产
- [https://github.com/izo30/google-dorker](https://github.com/izo30/google-dorker)：Google 高级搜索语法
- [https://github.com/sehno/Bug-bounty/blob/master/bugbounty_checklist.md](https://github.com/sehno/Bug-bounty/blob/master/bugbounty_checklist.md)：Web 漏洞赏金检查清单
- [https://github.com/Naategh/dom-red](https://github.com/Naategh/dom-red)：检查域名列表是否存在开放重定向
- [https://github.com/prodigysml/Dr.-Watson](https://github.com/prodigysml/Dr.-Watson)：Burp 插件，可离线分析并发现域名、子域名和 IP 地址
- [https://github.com/hahwul/WebHackersWeapons](https://github.com/hahwul/WebHackersWeapons)：不同工具列表
- [https://github.com/gauravnarwani97/Trishul](https://github.com/gauravnarwani97/Trishul)：用于查找漏洞（SQLi、XSS、SSTI）的 Burp Suite 插件
- [https://github.com/fransr/postMessage-tracker](https://github.com/fransr/postMessage-tracker)：用于跟踪 post-message 功能的 Chrome 扩展程序
- [https://github.com/Quitten/Autorize](https://github.com/Quitten/Autorize)：自动身份验证测试（删除 Cookie 并尝试发送请求）
- [https://github.com/pikpikcu/xrcross](https://github.com/pikpikcu/xrcross)：XRCross 是一款用于重构、扫描和渗透测试 / 漏洞赏金测试的工具。该工具旨在测试 (XSS|SSRF|CORS|SSTI|IDOR|RCE|LFI|SQLI) 漏洞

## Windows

- [https://github.com/Mr-Un1k0d3r/PoisonHandler](https://github.com/Mr-Un1k0d3r/PoisonHandler)：横向移动
- [https://freddiebarrsmith.com/trix/trix.html](https://freddiebarrsmith.com/trix/trix.html)：LOL 二进制文件
- [https://gist.github.com/netbiosX/ee35fcd3722e401a38136cff7b751d79](https://gist.github.com/netbiosX/ee35fcd3722e401a38136cff7b751d79) ([https://pentestlab.blog/2020/01/13/persistence-image-file-execution-options-injection/](https://pentestlab.blog/2020/01/13/persistence-image-file-execution-options-injection/))：持久化
- [https://github.com/odzhan/injection](https://github.com/odzhan/injection)：Windows 进程注入技术
- [https://github.com/BankSecurity/Red_Team](https://github.com/BankSecurity/Red_Team)：红队脚本
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)：查找 Active Directory 组策略中的安全相关配置错误。
- [https://www.wietzebeukema.nl/blog/powershell-obfuscation-using-securestring](https://www.wietzebeukema.nl/blog/powershell-obfuscation-using-securestring)：Securestring 混淆
- [https://pentestlab.blog/2020/02/24/parent-pid-spoofing/](https://pentestlab.blog/2020/02/24/parent-pid-spoofing/)：父进程 PID 欺骗
- [https://github.com/the-xentropy/xencrypt](https://github.com/the-xentropy/xencrypt)：加密 PowerShell 负载
- [https://shells.systems/introducing-ninja-c2-the-c2-built-for-stealth-red-team-operations/](https://shells.systems/introducing-ninja-c2-the-c2-built-for-stealth-red-team-operations/)：隐蔽式 C2
- [https://windows-internals.com/faxing-your-way-to-system/](https://windows-internals.com/faxing-your-way-to-system/)：Windows 内部原理系列日志
- [https://bestestredteam.com/2018/10/02/tracking-pixel-in-microsoft-office-document/](https://bestestredteam.com/2018/10/02/tracking-pixel-in-microsoft-office-document/)：跟踪是谁打开了文档
- [https://github.com/Integration-IT/Active-Directory-Exploitation-Cheat-Sheet](https://github.com/Integration-IT/Active-Directory-Exploitation-Cheat-Sheet)：Active Directory 速查表

## <span class="translation-source-anchor" id="firmware"></span>固件

可帮助自动执行固件分析的工具：

- [https://github.com/craigz28/firmwalker](https://github.com/craigz28/firmwalker)
- [https://github.com/fkie-cad/FACT_core](https://github.com/fkie-cad/FACT_core)
- [https://gitlab.com/bytesweep/bytesweep-go](https://gitlab.com/bytesweep/bytesweep-go)

IoT 设备测试指南：

- [https://blog.mindedsecurity.com/2018/09/pentesting-iot-devices-part-1-static.html](https://blog.mindedsecurity.com/2018/09/pentesting-iot-devices-part-1-static.html)
- [https://blog.mindedsecurity.com/2018/10/pentesting-iot-devices-part-2-dynamic.html](https://blog.mindedsecurity.com/2018/10/pentesting-iot-devices-part-2-dynamic.html)

基础固件提取（视频）：[https://www.youtube.com/watch?v=Kxvpbu9STU4](https://www.youtube.com/watch?v=Kxvpbu9STU4)

易受攻击的练习固件：[IoTGoat](../hardware-physical-access/firmware-analysis/#vulnerable-firmware-to-practice)

如需使用存在漏洞和已修正的 QEMU 镜像进行差分物联网固件测试，请参阅 [IoTPwnBench 实验室工作流程](../hardware-physical-access/firmware-analysis/#compare-a-vulnerable-iot-image-with-its-corrected-twin)。

OWASP 固件测试方法：[https://github.com/scriptingxss/owasp-fstm](https://github.com/scriptingxss/owasp-fstm)

固件仿真：FIRMADYNE (https://github.com/firmadyne/firmadyne/) 是一个用于自动仿真和动态分析基于 Linux 的固件的平台。

对于特定语言的[源代码审查和 SAST 工作流](code-review-tools.md#multi-language-tools)，请参阅专门的章节，而不要使用这份跨界面资源列表。

## <span class="translation-source-anchor" id="other"></span>其他

- [https://twitter.com/HackAndDo/status/1202695084543791117](https://twitter.com/HackAndDo/status/1202695084543791117)
- [https://github.com/weev3/LKWA](https://github.com/weev3/LKWA)
- [https://h0mbre.github.io/Learn-C-By-Creating-A-Rootkit/](https://h0mbre.github.io/Learn-C-By-Creating-A-Rootkit/)
- [https://github.com/skelsec/jackdaw](https://github.com/skelsec/jackdaw)
- [https://github.com/CoatiSoftware/Sourcetrail](https://github.com/CoatiSoftware/Sourcetrail)：静态代码分析
- [https://www.hackerdecabecera.com/2019/12/blectf-capture-flag-en-formato-hardware.html](https://www.hackerdecabecera.com/2019/12/blectf-capture-flag-en-formato-hardware.html)：蓝牙低功耗 CTF
- [https://github.com/skeeto/endlessh](https://github.com/skeeto/endlessh)：SSH tarpit，会缓慢发送永无止境的横幅信息。
- AWS 和云工具：[https://github.com/toniblyx/my-arsenal-of-aws-security-tools](https://github.com/toniblyx/my-arsenal-of-aws-security-tools)
- 用于网络钓鱼的 IFS（星际文件系统）：[https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/using-the-interplanetary-file-system-for-offensive-operations/](https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/using-the-interplanetary-file-system-for-offensive-operations/)
- IP 轮换服务：[https://medium.com/@lokeshdlk77/how-to-rotate-ip-address-in-brute-force-attack-e66407259212](https://medium.com/@lokeshdlk77/how-to-rotate-ip-address-in-brute-force-attack-e66407259212)
- Linux rootkit：[https://github.com/aesophor/satanic-rootkit](https://github.com/aesophor/satanic-rootkit)
- [https://theia-ide.org/](https://theia-ide.org)：在线 IDE
- [https://github.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters/](https://github.com/nahamsec/Resources-for-Beginner-Bug-Bounty-Hunters/)：Bug Bounty 入门资源
- [https://medium.com/macoclock/jailbreak-and-stuff-kickstart-tools-and-techniques-for-ios-application-pentesting-6fa53a3987ab](https://medium.com/macoclock/jailbreak-and-stuff-kickstart-tools-and-techniques-for-ios-application-pentesting-6fa53a3987ab)：iOS 渗透测试工具
- [https://github.com/random-robbie/keywords/blob/master/keywords.txt](https://github.com/random-robbie/keywords/blob/master/keywords.txt)：关键词
- [https://github.com/ElevenPaths/HomePWN](https://github.com/ElevenPaths/HomePWN)：IoT 黑客技术（Wi-Fi、BLE、SSDP、mDNS）
- [https://github.com/rackerlabs/scantron](https://github.com/rackerlabs/scantron)：自动化扫描
- [https://github.com/doyensec/awesome-electronjs-hacking](https://github.com/doyensec/awesome-electronjs-hacking)：此列表旨在涵盖与 Electron.js 安全相关的主题。
- [https://github.com/serain/bbrecon](https://github.com/serain/bbrecon)：有关 BB 计划的信息

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [OWASP Web 安全测试指南](https://owasp.org/www-project-web-security-testing-guide/)

{{#include ../banners/hacktricks-training.md}}
