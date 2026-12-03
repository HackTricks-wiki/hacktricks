# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>macOS Office Sandbox Atlatmaları

{{#include ../../../../../banners/hacktricks-training.md}}

Aşağıdakiler **Microsoft Office for Mac için tarihî sandbox kaçışlarıdır**. Yeniden kullanılabilir güven sınırı hatalarını belgelerler; ancak tam sürüm ve politika yeniden üretilmeden yamalanmış Office/macOS birleşimlerinin savunmasız olduğu varsayılmamalıdır.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>LaunchAgents aracılığıyla Word sandbox atlatması

Etkilenen uygulama, `com.apple.security.temporary-exception.sbpl` üzerinden özel bir sandbox kuralı kullanıyordu. Temel adı `~$` ile başlayan normal dosyalara izin veriyordu: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

Bu nedenle kaçış, `~/Library/LaunchAgents/~$escape.plist` içine bir LaunchAgent **`plist` dosyası yazmak** kadar kolaydı.

[**Orijinal rapora buradan**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/) göz atın.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Giriş Öğeleri ve zip aracılığıyla Word sandbox atlatması

İlk kaçıştan, Word'ün adı `~$` ile başlayan rastgele dosyalar yazabildiğini hatırlayın; ancak önceki güvenlik açığı yamalandıktan sonra `/Library/Application Scripts` veya `/Library/LaunchAgents` içine yazmak mümkün değildi.

Etkilenen sandbox, kullanıcı oturum açtığında başlatılan bir **Giriş Öğesi** oluşturulmasına izin veriyordu. Gösterilen yöntem, uygun şekilde imzalanmış/noter onaylı bir uygulama gerektiriyor ve rastgele bağımsız değişkenlere izin vermiyordu; bu yüzden ters kabuk bağımsız değişkeniyle `bash` eklemek yeterli değildi.<sup>[[2]](#references)</sup>

Önceki sandbox atlatmasından sonra Microsoft, `~/Library/LaunchAgents` içine dosya yazma seçeneğini devre dışı bıraktı. Ancak bir **zip dosyasını Giriş Öğesi olarak eklerseniz** , `Archive Utility`'nin onu bulunduğu konuma **açtığı** keşfedildi. Bu nedenle, `~/Library` içindeki `LaunchAgents` klasörü varsayılan olarak oluşturulmadığından, **`LaunchAgents/~$escape.plist` konumunda bir plist'i zip'lemek** ve kalıcılık hedefine ulaşması için zip dosyasını **`~/Library`** içine **yerleştirmek** mümkündü.

[**Orijinal rapora buradan**](https://objective-see.org/blog/blog_0x4B.html) göz atın.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Giriş Öğeleri ve .zshenv aracılığıyla Word sandbox atlatması

(İlk kaçıştan, Word'ün adı `~$` ile başlayan rastgele dosyalar yazabildiğini hatırlayın.)

Ancak önceki tekniğin bir kısıtlaması vardı: başka bir yazılım **`~/Library/LaunchAgents`** klasörünü oluşturmuşsa yöntem başarısız oluyordu. Bu nedenle bunun için farklı bir Giriş Öğeleri zinciri keşfedildi.

Bir saldırgan, yükü içeren **`.bash_profile`** ve **`.zshenv`** dosyalarını oluşturup arşivleyebilir; ardından ZIP dosyasını **kurbanın** ana dizinine **`~/~$escape.zip`** olarak yazabilir.

Ardından ZIP dosyasını ve **Terminal** 'i Giriş Öğeleri olarak ekleyin. Bir sonraki oturum açılışında Archive Utility, nokta dosyalarını kullanıcının ana dizinine çıkarır ve Terminal'in kabuğu uygun başlangıç dosyasını (`.bash_profile` gösterilen Bash yolunda veya Zsh için `.zshenv`) değerlendirir.<sup>[[3]](#references)</sup>

[**Orijinal rapora buradan**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) göz atın.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>open ve env değişkenleriyle Word sandbox atlatması

Sandbox içindeki süreçler, uygulamaların başlatılmasını **`open`** aracılığıyla yine de isteyebiliyordu. Başlatılan uygulama, Word'ün birebir sandbox profilini devralmak yerine kendi güvenlik bağlamında çalışıyordu.<sup>[[4]](#references)</sup>

Etkilenen `open` yardımcı programında, ortam değişkenlerini belirtmek için **`--env`** seçeneği bulunuyordu. İstismar, sandbox içinde `.zshenv` oluşturuyor, `HOME` değerini bu dizine ayarlıyor ve Zsh'nin dosyayı değerlendirmesi için Terminal'i başlatıyordu. Bildirilen zincir ayrıca yazımı hatalı olan özel değişkeni `__OSINSTALL_ENVIROMENT` olarak ayarlıyordu; tarihî PoC'yi yeniden oluştururken bu yazımı aynen koruyun.<sup>[[4]](#references)</sup>

[**Orijinal rapora buradan**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/) göz atın.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Open ve stdin ile Word Sandbox'ını Atlatma

**`open`** yardımcı programı ayrıca **`--stdin`** parametresini de destekliyordu (önceki atlatma yönteminden sonra `--env` kullanmak artık mümkün değildi).

Apple'ın Python uygulaması karantinaya alınmış bir betik dosyasını reddetse de güvenlik açığı içeren iş akışı, dosya tabanlı karantina denetimini atlayarak aynı betiği standart girdi üzerinden besleyebiliyordu:<sup>[[5]](#references)</sup>

1. Keyfi Python komutları içeren bir **`~$exploit.py`** dosyası bırakın.
2. `open --stdin='~$exploit.py' -a Python` komutunu çalıştırın. Başlatılan Python uygulaması bırakılan kodu standart girdiden alır ve güvenlik açığı bulunan sürümlerde, LaunchServices uygulamayı `launchd` altında oluşturduğu için Word'ün korumalı alanının dışında çalışır.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Korumalı Alandan Kaçış – macOS'te Microsoft Office](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [macOS'te Office Draması](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Office365 macOS Korumalı Alanından Kaçış](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [CVE-2021-30864'ün Teknik Analizi](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [macOS Uygulama Korumalı Alanı kaçış güvenlik açığının ortaya çıkarılması: CVE-2022-26706'ya derinlemesine bakış - Microsoft Güvenlik Blogu](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
