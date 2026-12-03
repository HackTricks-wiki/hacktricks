# <span class="translation-source-anchor" id="macos-nodejs-applications-injection"></span>macOS Node.js Uygulamalarına Enjeksiyon

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Genel bakış

Bir saldırgan, sonunda **Node.js** 'i başlatan bir sürecin ortamını denetleyebiliyorsa (`node` ikilisini doğrudan veya `npm`, `npx`, `yarn`, `pnpm`, `eslint`, `tsc`, `next` gibi Node tabanlı herhangi bir CLI aracını), birkaç ortam değişkeni, çalışma zamanının hedef program çalışmadan önce saldırganın denetimindeki JavaScript'i **yükleyip çalıştırmasına** olanak tanır. Bu, diğer çalışma zamanlarındaki `PERL5OPT`/`RUBYOPT`/`_JAVA_OPTIONS` ailelerine eşdeğer bir kod yürütme olanağıdır.

Önceden yüklenen kod, kurbanla aynı uid, ortam, dosya tanımlayıcıları ve yetkilere sahip **aynı süreçte** çalışır; bu nedenle daha ayrıcalıklı bir süreç, devralınan veya saldırganın etkileyebildiği bir ortamla Node'u başlattığında bu, doğrudan bir enjeksiyon/ayrıcalık yükseltme vektörüdür.

## <span class="translation-source-anchor" id="node_options----require-file-backed"></span>`NODE_OPTIONS` — `--require` (dosya tabanlı)

`NODE_OPTIONS`, içeriği ek komut satırı bayraklarıymış gibi ayrıştırılır. `--require` (`-r`), bir CommonJS modülünü giriş noktasından **önce** yükler; böylece modülün en üst düzey kodu önce çalışır.<sup>[[1]](#references)</sup>

```bash
# Target script
echo "console.log('target script ran')" > /tmp/victim.js

# Attacker-controlled preload module
echo "require('fs').writeFileSync('/tmp/node-require-executed','x'); console.log('[require preload]')" > /tmp/preload.js

NODE_OPTIONS="--require /tmp/preload.js" node /tmp/victim.js
# [require preload]
# target script ran
```

## <span class="translation-source-anchor" id="node_options----import-with-a-data-url-fileless"></span>`NODE_OPTIONS` — `--import` ile `data:` URL'si (dosyasız)

**Node 20.6** 'dan itibaren `--import` bir `data:text/javascript,<code>` URL'sini kabul eder ve ES modülü JavaScript'ini **satır içi olarak, diskte dosya veya modül dizini olmadan** önceden yüklemenize olanak tanır. Kod **tamamen URL kodlamalı** olmalıdır (ham bir boşluk veya `#`, data URL'sini keser ve `SyntaxError` hatasına yol açar).<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Build a fully URL-encoded data: URL payload
node -e 'const js="import(\"fs\").then(f=>f.writeFileSync(\"/tmp/node-import-executed\",\"x\"));console.log(\"[import preload]\")"; console.log("data:text/javascript,"+encodeURIComponent(js))' > /tmp/dataurl.txt

NODE_OPTIONS="--import $(cat /tmp/dataurl.txt)" node /tmp/victim.js
# [import preload]
# target script ran
```

Bu, bulutta kötüye kullanılan tekniktir. Örneğin, yürütme rolüyle kod çalıştırmak için bir AWS Lambda işlevinin yapılandırmasına `NODE_OPTIONS` enjekte edilir (`lambda:UpdateFunctionConfiguration`; `iam:PassRole` gerekmez).

> [!TIP]
> `NODE_OPTIONS` **doğrudan kod çalıştıramaz** : `--eval`/`-e`, `-p` gibi bayraklar veya bir betik yolu açıkça reddedilir (`node: --eval is not allowed in NODE_OPTIONS`). Bunun yerine kodu belirtmek için `--require`/`--import` kullanın.

## <span class="translation-source-anchor" id="node_options--custom-loaders--other-startup-flags"></span>`NODE_OPTIONS` — özel yükleyiciler / diğer başlangıç bayrakları

`NODE_OPTIONS`, saldırgan kodunu çalıştıran yan etkilere sahip diğer başlangıcı etkileyen bayrakları da dikkate alır; örneğin bir ESM yükleyici kancası:

```bash
# Node >= 20.6 (loader hooks run in a separate thread)
NODE_OPTIONS="--import ./hooks.mjs" node app.mjs
# Older Node
NODE_OPTIONS="--experimental-loader ./hooks.mjs" node app.mjs
```

Alt süreç olarak `node` başlatan Node tabanlı herhangi bir başlatıcı genellikle **`NODE_OPTIONS`'ı aktarır**; dolayısıyla bu değişkeni bir kez enjekte etmek bütün bir araç zincirini etkileyebilir (`npm run …`, `npx`, derleme araçları, test çalıştırıcıları, dil sunucuları).

## `NODE_REPL_EXTERNAL_MODULE`

Node bir **etkileşimli REPL** başlattığında, `NODE_REPL_EXTERNAL_MODULE` tarafından belirtilen modülü yükler ve en üst düzey kodunu çalıştırır. Bu, kurban etkileşimli bir `node`/`node -i` kabuğu başlattığında (geliştirme araçları, bakım konsolları) kullanışlıdır.<sup>[[3]](#references)</sup>

```bash
echo "require('fs').writeFileSync('/tmp/node-repl-executed','x'); module.exports={};" > /tmp/replmod.js
printf '.exit\n' | NODE_REPL_EXTERNAL_MODULE=/tmp/replmod.js node -i
ls -la /tmp/node-repl-executed
```

> [!WARNING]
> `NODE_REPL_EXTERNAL_MODULE`, bir alt süreç başlatılırken [`kDisableNodeOptionsEnv`](https://nodejs.org/api/cli.html) koruması kullanıldığında bilinçli olarak **yok sayılır** ; ancak doğrudan başlatılan etkileşimli REPL bu değişkeni dikkate alır.

## Electron (`ELECTRON_RUN_AS_NODE`)

Electron uygulamaları, **`ELECTRON_RUN_AS_NODE=1`** ile başlatıldıklarında Node çalışma zamanının tamamını yeniden sunar; bu durumda yukarıdaki `NODE_OPTIONS` vektörlerinin tümü (çoğu zaman imzalı/yetkilendirilmiş) Electron ikilisi için geçerli olur. Şuraya bakın:

{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="other-js-runtimes"></span>Diğer JS çalışma zamanları

- **Bun** , uyumluluk için `NODE_OPTIONS`'ı okur ve kendi `--preload` seçeneğini destekler (`bunfig.toml` üzerinden yapılandırılabilir).
- **Deno** , `NODE_OPTIONS`'ı dikkate almaz; bunun yerine açıkça belirtilen bayraklar (`--import`, `--preload`) gerekir. Bu nedenle devralınan bir `NODE_OPTIONS` nedeniyle savunmasız değildir.

Kabul edilen bayraklar sürümler arasında değiştiğinden, çalışma zamanını ve sürümünü daima doğrulayın.

## <span class="translation-source-anchor" id="hardening"></span>Güvenliği Sıkılaştırma

- Daha yüksek ayrıcalıklı bir bağlamdan Node'u başlatmadan önce ortamdan `NODE_OPTIONS`, `NODE_REPL_EXTERNAL_MODULE` ve `ELECTRON_RUN_AS_NODE` değişkenlerini kaldırın; alt süreçleri temizlenmiş bir ortamla başlatın.
- Bir hedefin ortamını ayarlama olanağını (yapılandırma enjeksiyonu, `launchd`/`launchctl setenv`, plist/`EnvironmentVariables`, CI değişkenleri, Lambda/kapsayıcı yapılandırması), başlattığı tüm Node süreçlerinde kod çalıştırmayla eşdeğer kabul edin.
- Süreç başlatma işlemlerini bu değişkenler açısından, [Shield](https://github.com/theevilbit/Shield)'ın `ELECTRON_RUN_AS_NODE` ve dyld enjeksiyon değişkenleri için verdiği uyarılarla aynı şekilde izleyin.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Node.js CLI belgeleri — `NODE_OPTIONS`, `--require`, `--import`](https://nodejs.org/api/cli.html#node_optionsoptions)
- [2] [Node.js ESM — `--import` ve `data:` URL'leri](https://nodejs.org/api/esm.html#data-imports)
- [3] [Node.js REPL — `NODE_REPL_EXTERNAL_MODULE`](https://nodejs.org/api/repl.html#environment-variable-options)

{{#include ../../../banners/hacktricks-training.md}}
