# <span class="translation-source-anchor" id="macos-nodejs-applications-injection"></span>Uingizaji wa programu za Node.js kwenye macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Ikiwa mshambulizi anaweza kudhibiti mazingira ya mchakato unaoishia kuzindua **Node.js** (binary ya `node` moja kwa moja, au CLI yoyote inayotumia Node kama vile `npm`, `npx`, `yarn`, `pnpm`, `eslint`, `tsc`, `next`, …), vigezo kadhaa vya mazingira huifanya runtime **ipakie na kutekeleza JavaScript inayodhibitiwa na mshambulizi kabla programu lengwa haijaanza**. Hii ni mbinu ya utekelezaji wa msimbo yenye athari sawa na familia za `PERL5OPT`/`RUBYOPT`/`_JAVA_OPTIONS` za runtime nyingine.

Msimbo uliopakiwa awali huendeshwa **katika mchakato huohuo** , ukiwa na uid, mazingira, vifafanuzi vya faili na ruhusa sawa na za mwathiriwa, kwa hiyo ni njia ya moja kwa moja ya kuingiza msimbo/kuongeza marupurupu wakati wowote mchakato wenye marupurupu makubwa zaidi unapozindua Node kwa mazingira yaliyorithiwa au yaliyoathiriwa na mshambulizi.

## <span class="translation-source-anchor" id="node_options----require-file-backed"></span>`NODE_OPTIONS` — `--require` (inategemea faili)

`NODE_OPTIONS` huchanganuliwa kana kwamba maudhui yake ni alama za ziada za mstari wa amri. `--require` (`-r`) hupakia mapema moduli ya CommonJS **kabla** ya sehemu ya kuingilia, kwa hiyo msimbo wake wa kiwango cha juu huendeshwa kwanza.<sup>[[1]](#references)</sup>

```bash
# Target script
echo "console.log('target script ran')" > /tmp/victim.js

# Attacker-controlled preload module
echo "require('fs').writeFileSync('/tmp/node-require-executed','x'); console.log('[require preload]')" > /tmp/preload.js

NODE_OPTIONS="--require /tmp/preload.js" node /tmp/victim.js
# [require preload]
# target script ran
```

## <span class="translation-source-anchor" id="node_options----import-with-a-data-url-fileless"></span>`NODE_OPTIONS` — `--import` yenye URL ya `data:` (bila faili)

Tangu **Node 20.6** , `--import` hukubali URL ya `data:text/javascript,<code>`, hivyo kuruhusu kupakia mapema JavaScript ya moduli ya ES **moja kwa moja, bila faili kwenye diski wala saraka ya moduli**. Msimbo lazima uwe **umesimbwa kikamilifu katika URL** (nafasi ghafi au `#` hukatiza data URL na kusababisha `SyntaxError`).<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Build a fully URL-encoded data: URL payload
node -e 'const js="import(\"fs\").then(f=>f.writeFileSync(\"/tmp/node-import-executed\",\"x\"));console.log(\"[import preload]\")"; console.log("data:text/javascript,"+encodeURIComponent(js))' > /tmp/dataurl.txt

NODE_OPTIONS="--import $(cat /tmp/dataurl.txt)" node /tmp/victim.js
# [import preload]
# target script ran
```

Hii ndiyo mbinu iliyotumiwa vibaya kwenye wingu, kwa mfano, kwa kuingiza `NODE_OPTIONS` kwenye usanidi wa kitendaji cha AWS Lambda (`lambda:UpdateFunctionConfiguration`, hakuna haja ya `iam:PassRole`) ili kuendesha msimbo kwa jukumu la utekelezaji.

> [!TIP]
> `NODE_OPTIONS` **haiwezi** kuendesha msimbo moja kwa moja: alama kama `--eval`/`-e`, `-p`, au njia ya hati hukataliwa waziwazi (`node: --eval is not allowed in NODE_OPTIONS`). Badala yake, tumia `--require`/`--import` kuelekeza kwenye msimbo.

## <span class="translation-source-anchor" id="node_options--custom-loaders--other-startup-flags"></span>`NODE_OPTIONS` — vipakiaji maalum / alama nyingine za uanzishaji

`NODE_OPTIONS` pia huzingatia alama nyingine zinazoathiri uanzishaji, ambazo athari zake ni kuendesha msimbo wa mshambulizi, kwa mfano ndoano ya kipakiaji cha ESM:

```bash
# Node >= 20.6 (loader hooks run in a separate thread)
NODE_OPTIONS="--import ./hooks.mjs" node app.mjs
# Older Node
NODE_OPTIONS="--experimental-loader ./hooks.mjs" node app.mjs
```

Kizindua chochote kinachotumia Node na kinachozindua mchakato-tanzu wa `node` kwa kawaida **hurithisha `NODE_OPTIONS`**, kwa hiyo kuiingiza mara moja kunaweza kuathiri msururu mzima wa zana (`npm run …`, `npx`, zana za ujenzi, viendeshaji vya majaribio, seva za lugha).

## `NODE_REPL_EXTERNAL_MODULE`

Node inapoanzisha **REPL shirikishi** , hupakia moduli iliyotajwa na `NODE_REPL_EXTERNAL_MODULE` na kutekeleza msimbo wake wa kiwango cha juu. Hii ni muhimu mwathiriwa anapozindua ganda shirikishi la `node`/`node -i` (zana za uendelezaji, koni za matengenezo).<sup>[[3]](#references)</sup>

```bash
echo "require('fs').writeFileSync('/tmp/node-repl-executed','x'); module.exports={};" > /tmp/replmod.js
printf '.exit\n' | NODE_REPL_EXTERNAL_MODULE=/tmp/replmod.js node -i
ls -la /tmp/node-repl-executed
```

> [!WARNING]
> `NODE_REPL_EXTERNAL_MODULE` hupuuziwa kimakusudi **inapotumiwa** ulinzi wa [`kDisableNodeOptionsEnv`](https://nodejs.org/api/cli.html) kuzindua mchakato-tanzu, lakini REPL shirikishi inayozinduliwa moja kwa moja huzingatia kigezo hicho.

## Electron (`ELECTRON_RUN_AS_NODE`)

Programu za Electron hufichua tena runtime kamili ya Node zinapozinduliwa na **`ELECTRON_RUN_AS_NODE=1`**; wakati huo, njia zote za `NODE_OPTIONS` zilizo hapo juu hutumika kwa binary ya Electron (ambayo mara nyingi imesainiwa/imepewa ruhusa maalum). Tazama:

{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="other-js-runtimes"></span>Runtime nyingine za JS

- **Bun** husoma `NODE_OPTIONS` kwa ajili ya uoanifu na hutumia `--preload` yake yenyewe (inayoweza kusanidiwa kupitia `bunfig.toml`).
- **Deno** haizingatii `NODE_OPTIONS`; badala yake huhitaji alama zilizo wazi (`--import`, `--preload`), kwa hiyo haiathiriwi na `NODE_OPTIONS` iliyorithiwa.

Thibitisha kila mara runtime na toleo halisi, kwa kuwa bendera zinazokubaliwa hubadilika kati ya matoleo.

## <span class="translation-source-anchor" id="hardening"></span>Kuimarisha usalama

- Ondoa `NODE_OPTIONS`, `NODE_REPL_EXTERNAL_MODULE` na `ELECTRON_RUN_AS_NODE` kwenye mazingira kabla ya kuwasha Node kutoka kwenye muktadha wenye haki za juu zaidi; anzisha michakato ya watoto kwa kutumia mazingira yaliyosafishwa.
- Chukulia uwezo wa kuweka mazingira ya lengo (uingizaji wa usanidi, `launchd`/`launchctl setenv`, plist/`EnvironmentVariables`, vigeu vya CI, usanidi wa Lambda/container) kuwa sawa na utekelezaji wa msimbo katika mchakato wowote wa Node unaouzindua.
- Fuatilia utekelezaji wa michakato kwa vigeu hivi kwa namna ileile ambayo [Shield](https://github.com/theevilbit/Shield) hutoa arifa kuhusu `ELECTRON_RUN_AS_NODE` na vigeu vya uingizaji vya dyld.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Nyaraka za CLI ya Node.js — `NODE_OPTIONS`, `--require`, `--import`](https://nodejs.org/api/cli.html#node_optionsoptions)
- [2] [Node.js ESM — `--import` na URL za `data:`](https://nodejs.org/api/esm.html#data-imports)
- [3] [REPL ya Node.js — `NODE_REPL_EXTERNAL_MODULE`](https://nodejs.org/api/repl.html#environment-variable-options)

{{#include ../../../banners/hacktricks-training.md}}
