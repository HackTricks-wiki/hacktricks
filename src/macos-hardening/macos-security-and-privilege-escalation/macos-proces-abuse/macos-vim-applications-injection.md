# <span class="translation-source-anchor" id="macos-vimneovim-applications-injection"></span>Uingizaji wa programu za Vim/Neovim kwenye macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Lugha ya Vim ya kuandika hati (Vimscript) inaweza kutekeleza **amri zozote za Ex na amri za ganda wakati wa kuwasha** kupitia vigezo vya mazingira. Ikiwa mchakato wenye mamlaka zaidi (mtiririko wa kazi wa matengenezo/root, `sudo vim …`, kihariri kilichoanzishwa na zana nyingine, `crontab -e`, `visudo`, `git`/`less` inayoanzisha kihariri, …) utaanzisha Vim/Neovim kwa kutumia mazingira yanayodhibitiwa na mshambuliaji, mshambuliaji ataweza kutekeleza msimbo katika muktadha huo.

## `VIMINIT`

Wakati wa uanzishaji, Vim husoma na kutekeleza amri za Ex katika **`VIMINIT`**. Amri za Ex zinajumuisha `:!cmd` (kuendesha amri ya ganda) na `:call system(...)`, kwa hiyo kigezo kimoja tu kinatosha kutekeleza chochote kabla ya faili yoyote kuhaririwa.<sup>[[1]](#references)</sup>

```bash
echo "hi" > /tmp/victim.txt

# Shell command via Ex ':!'
printf ':qa!\n' | VIMINIT='silent! !touch /tmp/vim-executed' vim /tmp/victim.txt
ls -la /tmp/vim-executed

# Pure Vimscript: write the marker and exit without reading stdin
VIMINIT='call writefile(["x"], "/tmp/vim-vimscript")|qall!' vim /tmp/victim.txt
```

Amri ya `:qa!` iliyotumwa kupitia stdin katika mfano wa kwanza hufunga tu kihariri baada ya mzigo wa programu kutekelezwa; katika hali halisi, mwathiriwa anaweza kufungua Vim kama kawaida.

`VIMINIT` huchanganuliwa kama **mstari mmoja wa amri za Ex**. Tenganisha mfuatano wa amri kwa `|` (au mstari mpya halisi). Kigezo hiki hutangulia vimrc ya mtumiaji na `EXINIT`, kwa hiyo mzigo wa programu hauhitaji faili hasidi ya usanidi na hutekelezwa kabla ya usanidi wa kawaida wa mtumiaji.<sup>[[1]](#references)[[2]](#references)</sup>

## `EXINIT`

Ikiwa `VIMINIT` haijawekwa, Vim (pamoja na programu za uoanifu za `vi`/`ex`) hutumia **`EXINIT`** badala yake, ambayo hutekelezwa kwa njia hiyo hiyo. Hili ndilo toleo la enzi ya vi la mbinu hiyo hiyo.<sup>[[1]](#references)</sup>

```bash
printf ':qa!\n' | EXINIT='silent! !touch /tmp/exinit-executed' vim /tmp/victim.txt
ls -la /tmp/exinit-executed
```

## <span class="translation-source-anchor" id="project-local-rc-with-vim-exrc"></span>Faili ya rc ya mradi yenye Vim `exrc`

Hii ni njia mbadala inayotumia faili badala ya `VIMINIT`. Ikiwa mwathiriwa amewasha `set exrc` katika usanidi wake wa mtumiaji, Vim pia hupakia `.vimrc` (kisha `_vimrc` au `.exrc`) kutoka **saraka yake ya kazi**, si kutoka saraka ilimo faili inayohaririwa pekee. Weka faili ya `.vimrc` ndani ya mradi, kisha mwathiriwa aanzishe Vim kutoka kwenye mradi huo. Kwenye Unix, Vim huweka vizuizi vya `secure` kwenye faili ya rc ya ndani inayomilikiwa na mtu mwingine; hata hivyo, kwa kawaida kumbukumbu iliyofunguliwa na mwathiriwa humfanya awe mmiliki wa faili iliyowekwa, na hivyo kuepuka ukaguzi huo.<sup>[[1]](#references)</sup>

Alama hii ya pekee huonyesha kichochezi cha uanzishaji bila kubadilisha usanidi halisi wa mtumiaji:<sup>[[1]](#references)</sup>

```bash
lab=$(mktemp -d)
mkdir -p "$lab/home" "$lab/project"
printf 'set exrc\n' > "$lab/home/.vimrc"
printf 'call writefile(["loaded"], "%s/hit")\n' "$lab" > "$lab/project/.vimrc"
(cd "$lab/project" && env -u VIMINIT -u EXINIT HOME="$lab/home" vim -c 'qa!' >/dev/null 2>&1)
test -e "$lab/hit" && echo 'project rc loaded'
rm -r "$lab"
```

Neovim ni tofauti: matoleo ya sasa yanahitaji faili ya mradi ya `.nvim.lua`, `.nvimrc`, au `.exrc` iaminiwe kabla ya kutekelezwa. Uaminifu huhusishwa na heshi ya maudhui ya faili, kwa hiyo kubadilisha faili ambayo tayari imeaminiwa kunahitaji uamuzi mpya wa kuiamini. Mshambuliaji anayeweza tu kuweka faili kwenye hifadhi ya msimbo hawezi kudhani kuwa itatekelezwa kimyakimya kupitia `exrc`; tofautisha njia hii inayowashwa kwa hiari na inayohitaji uaminifu na njia ya `require()` ya Lua ya saraka ya sasa iliyo hapa chini.<sup>[[4]](#references)[[5]](#references)</sup>

Kwa vimrc ya **mtumiaji** inayoweza kuandikwa badala ya faili ya ndani ya mradi, angalia [Usanidi wa uanzishaji wa Vim kwenye macOS](../../macos-auto-start-locations.md#vim-startup-configuration).

## <span class="translation-source-anchor" id="startup-suppression-and-exploitability"></span>Kuzuia uanzishaji na uwezekano wa kutumiwa vibaya

Mbinu hii hutegemea **uanzishaji wa kawaida**. `vim -u NONE` / `nvim -u NONE` huruka uanzishaji wa mazingira/mtumiaji (pamoja na programu-jalizi), ilhali `-u <file>` hutumia faili hiyo badala yake. Vim `-es`/`-Es` na Neovim `-es`, `-Es`, au `-l` pia huruka hatua hizi za uanzishaji. Usichukulie `--headless` kuwa hali salama: uanzishaji wa kawaida wa Neovim bila kiolesura bado huchakata `VIMINIT`.<sup>[[1]](#references)[[2]](#references)</sup>

Kwa hiyo, thibitisha mfuatano mzima wa uanzishaji: kigezo lazima kipite kwenye kifungashio, sera ya `sudo`, kitekelezaji kazi na uteuzi wa kihariri; na amri ya mwisho haipaswi kulazimisha `-u NONE`/`NORC` au hali ya kundi. Mzigo wa programu unaotegemeka unaweza kujifunga wenyewe kwa `|qall!`, jambo ambalo pia hurahisisha kujaribu vifungashio visivyotoa TTY.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="neovim-current-directory-lua-module-hijacking"></span>Utekaji nyara wa moduli za Lua za saraka ya sasa ya Neovim

Mbinu tofauti ya kudunga msimbo kupitia Neovim huathiri miundo ambayo `package.path`/`package.cpath` yake ya Lua bado ina violezo vya saraka ya sasa kama vile `./?.lua` au `./?.so`. Kuanzisha Neovim pekee hakutoshi: usanidi au programu-jalizi lazima iite `require("name")`, na hakuna kipakiaji cha awali kinachopaswa kutatua jina hilo. Kichocheo cha kawaida ni **ukaguzi wa utegemezi wa hiari** kama vile `pcall(require, "optional_dep")`; kuweka `optional_dep.lua` kwenye saraka ya kazi inayodhibitiwa na mshambuliaji kisha huiendesha bila kuwasha kipengele tofauti cha usanidi wa ndani `'exrc'`. Moduli kuu za `vim.*` na moduli ambazo tayari zimepatikana kupitia `'runtimepath'` kwa jumla haziwezi kufunikwa na moduli nyingine, kwa hiyo orodhesha miito halisi ya `require()` inayokosa moduli/ya hiari badala ya kubahatisha majina.<sup>[[3]](#references)</sup>

Ifuatayo inaonyesha upya mbinu ya kipakiaji kwa kutumia alama isiyo na madhara:<sup>[[3]](#references)</sup>

```bash
mkdir -p /tmp/nvim-cwd-hijack
cat > /tmp/nvim-cwd-hijack/optional_dep.lua <<'LUA'
vim.fn.writefile({"loaded"}, "/tmp/nvim-cwd-hit")
return {}
LUA

cd /tmp/nvim-cwd-hijack
nvim --clean --headless '+lua require("optional_dep")' +qa
cat /tmp/nvim-cwd-hit
```

Kagua muundo unaoendeshwa badala ya kutegemea tu mfuatano wa toleo:<sup>[[3]](#references)</sup>

```bash
nvim --clean --headless '+lua io.write(package.path)' +qa 2>&1 | tr ';' '\n'
```

Mradi wa upstream unafuatilia kuondolewa kwa njia mbadala ya saraka ya sasa wakati wa uanzishaji wa kawaida wa kihariri, huku tabia ya hati za Lua (`nvim -l`) ikihifadhiwa. Hadi muundo uliosakinishwa usiwe tena na njia hii, weka hili mwanzoni mwa **mwanzo** wa `init.lua` (huondoa kimakusudi violezo vya moduli za Lua/C vinavyotumia njia zinazohusiana na saraka ya sasa, kwa hiyo usilitumie katika mitiririko ya kazi inayovihitaji):<sup>[[3]](#references)</sup>

```lua
local function drop_cwd(path)
  local keep = {}
  for entry in path:gmatch("[^;]+") do
    if not entry:match("^%./") then keep[#keep + 1] = entry end
  end
  return table.concat(keep, ";")
end
package.path = drop_cwd(package.path)
package.cpath = drop_cwd(package.cpath)
```

## <span class="translation-source-anchor" id="notes-and-caveats"></span>Vidokezo na tahadhari

- **Neovim** huzingatia `VIMINIT` pamoja na njia mbadala ya `EXINIT`, lakini usanidi wake wa kawaida wa mtumiaji ni `init.vim` au `init.lua`.<sup>[[2]](#references)</sup>
- Njia ya kigezo cha mazingira haihitaji faili inayoweza kuandikwa. Utekaji wa rc ya ndani na utekaji wa moduli za saraka ya sasa ni mbinu tofauti zinazotegemea faili.<sup>[[1]](#references)[[3]](#references)</sup>
- Faili za rc za ndani ya mradi ni tofauti na modeline na njia mbadala ya `require()` ya saraka ya sasa iliyo hapo juu. Vim na Neovim zina ukaguzi tofauti kwa faili hizo; tazama mtiririko wa kazi wa `exrc` ya ndani ya mradi hapo juu.<sup>[[1]](#references)[[4]](#references)</sup>
- Vigezo vya kuchagua kihariri huchagua tu programu itakayoanzishwa; havihakikishi kwamba `VIMINIT` itafika kwenye mchakato wa mwisho. Kagua mazingira na hoja halisi kwenye mpaka wa exec wa Vim/Neovim.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="hardening"></span>Kuimarisha usalama

- Ondoa vigezo hivyo waziwazi kabla ya kuanzisha vihariri vyenye ruhusa za juu au vinavyoendeshwa kiotomatiki: `env -u VIMINIT -u EXINIT /usr/bin/vim -u NONE -- "$file"`. `-u NONE` ni muhimu pale mpigaji anapopaswa kupuuza kila chanzo cha uanzishaji cha mtumiaji.<sup>[[1]](#references)[[2]](#references)</sup>
- Weka `EDITOR`/`VISUAL` ziwe njia kamili zinazoaminika, epuka kuendesha vihariri shirikishi kama root vikiwa vimerithi mazingira ya mtumiaji, na hakikisha vifungashio haviwezi kurejesha `VIMINIT`/`EXINIT` baada ya usafishaji.<sup>[[1]](#references)[[2]](#references)</sup>
- Kwa Neovim, sasisha hadi muundo unaoondoa violezo vya utafutaji wa Lua/C vya saraka ya sasa wakati wa hali ya kihariri, au viondoe kabla ya kupakia programu-jalizi. Kagua msimbo wa programu-jalizi ili kupata miito ya hiari ya `pcall(require, ...)` unapofungua hazina zisizoaminika.<sup>[[3]](#references)</sup>
- Chukulia udhibiti wa mazingira ya kihariri, saraka ya kazi, au usanidi wa uanzishaji wa mlengwa kama mbinu inayoweza kusababisha utekelezaji wa msimbo katika muktadha wa usalama wa kihariri.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Nyaraka za Vim — `starting.txt` (uanzishaji, `VIMINIT`, `EXINIT`)](https://vimhelp.org/starting.txt.html#initialization)
- [2] [Nyaraka za Neovim — uanzishaji na usanidi](https://neovim.io/doc/user/starting/)
- [3] [Suala #38966 la Neovim — njia mbadala ya saraka ya sasa katika `require()`](https://github.com/neovim/neovim/issues/38966)
- [4] [Chaguo za Neovim — `exrc` ya ndani ya mradi na sharti la uaminifu](https://neovim.io/doc/user/options/#%27exrc%27)
- [5] [Uhariri katika Neovim — faili zinazoaminika na `:trust`](https://neovim.io/doc/user/editing/#trust)
{{#include ../../../banners/hacktricks-training.md}}
