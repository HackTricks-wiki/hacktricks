# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Skryfbare stelsel-PATH + DLL-kaping vir voorregte-eskalasie

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Inleiding

As jy **na ’n gids in die stelselwye `PATH` kan skryf** (nie bloot na jou gebruiker se `PATH` nie), kan jy moontlik **voorregte op die stelsel eskaleer** .

Dit kan misbruik word deur **DLL-kaping** wanneer ’n diens of proses met hoër voorregte ’n DLL probeer laai wat nie op vroeëre soekliggings bestaan nie, en uiteindelik die skryfbare stelsel-`PATH`-gids deursoek.

’n Skryfbare Machine `PATH`-inskrywing is slegs ’n **primitief**, nie ’n bewys van kode-uitvoering nie. Vir ’n onverpakte toepassing wat die standaardsoekvolgorde gebruik, word `PATH` bereik ná herleiding, API-stelle, SxS, die lys gelaaide modules, KnownDLLs, die toepassing- en Windows-gidse, en die huidige gids. ’n Volledige pad of ’n `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories`-beleid kan `PATH` heeltemal uitsluit.<sup>[[4]](#references)</sup>

Vir meer inligting oor **DLL-kaping**, sien:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Voorregte-eskalasie met DLL-kaping

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Vind ’n ontbrekende DLL

Identifiseer eers **’n proses** wat met **hoër voorregte** loop en probeer om **’n DLL vanaf ’n skryfbare stelsel-`PATH`-gids te laai**.

Onthou dat hierdie tegniek op ’n **Machine/System PATH** -inskrywing staatmaak, nie net op jou **User PATH** nie. Daarom is dit die moeite werd om, voordat jy tyd aan Procmon bestee, die **Machine PATH** -inskrywings op te som en te kyk watter daarvan skryfbaar is:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

ACL-teks kan misleidend wees, omdat groep-lidmaatskap, weier-ACE’s en geërfde toestemmings die resultaat beïnvloed. In ’n gemagtigde toets kontroleer ’n skep-/skraptoets die **effektiewe toegang van die huidige token** (dit is indringend en kan waarskuwings veroorsaak):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Bevestig die teiken se effektiewe `PATH`

Die Machine `PATH` wat uit die register gelees word, is konfigurasiedata; die laaier gebruik die omgewingsblok van die **teikenproses**. Elke proses het ’n omgewingsblok, en ’n kindproses erf gewoonlik ’n kopie van sy ouer se omgewing. Gevolglik kan ’n langlopende diens ’n ouer waarde behou, en ’n diens wat met ’n pasgemaakte omgewing begin is, kan verskil van die waarde wat in jou dop sigbaar is. Beskou ’n waargenome Procmon-sonde van die presiese gids deur die teiken-PID as die waarheid; nadat jy `PATH` in ’n laboratorium verander het, herbegin die betrokke prosesboom of herlaai die rekenaar voordat jy aflei dat die soektog nie plaasvind nie.<sup>[[5]](#references)</sup>

Die probleem in hierdie gevalle is dat daardie prosesse waarskynlik reeds loop. Om DLL’s te identifiseer wat dienste probeer laai maar nie daarin slaag nie, begin Procmon so vroeg moontlik (voordat die prosesse begin), en doen dan die volgende:

> [!WARNING]
> As jy ’n gebruikersskryfbare gids by die Machine `PATH` voeg, **skep dit die kwesbare toestand**. Doen dit slegs in ’n geïsoleerde navorsings-VM om te sien watter bevoorregte prosesse die `PATH` bereik; monitor op ’n geëvalueerde gasheer die bestaande skryfbare inskrywing sonder om stelselkonfigurasie te verander.<sup>[[1]](#references)</sup>

- **Skep** die vouer `C:\privesc_hijacking` en voeg die pad `C:\privesc_hijacking` by die **System Path-omgewingsveranderlike**. Jy kan dit **handmatig** of met **PS** doen:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Begin **`procmon`** en gaan na **`Options`** --> **`Enable boot logging`** , en druk **`OK`** in die versoekvenster.
- Herlaai dan **die rekenaar**. Wanneer die rekenaar herbegin, sal **`procmon`** gebeurtenisse so gou moontlik begin **opneem** .
- Sodra **Windows** **begin het, voer `procmon`** weer uit; dit sal jou vertel dat dit reeds loop en sal **vra of jy** die gebeurtenisse in ’n lêer wil stoor. Sê **ja** en **stoor die gebeurtenisse in ’n lêer**.
- **Nadat** die **lêer** **gegenereer** is, **sluit** die oop **`procmon`** -venster en **maak die gebeurtenislêer oop**.
- Voeg hierdie **filters** by om alle DLL’s te vind wat ’n **proses probeer laai het** vanaf die skryfbare vouer in die System Path:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Opstartregistrasie is slegs nodig vir dienste wat te vroeg begin** om dit andersins waar te neem. As jy **die teikendiens/-program op aanvraag kan aktiveer** (byvoorbeeld deur met sy COM-koppelvlak te kommunikeer, die diens te herbegin of ’n geskeduleerde taak weer te begin), is dit gewoonlik vinniger om ’n gewone Procmon-opname met filters soos **`Path contains .dll`**, **`Result is NAME NOT FOUND`** en **`Path begins with <writable_machine_path>`** te hou.

### <span class="translation-source-anchor" id="missed-dlls"></span>Oorgesiene DLL’s

Toe ek dit op ’n gratis **virtuele (vmware) Windows 11-masjien** laat loop het, het ek hierdie resultate gekry:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Ignoreer in hierdie geval die `.exe`-resultate. Die ondersoeke na ontbrekende DLL’s was afkomstig van:

| Diens                         | DLL                | CMD-reël                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Taakskeduleerder (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Diagnostiese Beleidsdiens (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Die volgende voorbeeld gebruik die tegniek wat beskryf word in hierdie artikel oor [**misbruik van `WptsExtensions.dll` vir voorregverhoging**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Ander kandidate wat die moeite werd is om te ondersoek

`WptsExtensions.dll` is ’n goeie voorbeeld, maar dit is nie die enigste herhalende **spook-DLL** wat in bevoorregte dienste voorkom nie. Moderne soekreëls en openbare katalogusse van DLL-kapings spoor steeds name soos die volgende na:<sup>[[2]](#references)</sup>

| Diens / scenario | Ontbrekende DLL | Notas |
| --- | --- | --- |
| Taakskeduleerder (`Schedule`) | `WptsExtensions.dll` | ’n Klassieke **SYSTEM** -kandidaat op kliëntstelsels. Geskik wanneer die skryfbare gids in die **masjien se PATH** is en die diens tydens opstart na die DLL soek. |
| NetMan op Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Interessant op **bedieneruitgawes** , omdat die diens as **SYSTEM** loop en in sommige weergawes **op versoek deur ’n gewone gebruiker geaktiveer kan word** , wat dit beter maak as gevalle wat slegs ná ’n herlaai werk. |
| Connected Devices Platform-diens (`CDPSvc`) | `cdpsgshims.dll` | Lewer gewoonlik eers **`NT AUTHORITY\LOCAL SERVICE`** . Dit is dikwels steeds genoeg, omdat die token **`SeImpersonatePrivilege`** het, sodat jy dit met [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md) kan kombineer. |

Beskou hierdie name as **wenke vir triage**, nie as gewaarborgde suksesse nie: hulle is **afhanklik van SKU/weergawe**, en Microsoft kan die gedrag tussen weergawes verander. Die belangrike les is om te soek na **ontbrekende DLL-lêers in bevoorregte dienste wat die masjien se PATH deurloop**, veral as die diens **weer geaktiveer kan word sonder om te herlaai**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Valideer ’n kandidaat voordat jy dit bewapen

’n `NAME NOT FOUND`-gebeurtenis alleen is nie genoeg nie. Voordat jy ’n loonvrag plaas, verifieer die volledige ketting:<sup>[[1]](#references)[[4]](#references)</sup>

1. Die gebeurtenis behoort aan die verwagte **PID, opdragreël, diensrekening en integriteitsvlak**, en die ontbrekende pad is die presiese skryfbare masjien-`PATH`-gids.
2. Vir dieselfde DLL-basenaam lewer geen vroeëre gids `SUCCESS` nie, en die module word nie deur die lys van gelaaide modules, KnownDLLs, herleiding of ’n SxS-manifes verskaf nie.
3. Die sonde herhaal wanneer ’n gebruiker met lae voorregte die beoogde sneller gebruik. ’n Opsoekaksie wat slegs tydens opstart plaasvind, is bruikbaar, maar operasioneel veel swakker as een op aanvraag.
4. Die loonvrag se argitektuur stem ooreen met die proses. As die toepassing later uitvoere oplos, tree as ’n instaanbediener vir die wettige DLL op of voer die verwagte simbole uit; sien [Skep en stel DLL-lêers saam](README.md#creating-and-compiling-dlls).
5. Gebruik eers ’n onskadelike kanarie-DLL wat die PID, identiteit en tydstempel aanteken. Vereis in Procmon ’n suksesvolle **`Load Image`** vanaf die geplante pad, eerder as om aan te neem dat ’n voorafgaande lêerondersoek uitvoering veroorsaak het.

### <span class="translation-source-anchor" id="exploitation"></span>Uitbuiting

Om **voorregte te eskaleer**, kaap **`WptsExtensions.dll`**. Sodra die **pad** en **naam** bekend is, genereer die kwaadwillige DLL.

Jy kan [**probeer om enige van hierdie voorbeelde te gebruik**](README.md#creating-and-compiling-dlls). Jy kan loonvragte uitvoer soos: kry ’n omgekeerde dop, voeg ’n gebruiker by, voer ’n beacon uit...

> [!WARNING]
> Let daarop dat **nie alle dienste** as **`NT AUTHORITY\SYSTEM`** loop nie. Sommige loop as **`NT AUTHORITY\LOCAL SERVICE`**, wat **minder voorregte** het; daarom sal die misbruik van een van hierdie dienste jou dalk nie toelaat om ’n nuwe gebruiker te skep nie.\
> Hierdie rekening het egter die gebruikersreg **`SeImpersonatePrivilege`** , dus kan jy die [**Potato-suite gebruik om voorregte te eskaleer**](../roguepotato-and-printspoofer.md). In hierdie geval is ’n omgekeerde dop ’n beter opsie as om ’n gebruiker te probeer skep.

Die **Taakskeduleerder** -diens loop gewoonlik as **`NT AUTHORITY\SYSTEM`**, maar verifieer die werklike ontplooiing en moenie die uitvoeringsidentiteit bloot uit die diensnaam aflei nie:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Nadat ek **die kwaadwillige DLL gegenereer het** (_in my geval het ek ’n x64-omgekeerde dop gebruik en ’n dop teruggekry, maar Defender het dit beëindig omdat dit van msfvenom afkomstig was_), stoor dit in die skryfbare stelselpad met die naam **WptsExtensions.dll** en **herbegin** die rekenaar (of herbegin die diens, of doen wat ook al nodig is om die geraakte diens/program weer te laat loop).

Wanneer die diens herbegin word, behoort die **DLL gelaai en uitgevoer te word** (jy kan die **Procmon** -truuk **hergebruik** om te kyk of die **biblioteek soos verwag gelaai is**).

> [!NOTE]
> Beplan die opruiming voordat jy dit aktiveer. ’n Diens kan die DLL gekarteer hou en die lêer sluit totdat dit stop; vir `WptsExtensions.dll` vereis dit verhoogde regte om Taakskeduleerder te stop. Nadat jy die beoogde konteks verkry het, stop die teiken veilig, verwyder die loonvrag en herstel enige `PATH`-verandering wat net vir die laboratorium bedoel was.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Herstel / opsporing

Verwyder swak skryftoestemmings uit elke Machine `PATH`-gids en verwyder verouderde inskrywings. Ontwikkelaars behoort betroubare biblioteke met die volledige pad te laai of resolusie te beperk met `SetDefaultDllDirectories` / `LoadLibraryEx`-soekvlae. Verdedigers kan veranderinge aan die Machine `PATH` koppel aan bevoorregte prosesse wat DLL's uit nie-stelselgidse skryfbaar deur gebruikers laai.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Windows-DLL-kaping (hopelik) verduidelik](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [Verdagte DLL gelaai vir volharding of voorregte-escalasie](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL-kaping – Windows-voorregte-escalasie](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Soekvolgorde vir dinamiese skakelbiblioteke](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Omgewingsveranderlikes](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
