# WinRM

{{#include ../../banners/hacktricks-training.md}}

WinRM ni mojawapo ya njia rahisi zaidi za **kusogea kando** katika mazingira ya Windows, kwa sababu hukupa ganda la mbali kupitia **WS-Man/HTTP(S)** bila kuhitaji mbinu za kuunda huduma za SMB. Ikiwa lengwa linafichua **5985/5986** na akaunti yako ina ruhusa ya kutumia ufikiaji wa mbali, mara nyingi unaweza kutoka kwenye “sifa za kuingia zilizo halali” hadi kwenye “ganda shirikishi” haraka sana.

Kwa **uhesabuji wa itifaki/huduma**, visikilizaji, kuwezesha WinRM, `Invoke-Command`, na matumizi ya jumla ya mteja, angalia:

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Kwa nini waendeshaji wanapenda WinRM

- Hutumia **HTTP/HTTPS** badala ya SMB/RPC, kwa hivyo mara nyingi hufanya kazi mahali ambapo utekelezaji wa mtindo wa PsExec umezuiwa.
- Kwa kutumia **Kerberos**, huepuka kutuma sifa za kuingia zinazoweza kutumiwa tena kwa lengwa.
- Hufanya kazi vizuri kupitia zana za **Windows**, **Linux**, na **Python** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- Njia shirikishi ya ufikiaji wa mbali ya PowerShell huzindua **`wsmprovhost.exe`** kwenye lengwa kwa muktadha wa mtumiaji aliyeithibitisha, jambo ambalo kiutendaji ni tofauti na utekelezaji unaotegemea huduma.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Muundo wa ufikiaji na masharti ya awali

Kwa vitendo, kufanikiwa kusogea kando kwa WinRM kunategemea **mambo matatu** :

1. Lengwa lina **kisikilizaji cha WinRM** (`5985`/`5986`) na kanuni za ngome zinazoruhusu ufikiaji.
2. Akaunti inaweza **kuthibitisha utambulisho** kwenye mwisho huo.
3. Akaunti inaruhusiwa **kufungua kipindi cha ufikiaji wa mbali**.

Njia za kawaida za kupata ufikiaji huo:

- **Msimamizi wa Ndani** kwenye lengwa.
- Uanachama katika **Watumiaji wa Usimamizi wa Mbali** kwenye mifumo mipya, au **WinRMRemoteWMIUsers__** kwenye mifumo/vipengele ambavyo bado vinatambua kundi hilo.
- Ruhusa mahususi za ufikiaji wa mbali zilizokabidhiwa kupitia vifafanuzi vya usalama vya ndani / mabadiliko ya ACL ya ufikiaji wa mbali ya PowerShell.

Ikiwa tayari una udhibiti wa mashine yenye haki za msimamizi, kumbuka kwamba unaweza pia **kukabidhi ufikiaji wa WinRM bila uanachama kamili katika kundi la wasimamizi** kwa kutumia mbinu zilizoelezwa hapa:

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Mambo ya kuzingatia kuhusu uthibitishaji wakati wa kusogea kando

- **Kerberos inahitaji jina la seva/jina kamili la kikoa (FQDN)**. Ukiunganisha kwa kutumia anwani ya IP, kwa kawaida mteja hutumia **NTLM/Negotiate** badala yake.
- Katika hali za **kikundi kazi** au za ukingo wa uaminifu wa kuvuka mipaka, NTLM kwa kawaida huhitaji ama **HTTPS** au lengwa liongezwe kwenye **TrustedHosts** ya mteja.
- Unapotumia **akaunti za ndani** kupitia Negotiate kwenye kikundi kazi, vizuizi vya mbali vya UAC vinaweza kuzuia ufikiaji isipokuwa utumie akaunti ya Msimamizi iliyojengewa ndani au `LocalAccountTokenFilterPolicy=1`.
- Kwa chaguo-msingi, ufikiaji wa mbali wa PowerShell hutumia **`HTTP/<host>` SPN**. Katika mazingira ambamo `HTTP/<host>` tayari imesajiliwa kwa akaunti nyingine ya huduma, Kerberos ya WinRM inaweza kushindwa na kutoa `0x80090322`; tumia SPN inayojumuisha nambari ya mlango au ubadilishe hadi **`WSMAN/<host>`** ikiwa SPN hiyo ipo.<sup>[[3]](#references)</sup>

Ukifanikiwa kupata vitambulisho halali kwa kunyunyizia nywila, kuvithibitisha kupitia WinRM mara nyingi ndiyo njia ya haraka zaidi ya kuangalia kama vinaweza kukupa shell:

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Uhamaji wa baadaye kutoka Linux hadi Windows

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec kwa uthibitishaji na utekelezaji wa mara moja

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM kwa shell shirikishi

`evil-winrm` bado ndiyo chaguo rahisi zaidi la shell shirikishi kutoka Linux kwa sababu inasaidia **nywila**, **hashi za NT**, **tiketi za Kerberos**, **vyeti vya mteja**, uhamishaji wa faili, na upakiaji wa PowerShell/.NET kwenye kumbukumbu.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Kesi maalum ya Kerberos SPN: `HTTP` dhidi ya `WSMAN`

SPN ya **`HTTP/<host>`** ya chaguo-msingi ikisababisha hitilafu za Kerberos, jaribu kuomba/kutumia tiketi ya **`WSMAN/<host>`** badala yake. Hali hii hujitokeza katika mipangilio ya biashara iliyoimarishwa kiusalama au isiyo ya kawaida ambapo `HTTP/<host>` tayari imehusishwa na akaunti nyingine ya huduma.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Hii pia ni muhimu baada ya kutumia vibaya **RBCD / S4U** pale ambapo umetengeneza au kuomba mahsusi tiketi ya huduma ya **WSMAN** badala ya tiketi ya jumla ya `HTTP`.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Uthibitishaji kwa kutumia cheti

WinRM pia inasaidia **uthibitishaji kwa cheti cha mteja**, lakini cheti lazima kihusishwe na **akaunti ya ndani** kwenye lengwa. Kwa mtazamo wa mashambulizi, hili ni muhimu wakati:

- uliiba/ulihamisha cheti halali cha mteja na ufunguo wake wa faragha ambao tayari umehusishwa na WinRM;
- ulitumia vibaya **AD CS / Pass-the-Certificate** ili kupata cheti cha mkuu fulani, kisha ukahamia kwenye njia nyingine ya uthibitishaji;
- unafanya kazi katika mazingira yanayoepuka kimakusudi uunganishaji wa mbali unaotegemea nywila.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

WinRM inayotumia cheti cha mteja si ya kawaida kama uthibitishaji kwa nywila/hashi/Kerberos, lakini inapopatikana inaweza kutoa njia ya **uhamaji wa baadaye bila nywila** inayoendelea kufanya kazi hata baada ya nywila kubadilishwa.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python / uotomatiki kwa kutumia `pypsrp`

Ikiwa unahitaji uotomatiki badala ya shell ya mhudumu, `pypsrp` hukuwezesha kutumia WinRM/PSRP kutoka Python, ikiwa na usaidizi wa **NTLM**, **uthibitishaji kwa cheti**, **Kerberos**, na **CredSSP** .<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


Ikiwa unahitaji udhibiti wa kina zaidi kuliko kifuniko cha kiwango cha juu cha `Client`, API za kiwango cha chini za `WSMan` + `RunspacePool` ni muhimu kwa matatizo mawili ya kawaida ya wahudumu:

- kulazimisha **`WSMAN`** kuwa huduma/SPN ya Kerberos badala ya matarajio ya chaguo-msingi ya `HTTP` yanayotumiwa na wateja wengi wa PowerShell;
- kuunganisha kwenye **sehemu ya mwisho ya PSRP isiyo ya chaguo-msingi** , kama vile usanidi wa kipindi wa **JEA** / maalum, badala ya `Microsoft.PowerShell`.

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Sehemu maalum za mwisho za PSRP na JEA ni muhimu wakati wa uhamaji wa baadaye

Uthibitishaji wa WinRM ukifaulu **haimaanishi** kila mara kwamba utaingia kwenye sehemu ya mwisho ya `Microsoft.PowerShell` ya chaguo-msingi isiyo na vizuizi. Mazingira yaliyokomaa yanaweza kufichua **usanidi maalum wa vipindi** au sehemu za mwisho za **JEA** zenye ACL na tabia zao za kuendesha kama mtumiaji mwingine.<sup>[[1]](#references)</sup>

Ikiwa tayari unaweza kutekeleza msimbo kwenye seva pangishi ya Windows na unataka kujua ni sehemu zipi za ufikiaji wa mbali zilizopo, orodhesha sehemu za mwisho zilizosajiliwa:

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Sehemu ya mwisho inayofaa inapokuwepo, ilenge moja kwa moja badala ya kutumia shell ya chaguo-msingi:

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Athari za kiutendaji kwa mashambulizi:

- Kituo cha mwisho **chenye vizuizi** bado kinaweza kutosha kwa harakati za pembeni ikiwa kinafichua cmdlet/fungsi zinazofaa kwa udhibiti wa huduma, ufikiaji wa faili, uundaji wa michakato au utekelezaji wa amri za .NET / nje za aina yoyote.
- Jukumu la **JEA lililosanidiwa vibaya** lina thamani kubwa hasa linapofichua amri hatari kama vile `Start-Process`, vibambo-jalizi pana, watoa huduma wanaoweza kuandikiwa au vitendaji maalum vya proksi vinavyokuwezesha kukwepa vizuizi vilivyokusudiwa.
- Vituo vya mwisho vinavyotumia **akaunti pepe za RunAs** au **gMSA** hubadilisha muktadha wa usalama unaotumika kwa amri unazoendesha. Hasa, kituo cha mwisho kinachotumia gMSA kinaweza kutoa **utambulisho wa mtandao kwenye hatua ya pili** , hata wakati kikao cha kawaida cha WinRM kingekumbana na tatizo la kawaida la ukabidhi.

Kwa kituo maalum cha mwisho chenye vizuizi, kagua ruhusa zake halisi za amri na hati kando: orodha fupi ya `Get-Command` pekee haithibitishi kuwa `.ps1` iliyopo haiwezi kuendeshwa. [Uwezo wa majukumu ya JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) hudhibiti waziwazi njia za hati zinazoweza kuombwa; vituo vingine maalum vya mwisho vinaweza kutumia kanuni tofauti za kikao. Ikiwa hati inayoidhinishwa inatumia `SecureString` iliyohifadhiwa kuunda kitambulisho cha kuingia kwa seva pangishi nyingine, blobu iliyoundwa bila ufunguo bayana hutumia [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) na kwa kawaida huhitaji muktadha wa mtumiaji na mashine iliyolinda data ili kuisimbua. Kagua ACL ya hati, uombaji unaoruhusiwa, utambulisho wa run-as na haki za kitambulisho cha kuingia kwenye mifumo ya chini kabla ya kuchukulia chanzo kinachoweza kuandikwa au blobu iliyonakiliwa kuwa njia ya kupandisha mamlaka kati ya seva pangishi. Usichapishe thamani iliyolindwa wakati wa uchunguzi wa kimya.

Kwa kitendaji maalum cha JEA kinachopokea njia ya faili, kagua ACL ya kituo cha mwisho kilichosajiliwa, uwezo wa jukumu uliopangwa na utambulisho halisi wa run-as kwa pamoja. Mpigaji anaweza kuwa na `NoLanguage` huku sehemu ya kitendaji ikiendeshwa katika hali chaguomsingi ya lugha ya mfumo; akaunti pepe pia inaweza kuwa na haki za msimamizi wa eneo husika. Ikiwa kitendaji kinakagua saraka iliyoruhusiwa kwa kutumia kiambishi awali ghafi cha mfuatano wa herufi na baadaye kusoma njia iliyotolewa, vipengele vya `..` vinaweza kuelekeza nje ya saraka hiyo. Mpaka ni njia iliyotatuliwa chini ya utambulisho wa kitendaji, wala si hali ya lugha ya mpigaji au kiambishi awali kinachoonekana. Thibitisha kitendaji kinachofikiwa na uthibitishaji wake wa njia ya mwisho kabla ya kuchukulia faili ya `.psrc` au `.pssc` inayosomeka kuwa ugunduzi wa usomaji wa faili wenye upendeleo. Tazama mwongozo wa Microsoft kuhusu [uwezo wa jukumu la JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) na [mambo ya kuzingatia kuhusu usalama](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Harakati za pembeni za WinRM za asili ya Windows

### `winrs.exe`

`winrs.exe` imejengewa ndani na ni muhimu unapotaka **utekelezaji wa amri asilia kupitia WinRM** bila kufungua kikao shirikishi cha uelekezaji wa mbali cha PowerShell:

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

Bendera mbili ni rahisi kusahau na ni muhimu kwa vitendo:

- `/noprofile` huhitajika mara nyingi wakati mhusika wa mbali **si** msimamizi wa eneo husika.
- `/allowdelegate` huwezesha ganda la mbali kutumia vitambulisho vyako dhidi ya **seva pangishi ya tatu** (kwa mfano, amri inapohitaji `\\fileserver\share`).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

Kwa kawaida, `winrs.exe` husababisha msururu wa michakato ya mbali unaofanana na:

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Hili linafaa kukumbukwa kwa sababu hutofautiana na utekelezaji unaotegemea huduma na vikao shirikishi vya PSRP.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / WS-Man COM badala ya uelekezaji wa mbali wa PowerShell

Unaweza pia kutekeleza kupitia **usafirishaji wa WinRM** bila kutumia `Enter-PSSession`, kwa kuomba madarasa ya WMI kupitia WS-Man. Hii huacha usafirishaji ukiwa WinRM huku njia ya msingi ya utekelezaji wa mbali ikiwa **WMI `Win32_Process.Create`**:

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

Mbinu hiyo ni muhimu wakati:

- Uwekaji kumbukumbu wa PowerShell unafuatiliwa kwa karibu.
- Unataka **usafirishaji wa WinRM** lakini si mtiririko wa kawaida wa PS remoting.
- Unaunda au kutumia zana maalum zinazotumia kipengee cha COM cha **`WSMan.Automation`** .

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>Uelekezaji upya wa NTLM kwenda WinRM (WS-Man)

Uelekezaji upya wa SMB unapozuiwa na usainishaji na ule wa LDAP ukiwa na vikwazo, **WS-Man/WinRM** bado unaweza kuwa lengwa linalovutia la uelekezaji upya. Matoleo ya kisasa ya `ntlmrelayx.py` yanajumuisha **seva za uelekezaji upya za WinRM** na yanaweza kuelekeza upya kwenda kwenye malengo ya **`wsman://`** au **`winrms://`** .

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Mambo mawili ya kuzingatia:

- Uelekezaji upya hufaa zaidi lengwa linapokubali **NTLM** na akaunti iliyoelekezwa upya ikiruhusiwa kutumia WinRM.
- Msimbo wa hivi karibuni wa Impacket hushughulikia mahsusi maombi ya **`WSMANIDENTIFY: unauthenticated`** ili uchunguzi wa aina ya `Test-WSMan` usivuruge mtiririko wa uelekezaji upya.

Kwa vikwazo vya kuruka kati ya mifumo baada ya kuanzisha kipindi cha kwanza cha WinRM, angalia:

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>Vidokezo kuhusu OPSEC na ugunduzi

- **Uunganishaji wa mbali wa PowerShell unaoingiliana** kwa kawaida huunda **`wsmprovhost.exe`** kwenye mfumo lengwa.
- **`winrs.exe`** kwa kawaida huunda **`winrshost.exe`** na kisha mchakato tanzu ulioombwa.
- Vituo maalum vya **JEA** vinaweza kutekeleza vitendo kama akaunti pepe za **`WinRM_VA_*`** au kama **gMSA** iliyosanidiwa. Hili hubadilisha ufuatiliaji na tabia ya urukaji wa pili ikilinganishwa na ganda la kawaida la muktadha wa mtumiaji.<sup>[[1]](#references)</sup>
- Tarajia ufuatiliaji wa **kuingia kwenye mtandao** , matukio ya huduma ya WinRM, na uwekaji kumbukumbu wa uendeshaji/vizuizi vya hati wa PowerShell ikiwa unatumia PSRP badala ya `cmd.exe` ghafi.
- Ikiwa unahitaji amri moja tu, `winrs.exe` au utekelezaji wa WinRM wa mara moja unaweza kuwa na mwonekano mdogo kuliko kipindi kirefu cha uunganishaji wa mbali unaoingiliana.
- Ikiwa Kerberos inapatikana, pendelea **FQDN + Kerberos** badala ya IP + NTLM ili kupunguza matatizo ya uaminifu na mabadiliko yasiyofaa ya `TrustedHosts` upande wa mteja.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Microsoft: Mazingatio ya Usalama wa JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [README ya pypsrp](https://github.com/jborean93/pypsrp)
- [3] [Microsoft: Hitilafu ya `0x80090322` wakati wa kuunganisha PowerShell kwenye seva ya mbali kupitia WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
