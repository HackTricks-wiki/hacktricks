# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Kerberos se Dubbele Hop-probleem

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>Inleiding

Die Kerberos-"Dubbele Hop"-probleem ontstaan wanneer ’n aanvaller probeer om **Kerberos-verifikasie oor twee** **hoppe** te gebruik, byvoorbeeld met **PowerShell**/**WinRM**.

Wanneer **verifikasie** deur **Kerberos** plaasvind, word **bewyse** **nie** in **geheue** gekas nie. Daarom, as jy mimikatz laat loop, sal jy **nie die gebruiker se bewyse vind nie** op die masjien nie, selfs al loop hy prosesse.

Dit is omdat die volgende stappe plaasvind wanneer daar met Kerberos verbind word:<sup>[[1]](#references)</sup>

1. User1 verskaf bewyse en die **domeinbeheerder** stuur ’n Kerberos-**TGT** aan User1 terug.
2. User1 gebruik die **TGT** om ’n **dienskaartjie** aan te vra om aan Server1 te **koppel** .
3. User1 **koppel** aan **Server1** en verskaf die **dienskaartjie**.
4. **Server1** **het nie** User1 se **bewyse** in die kas of User1 se **TGT** nie. Daarom kan User1, wanneer hy vanaf Server1 by ’n tweede bediener probeer aanmeld, **nie verifieer nie**.

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Onbeperkte delegering

As **onbeperkte delegering** op die rekenaar geaktiveer is, sal dit nie gebeur nie, aangesien die **bediener** ’n **TGT** sal **kry** vir elke gebruiker wat toegang daartoe verkry. Verder kan jy waarskynlik die **domeinbeheerder kompromitteer** as onbeperkte delegering gebruik word.\
[**Meer inligting op die bladsy oor onbeperkte delegering**](unconstrained-delegation.md).

### CredSSP

Nog ’n manier om hierdie probleem te vermy, wat [**bekend is as onveilig**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7), is **Credential Security Support Provider**. Van Microsoft:

> CredSSP-verifikasie delegeer die gebruiker se bewyse vanaf die plaaslike rekenaar na ’n afgeleë rekenaar. Hierdie praktyk verhoog die sekuriteitsrisiko van die afgeleë bewerking. As die afgeleë rekenaar gekompromitteer word, kan die bewyse gebruik word om die netwerksessie te beheer wanneer dit daaraan deurgegee word.

Dit word sterk aanbeveel dat **CredSSP** op produksiestelsels, sensitiewe netwerke en soortgelyke omgewings gedeaktiveer word weens sekuriteitskwessies. Om te bepaal of **CredSSP** geaktiveer is, kan die opdrag `Get-WSManCredSSP` uitgevoer word. Hierdie opdrag laat toe dat die **CredSSP-status nagegaan word** en kan selfs op afstand uitgevoer word, mits **WinRM** geaktiveer is.

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>Afgeleë beskerming van aanmeldbewyse (RCG)

**Remote Credential Guard** hou die gebruiker se TGT op die oorspronklike werkstasie, terwyl die RDP-sessie steeds nuwe Kerberos-dienskaartjies by die volgende hop kan aanvra. Aktiveer **Rekenaarkonfigurasie > Administratiewe sjablone > Stelsel > Delegering van bewyse > Beperk delegering van bewyse na afgeleë bedieners** en kies **Vereis Remote Credential Guard**, en koppel dan met `mstsc.exe /remoteGuard /v:server1` in plaas daarvan om na CredSSP terug te val.

Microsoft het RCG vir meerhoptoegang op Windows 11 22H2+ gebreek tot en met die **kumulatiewe opdaterings van April 2024** (KB5036896/KB5036899/KB5036894). Werk die kliënt en die tussengangerbediener op, anders sal die tweede sprong steeds misluk.<sup>[[5]](#references)</sup> Vinnige regstellingkontrole:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

Met daardie bouweergawes geïnstalleer, kan die RDP-sprong aan Kerberos-uitdagings van daaropvolgende bedieners voldoen sonder om herbruikbare geheime op die eerste bediener bloot te stel.

## <span class="translation-source-anchor" id="workarounds"></span>Tydelike oplossings

### <span class="translation-source-anchor" id="invoke-command"></span>Voer opdrag uit

Om die dubbelsprongprobleem aan te pak, word ’n metode voorgestel wat ’n geneste `Invoke-Command` gebruik. Dit los nie die probleem direk op nie, maar bied ’n tydelike oplossing waarvoor geen spesiale konfigurasies nodig is nie. Met hierdie benadering kan ’n opdrag (`hostname`) op ’n sekondêre bediener uitgevoer word deur ’n PowerShell-opdrag vanaf ’n aanvanklike aanvallermasjien uit te voer, of deur ’n PS-sessie wat voorheen met die eerste bediener gevestig is. So word dit gedoen:<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

Alternatiewelik word voorgestel dat ’n PS-sessie met die eerste bediener gevestig word en `Invoke-Command` met `$cred` uitgevoer word om take te sentraliseer.

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>Registreer PSSession-konfigurasie

Een oplossing om die dubbelsprongprobleem te omseil, is om `Register-PSSessionConfiguration` saam met `Enter-PSSession` te gebruik. Hierdie metode vereis ’n ander benadering as `evil-winrm` en maak ’n sessie moontlik wat nie deur die dubbelsprongbeperking geraak word nie.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>Poortaanstuur

Vir plaaslike administrateurs op ’n tussengangerteiken maak poortaanstuur dit moontlik om versoeke na ’n finale bediener te stuur. Met `netsh` kan ’n reël vir poortaanstuur bygevoeg word, saam met ’n Windows-brandmuurreël om die aangestuurde poort toe te laat.<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

`winrs.exe` kan gebruik word om WinRM-versoeke aan te stuur, moontlik as ’n minder opspoorbare opsie indien PowerShell-monitering ’n bekommernis is.<sup>[[2]](#references)</sup> Die onderstaande opdrag wys hoe dit gebruik word:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

Deur OpenSSH op die eerste bediener te installeer, kan ’n tydelike oplossing vir die dubbelsprongprobleem gebruik word, veral in springkas-scenario’s. Hierdie metode vereis dat OpenSSH vir Windows via die opdragreël geïnstalleer en opgestel word. Wanneer dit vir wagwoordstawing opgestel is, stel dit die tussengangerbediener in staat om namens die gebruiker ’n TGT te verkry.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>OpenSSH-installasietappe

1. Laai die nuutste OpenSSH-vrystelling se zip-lêer af en skuif dit na die teikenbediener.
2. Pak dit uit en voer die `Install-sshd.ps1`-skrip uit.
3. Voeg ’n brandmuurreël by om poort 22 oop te maak en verifieer dat die SSH-dienste loop.

Om `Connection reset`-foute op te los, moet toestemmings dalk opgedateer word sodat almal lees- en uitvoertoegang tot die OpenSSH-gids het.

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon (gevorderd)

**LSA Whisperer** (2024) stel die `msv1_0!CacheLogon`-pakketoproep bloot sodat jy ’n bestaande *netwerkaanmelding* met ’n bekende NT-hash kan vul in plaas daarvan om ’n nuwe sessie met `LogonUser` te skep. Deur die hash in die aanmeldingsessie in te spuit wat WinRM/PowerShell reeds op sprong #1 oopgemaak het, kan daardie gasheer by sprong #2 verifieer sonder om eksplisiete aanmeldingsbewyse te stoor of ekstra 4624-gebeurtenisse te genereer.<sup>[[6]](#references)</sup>

1. Kry kode-uitvoering binne LSASS (óf deur PPL te deaktiveer/misbruik, óf deur dit op ’n laboratorium-VM te laat loop wat jy beheer).
2. Tel aanmeldingsessies op (bv. `lsa.exe sessions`) en vang die LUID vas wat met jou afstandbeheer-konteks ooreenstem.
3. Bereken die NT-hash vooraf en voer dit aan `CacheLogon` deur; maak dit dan skoon wanneer jy klaar is.

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

Nadat die kas gevul is, voer `Invoke-Command`/`New-PSSession` weer vanaf sprong #1 uit: LSASS sal die ingespuite hash hergebruik om aan Kerberos-/NTLM-uitdagings vir die tweede sprong te voldoen en sodoende die dubbelsprongbeperking netjies te omseil. Die kompromis is meer telemetrie (kode-uitvoering in LSASS), so gebruik dit slegs in omgewings met streng beperkings waar CredSSP/RCG nie toegelaat word nie.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Verstaan Kerberos-dubbelsprong - Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Oplossings vir Kerberos-dubbelspronge](https://posts.slayerlabs.com/double-hop/)
- [3] [Nog ’n oplossing vir PowerShell-afstandsbeheer met veelvuldige spronge](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [Los die PowerShell-probleem met veelvuldige spronge op sonder om CredSSP te gebruik](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [9 April 2024—KB5036896 (OS-bouweergawe 17763.5696)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA Whisperer](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
