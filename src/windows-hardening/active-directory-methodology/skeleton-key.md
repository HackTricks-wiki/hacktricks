# <span class="translation-source-anchor" id="skeleton-key"></span>Skeleton-sleutel

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="skeleton-key-attack"></span>Skeleton Key-aanval

Die **Skeleton Key-aanval** is ’n tegniek waarmee aanvallers **Active Directory-verifikasie kan omseil** deur ’n **meesterwagwoord in te spuit** in die LSASS-proses van elke domeinbeheerder. Ná inspuiting kan die meesterwagwoord (verstek **`mimikatz`**) gebruik word om as **enige domeingebruiker** te verifieer, terwyl hul regte wagwoorde steeds werk.<sup>[[1]](#references)[[2]](#references)</sup>

Belangrike feite:

- Vereis **Domain Admin/SYSTEM + SeDebugPrivilege** op elke DC en moet **ná elke herlaai weer toegepas word**.<sup>[[2]](#references)</sup>
- Die klassieke Mimikatz-implementering herstel die **NTLM** - en **Kerberos RC4 (etype 0x17)** -valideringspaaie; verifikasie wat slegs AES gebruik, **aanvaar nie daardie skeletwagwoord via die RC4-haak nie**.<sup>[[2]](#references)</sup>
- Kan konflik veroorsaak met derdeparty-LSA-verifikasiepakkette of bykomende slimkaart-/MFA-verskaffers.<sup>[[2]](#references)</sup>
- Die Mimikatz-module aanvaar die opsionele skakelaar `/letaes` om te voorkom dat Kerberos/AES-hake aangepas word indien daar versoenbaarheidsprobleme is.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="execution"></span>Uitvoering

Klassieke LSASS wat nie deur PPL beskerm word nie:

```text
mimikatz # privilege::debug
mimikatz # misc::skeleton
```

As **LSASS as ’n beskermde proseslig (PPL) loop**, word ontfoutingstoegang vanuit gebruikersmodus geblokkeer. Die historiese Mimikatz-prosedure hieronder laai sy kerndrywer en verwyder beskerming voordat LSASS aangepas word. Credential Guard is ’n afsonderlike isolasiekontrole en moet nie as ’n sinoniem vir PPL gebruik word nie.<sup>[[3]](#references)[[4]](#references)</sup>

```text
mimikatz # privilege::debug
mimikatz # !+
mimikatz # !processprotect /process:lsass.exe /remove   # drop PPL
mimikatz # misc::skeleton                               # inject master password 'mimikatz'
```

Ná inspuiting kan jy met enige domeinrekening verifieer, maar gebruik die wagwoord `mimikatz` (of die waarde wat die operateur ingestel het). Onthou om dit te herhaal op **alle DC’s** in omgewings met verskeie DC’s.

## <span class="translation-source-anchor" id="mitigations"></span>Versagtingsmaatreëls

- **Logmonitering**
  - Stelsel-**Gebeurtenis-ID 7045** (diens-/drywerinstallasie) vir ongetekende drywers soos `mimidrv.sys`.
  - **Sysmon**: Gebeurtenis-ID 7 (drywerlaai) vir `mimidrv.sys`; Gebeurtenis-ID 10 vir verdagte toegang tot `lsass.exe` vanaf nie-stelselprosesse.
  - Sekuriteit-**Gebeurtenis-ID 4673/4611** vir gebruik van sensitiewe voorregte of afwykings in LSA-verifikasiepakketregistrasie; korreleer met onverwagte 4624-aanmeldings wat RC4 (etype 0x17) vanaf DC’s gebruik.
- **Verharding van LSASS**
  - Hou **RunAsPPL** en **Credential Guard** geaktiveer waar dit ondersteun word. Hulle bied verskillende beskermings, en saam verhoog hulle die koste en telemetrie van pogings om LSASS-geheime te wysig of te onttrek.<sup>[[4]](#references)</sup>
  - Deaktiveer verouderde **RC4** waar moontlik; Kerberos-kaartjies wat tot AES beperk is, verhoed die RC4-haakpad wat die Skeleton Key gebruik.<sup>[[2]](#references)</sup>
- Vinnige PowerShell-soektogte:
  - Bespeur installasies van ongetekende kerneldrywers: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*"}`
  - Soek na die Mimikatz-drywer: `Get-WinEvent -FilterHashtable @{Logname='System';ID=7045} | ?{$_.message -like "*Kernel Mode Driver*" -and $_.message -like "*mimidrv*"}`
  - Bevestig dat PPL ná herlaai afgedwing word: `Get-WinEvent -FilterHashtable @{Logname='System';ID=12} | ?{$_.message -like "*protected process*"}`

Vir verdere riglyne oor die versterking van geloofsbriewe, raadpleeg [Windows-geloofsbriefbeskerming](../stealing-credentials/credentials-protections.md).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Netwrix – Skeleton Key-aanval in Active Directory (2022)](https://blog.netwrix.com/2022/11/29/skeleton-key-attack-active-directory/)
- [2] [TheHacker.recipes – Meestersleutel (2026)](https://www.thehacker.recipes/ad/persistence/skeleton-key/)
- [3] [TheHacker.Tools – Mimikatz misc::skeleton-module](https://tools.thehacker.recipes/mimikatz/modules/misc/skeleton)
- [4] [Microsoft Learn — Stel bykomende LSA-beskerming op](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)

{{#include ../../banners/hacktricks-training.md}}
