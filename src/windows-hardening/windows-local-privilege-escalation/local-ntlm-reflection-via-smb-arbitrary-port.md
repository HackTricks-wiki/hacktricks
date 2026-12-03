# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Plaaslike NTLM-refleksie via SMB op ’n arbitrêre poort

{{#include ../../banners/hacktricks-training.md}}

Onlangse Windows-weergawes het **SMB-kliëntondersteuning vir alternatiewe TCP-poorte** bekendgestel. Hierdie funksie kan misbruik word om **plaaslike NTLM-verifikasie** in ’n **plaaslike voorregte-eskalasie tot SYSTEM** te omskep wanneer die aanvaller die volgende kan doen:<sup>[[1]](#references)</sup>

1. ’n SMB-verbinding na ’n aanvallerbeheerde luisteraar op ’n **poort anders as 445** open
2. Daardie TCP-verbinding aktief hou
3. ’n **bevoorregte plaaslike kliënt** dwing om toegang tot dieselfde **SMB-deelpad** te verkry
4. Die gevolglike **plaaslike NTLM-verifikasie** terug na die masjien se regte SMB-diens aflos

Dit is die kernmeganisme agter **CVE-2026-24294**, wat in **Maart 2026** reggemaak is.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Waarom dit werk

Die ouer CMTI-/geserialiseerde-SPN-refleksietriek word hier bespreek:

{{#ref}}
../ntlm/README.md
{{#endref}}

Hierdie nuwer variant het **nie** ’n gemarshalleerde gasheernaam nodig nie. Dit maak eerder misbruik van twee SMB-kliëntgedragspatrone:<sup>[[1]](#references)</sup>

- **Ondersteuning vir alternatiewe poorte** in **Windows 11 24H2** en **Windows Server 2025**, wat aan gebruikers beskikbaar gestel word met `net use \\host\share /tcpport:<port>`
- **Hergebruik/multipleksing van SMB-verbindings**, waar verskeie geverifieerde sessies dieselfde TCP-verbinding kan gebruik

Dit beteken dat ’n gebruiker met lae voorregte eers ’n TCP-verbinding vanaf die SMB-kliënt na ’n aanvaller se SMB-bediener op ’n hoë poort kan skep en dan ’n bevoorregte diens kan dwing om toegang tot die **presies dieselfde UNC-pad** te verkry. As Windows besluit om die bestaande TCP-verbinding te hergebruik, word die bevoorregte NTLM-uitruiling oor die aanvallerbeheerde vervoer gestuur en kan dit na die plaaslike SMB-bediener afgelos word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Voorvereistes

- Teiken ondersteun alternatiewe SMB-poorte:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** of later
  - **Windows Server 2025** of later
- Die aanvaller kan ’n plaaslike of afgeleë SMB-bediener op ’n gekose hoë poort laat loop
- Die aanvaller kan ’n bevoorregte diens dwing om toegang tot ’n UNC-pad te verkry
- Die bevoorregte verifikasie moet **plaaslike NTLM-verifikasie** wees
- Die teiken moet aflosbaar wees:<sup>[[1]](#references)</sup>
  - Synacktiv het berig dat dit by verstek op **Windows Server 2025** gewerk het
  - Hul aanvalsketting het **nie** op **Windows 11 24H2** gewerk nie, omdat uitgaande SMB-ondertekening daar by verstek afgedwing word

## <span class="translation-source-anchor" id="userland-and-internals"></span>Gebruikersomgewing en interne werking

Vanaf die opdragreël lyk die funksie eenvoudig:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Programmaties gebruik die kliënt `WNetAddConnection4W` met ongedokumenteerde `lpUseOptions`-data. Die betrokke opsie is `TraP` (transportparameters), wat uiteindelik via ’n FSCTL by die kern-SMB-kliënt uitkom en deur `mrxsmb` ontleed word.<sup>[[1]](#references)[[3]](#references)</sup>

Belangrike praktiese notas:<sup>[[1]](#references)</sup>

- **UNC-sintaksis het steeds geen poortveld nie**
- **`net use` is per aanmeldingsessie**
- Die omseiling werk steeds omdat **die TCP-verbinding en die SMB-sessie afsonderlike objekte is**
- Hergebruik van **dieselfde deelpad** is verpligtend as die uitbuiting daarop staatmaak dat die SMB-kliënt die voorheen geskepte TCP-verbinding hergebruik

## <span class="translation-source-anchor" id="exploitation-flow"></span>Ontginningsvloei

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Skep die aanvallerbeheerde SMB-transport

Laat ’n SMB-bediener op ’n hoë poort loop en laat Windows daaraan koppel:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Die bediener kan enige geloofsbriewepaar aanvaar waaroor jy beheer het, byvoorbeeld `user:user`. Die doel van hierdie stap is nog nie om regte te verhoog nie, maar slegs om die Windows-SMB-kliënt ’n herbruikbare TCP-verbinding met jou luisteraar te laat open en behou.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Dwing ’n bevoorregte diens na dieselfde UNC-pad

Gebruik ’n dwangmetode soos **PetitPotam** teen die **dieselfde** `\\192.168.56.3\share`-pad. As die gedwonge kliënt bevoorreg is en die teikennaam plaaslik is (`localhost` of ’n plaaslike IP/gasheernaam), voer Windows **NTLM-plaaslike verifikasie** uit.

Omdat die TCP-verbinding hergebruik word, gaan daardie bevoorregte NTLM-uitruiling na die aanvaller se SMB-diens in plaas daarvan om direk na die werklike plaaslike SMB-bediener te gaan.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Herlei die bevoorregte verifikasie terug na plaaslike SMB

Die aanvallerbeheerde SMB-diens stuur die bevoorregte NTLM-uitruiling aan `ntlmrelayx.py`, wat dit na die masjien se werklike SMB-luisteraar herlei en ’n sessie as `NT AUTHORITY\SYSTEM` verkry.<sup>[[1]](#references)</sup>

Tipiese nutsprogramme uit die openbare skrywe:<sup>[[1]](#references)</sup>

- `smbserver.py` op ’n pasgemaakte poort om die bevoorregte verifikasie oor die hergebruikte TCP-verbinding te ontvang
- `ntlmrelayx.py` om die vasgelegde NTLM na plaaslike SMB te herlei
- `PetitPotam.exe` of ’n ander dwangmetode om die bevoorregte verifikasie af te dwing

## <span class="translation-source-anchor" id="operator-notes"></span>Operateurnotas

- Dit is ’n **plaaslike voorregverhoging** -tegniek, nie ’n algemene truuk vir afgeleë herleiding nie<sup>[[1]](#references)</sup>
- Die aanvallerbeheerde SMB-diens moet die bevoorregte verifikasie op **dieselfde TCP-verbinding** hanteer wat oorspronklik vir die deelkoppeling gebruik is<sup>[[1]](#references)</sup>
- As die afgedwonge toegang ’n **ander deelpad** bereik, kan Windows ’n ander verbinding tot stand bring en die ketting breek<sup>[[1]](#references)</sup>
- SMB-ondertekeningsvereistes kan die relay laat misluk, selfs wanneer die stap met ’n arbitrêre poort werk<sup>[[1]](#references)</sup>
- As jy net Kerberos-materiaal het of nie plaaslike NTLM kan afdwing nie, is hierdie presiese variant nie genoeg nie<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Opsporing en beveiliging

- Pas **CVE-2026-24294** toe vanaf **Maart 2026 se Patch Tuesday**<sup>[[4]](#references)</sup>
- Let op na `net use` of `New-SmbMapping` wat **nie-verstek-SMB-poorte** gebruik<sup>[[1]](#references)</sup>
- Stel waarskuwings in vir ongewone uitgaande SMB-verkeer vanaf werkstasies of bedieners na **hoë TCP-poorte**<sup>[[1]](#references)</sup>
- Hersien dwangmoontlikhede, soos **EFSRPC / PetitPotam-agtige** snellers<sup>[[1]](#references)</sup>
- Dwing SMB-ondertekening af waar moontlik; Synacktiv merk spesifiek op dat dit hul relay op Windows 11 24H2 geblokkeer het<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Synacktiv - Omseiling van Windows-stawing se weerspieëlingsversagtings vir SYSTEM-skulpe - Deel 1](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Stel alternatiewe SMB-poorte vir Windows Server 2025 op](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Leer - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
