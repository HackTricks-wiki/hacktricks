# <span class="translation-source-anchor" id="shadow-credentials"></span>Skadu-geloofsbriewe

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Inleiding <a href="#3f17" id="3f17"></a>

**Kyk na die oorspronklike plasing vir [al die inligting oor hierdie tegniek](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Kortliks kan beheer oor ’n gebruiker of rekenaar se **`msDS-KeyCredentialLink`** ’n aanvaller toelaat om ’n sleutelkredensiaal by te voeg, as daardie objek met PKINIT te staaf en—wanneer die KDC en rekening die nodige vloei ondersteun—die resulterende kaartjie met `S4U2Self`/gebruiker-tot-gebruiker te gebruik om die objek se NT-hash te herwin.<sup>[[1]](#references)</sup>

Die plasing beskryf ’n metode om **publieke-sleutel-/private-sleutel-verifikasiegeloofsbriewe** op te stel om ’n unieke **Dienskaartjie** te bekom wat die teiken se NTLM-hash bevat. Hierdie proses behels die geënkripteerde NTLM_SUPPLEMENTAL_CREDENTIAL binne die Privilege Attribute Certificate (PAC), wat gedekripteer kan word.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Vereistes

Om hierdie tegniek toe te pas, moet sekere voorwaardes nagekom word:<sup>[[1]](#references)</sup>

- Minstens een Windows Server 2016-domeinbeheerder is nodig.
- Die domeinbeheerder moet ’n digitale sertifikaat vir bedienerverifikasie geïnstalleer hê.
- Die gidsskema moet `msDS-KeyCredentialLink` bevat; ’n Windows Server 2016- of nuwer domeinbeheerder en ’n PKINIT-geskikte sertifikaat op die KDC is die praktiese platformvereistes wat die navorsing beskryf. Verifieer die domein se skema-/domeinbeheerdersamestelling eerder as om aan te neem dat die domeinfunksionele vlak se benaming alleen bepaal of uitbuiting moontlik is.
- ’n Rekening met gedelegeerde regte om die msDS-KeyCredentialLink-kenmerk van die teikenobjek te wysig, word vereis.

## <span class="translation-source-anchor" id="abuse"></span>Misbruik

Die misbruik van Key Trust vir rekenaarobjekte behels stappe buiten die verkryging van ’n Ticket Granting Ticket (TGT) en die NTLM-hash. Die moontlikhede sluit in:<sup>[[1]](#references)</sup>

1. Die skep van ’n **RC4-silwerkaartjie** om as bevoorregte gebruikers op die bedoelde gasheer op te tree.
2. Die gebruik van die TGT saam met **S4U2Self** om **bevoorregte gebruikers** na te boots; dit vereis dat die Dienskaartjie gewysig word om ’n diensklas by die diensnaam te voeg.

’n Belangrike voordeel van Key Trust-misbruik is dat dit beperk is tot die aanvaller-gegenereerde private sleutel. Dit vermy delegering aan moontlik kwesbare rekeninge en vereis nie dat ’n rekenaarrekening geskep word nie, wat moeilik kan wees om te verwyder.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Gereedskap

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker gebruik DSInternals om `msDS-KeyCredentialLink` vanaf C# te manipuleer. Whisker en sy Python-eweknie **pyWhisker** ondersteun die byvoeging, lysing en verwydering van sleutelkredensiale, asook die verwydering van almal.<sup>[[2]](#references)[[4]](#references)</sup>

**Whisker**-funksies sluit in:

- **Add**: Genereer ’n sleutelpaar en voeg ’n sleutelkredensiaal by.
- **List**: Vertoon alle sleutelkredensiaalinskrywings.
- **Remove**: Vee ’n gespesifiseerde sleutelkredensiaal uit.
- **Clear**: Vee alle sleutelkredensiale uit, wat wettige WHfB-gebruik moontlik kan ontwrig.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker bring die werkvloei na **UNIX-agtige stelsels** met Impacket en PyDSInternals, insluitend lys-, byvoeg- en verwyderbewerkings en JSON-invoer-/uitvoerbewerkings.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray enumereer domeinobjekte waarop die operateur regte het, soos `GenericWrite`/`GenericAll`, probeer om sleutelaanmeldingsbewyse wyd by te voeg, en sluit opruim-/rekursiewe modusse in. Breë bespuiting is ontwrigtend en opvallend; gebruik uitdruklike teikens en behou elke bygevoegde DeviceID vir presiese verwydering.<sup>[[3]](#references)</sup>

ADWS kan die skryf van sleutelaanmeldingsbewyse hanteer wanneer direkte LDAP gefiltreer word. Sien die [SOAPy ADWS-werkvloei](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Shadow-aanmeldingsbewyse: Misbruik van sleuteltrust-rekeningkartering om rekeninge oor te neem](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Gereedskap om AD-rekeninge oor te neem deur msDS-KeyCredentialLink te manipuleer](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Gereedskap om Shadow-aanmeldingsbewyse oor ’n domein te versprei](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Python-weergawe van die Shadow-aanmeldingsbewyse-gereedskap](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Na-uitbuiting](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
