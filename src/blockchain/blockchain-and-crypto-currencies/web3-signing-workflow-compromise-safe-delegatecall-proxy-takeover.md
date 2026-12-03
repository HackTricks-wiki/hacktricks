# <span class="translation-source-anchor" id="web3-signing-workflow-compromise--safe-delegatecall-proxy-takeover"></span>Web3-ondertekeningswerkvloei gekompromitteer & Safe-delegatecall-proksie oorgeneem

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

’n Diefstalketting wat ’n koue beursie geteiken het, het ’n **voorsieningskettingkompromittering van die Safe{Wallet}-webkoppelvlak** gekombineer met ’n **on-chain delegatecall-primitief wat ’n proksie se implementeringswyser (gleuf 0) oorskryf het**. Die belangrikste lesse is:

- As ’n dApp kode in die ondertekeningspad kan invoeg, kan dit ’n ondertekenaar ’n geldige **EIP-712-handtekening oor aanvallergekose velde** laat produseer, terwyl die oorspronklike UI-data herstel word sodat ander ondertekenaars onbewus bly.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- Safe-proksies stoor `masterCopy` (implementering) by **stoorgleuf 0**. ’n Delegatecall na ’n kontrak wat na gleuf 0 skryf, “gradeer” die Safe in werklikheid op na aanvallerlogika, wat volle beheer oor die beursie gee.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="off-chain-targeted-signing-mutation-in-safewallet"></span>Vanlyn: Geteikende ondertekeningsmanipulasie in Safe{Wallet}

’n Gepeuterde Safe-bundel (`_app-*.js`) het spesifieke Safe- en ondertekenaaradresse selektief aangeval. Die ingevoegde logika is reg voor die ondertekeningsoproep uitgevoer:<sup>[[1]](#references)[[3]](#references)</sup>

```javascript
// Pseudocode of the malicious flow
orig = structuredClone(tx.data);
if (isVictimSafe && isVictimSigner && tx.data.operation === 0) {
  tx.data.to = attackerContract;
  tx.data.data = "0xa9059cbb...";      // ERC-20 transfer selector
  tx.data.operation = 1;                 // delegatecall
  tx.data.value = 0;
  tx.data.safeTxGas = 45746;
  const sig = await sdk.signTransaction(tx, safeVersion);
  sig.data = orig;                       // restore original before submission
  tx.data = orig;
  return sig;
}
```

### <span class="translation-source-anchor" id="attack-properties"></span>Aanvalseienskappe
- **Konteksgebonde**: hardgekodeerde toelatingslyste vir slagoffer-Safes/ondertekenaars het geraas voorkom en die kans op opsporing verminder.<sup>[[1]](#references)[[3]](#references)</sup>
- **Manipulasie op die nippertjie**: velde (`to`, `data`, `operation`, gas) is onmiddellik voor `signTransaction` oorskryf en daarna teruggestel, sodat die voorstelinhoud in die UI onskuldig gelyk het terwyl die handtekeninge met die aanvaller se inhoud ooreengestem het.<sup>[[3]](#references)</sup>
- **EIP-712-ondeursigtigheid**: beursies het gestruktureerde data vertoon, maar nie geneste calldata gedekodeer of `operation = delegatecall` uitgelig nie, wat daartoe gelei het dat die gewysigde boodskap in wese blind onderteken is.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="gateway-validation-relevance"></span>Relevansie van gateway-validering
Safe-voorstelle word by die **Safe Client Gateway** ingedien.<sup>[[5]](#references)</sup> Voor strenger kontroles kon die gateway ’n voorstel aanvaar waarvan `safeTxHash`/handtekening met ander velde as dié in die JSON-liggaam ooreengestem het, indien die UI dit ná ondertekening herskryf het. Ná die voorval verwerp die gateway nou voorstelle waarvan die hash/handtekening nie met die ingediende transaksie ooreenstem nie.<sup>[[3]](#references)</sup> Soortgelyke hash-verifikasie aan die bedienerkant behoort op enige API vir ondertekeningsorkestrering afgedwing te word.

### <span class="translation-source-anchor" id="2025-bybitsafe-incident-highlights"></span>Hoogtepunte van die Bybit/Safe-voorval in 2025
- Die onttrekking van ongeveer 401k ETH uit Bybit se koue beursie op 21 Februarie 2025 het dieselfde patroon hergebruik: ’n gekompromitteerde Safe S3-bundel is net vir Bybit-ondertekenaars geaktiveer en het `operation=0` → `1` verander, met `to` wat na ’n vooraf ontplooide aanvallerkontrak gewys het wat na gleuf 0 skryf.<sup>[[1]](#references)[[3]](#references)</sup>
- Die Wayback-gekasde `_app-52c9031bfa03da47.js` wys dat die logika op Bybit se Safe (`0x1db9…cf4`) en ondertekenaaradresse gegrond was, en daarna onmiddellik na ’n skoon bundel teruggerol is, twee minute ná uitvoering—’n weerspieëling van die “manipuleer → onderteken → herstel”-truuk.<sup>[[1]](#references)[[2]](#references)</sup>
- Die kwaadwillige kontrak (bv. `0x9622…c7242`) het eenvoudige funksies `sweepETH/sweepERC20` bevat, asook ’n `transfer(address,uint256)` wat die implementeringsgleuf oorskryf het. Uitvoering van `execTransaction(..., operation=1, to=contract, data=transfer(newImpl,0))` het die proksie-implementering verander en volle beheer verleen.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="on-chain-delegatecall-proxy-takeover-via-slot-collision"></span>On-chain: Oorname van ’n delegatecall-proksie via ’n gleufbotsing

Safe-proksies hou `masterCopy` by **stoorgleuf 0** en delegeer alle logika daaraan. Omdat Safe **`operation = 1` (delegatecall)** ondersteun, kan enige ondertekende transaksie na ’n arbitrêre kontrak verwys en die kode daarvan in die proksie se stoorkonteks uitvoer.<sup>[[3]](#references)</sup>

’n Aanvallerkontrak het ’n ERC-20-`transfer(address,uint256)` nageboots, maar eerder `_to` in gleuf 0 geskryf:<sup>[[1]](#references)[[3]](#references)</sup>

```solidity
// Decompiler view (storage slot 0 write)
uint256 stor0; // slot 0
function transfer(address _to, uint256 _value) external {
    stor0 = uint256(uint160(_to));
}
```

Uitvoeringspad:<sup>[[1]](#references)[[3]](#references)</sup>
1. Slagoffers onderteken `execTransaction` met `operation = delegatecall`, `to = attackerContract`, `data = transfer(newImpl, 0)`.
2. Die veilige masterCopy valideer handtekeninge oor hierdie parameters.
3. Proxy voer ’n delegatecall na `attackerContract` uit; die `transfer`-liggaam skryf na slot 0.
4. Slot 0 (`masterCopy`) wys nou na aanvaller-beheerde logika → **volle beheer oor die beursie en dreinering van fondse**.

### <span class="translation-source-anchor" id="guard--version-notes-post-incident-hardening"></span>Notas oor beveiligingsmaatreëls en weergawes (versterking ná die voorval)
- Transaksiebeveiligingsmaatreëls is in Safe v1.3.0 ingevoer en kan alle `execTransaction`-parameters voor uitvoering nagaan; ’n beveiligingsmaatreël kan `delegatecall` verwerp of beleid op die bestemming en calldata afdwing. Bybit het v1.1.1 gebruik, wat hierdie haakpunt voorafgaan.<sup>[[2]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="detection--hardening-checklist"></span>Kontrolelys vir opsporing en versterking

- **UI-integriteit**: pen JS-bates/SRI vas; monitor verskille tussen bundels; behandel die ondertekenings-UI as deel van die vertrouensgrens.
- **Validering tydens ondertekening**: hardewarebeursies met **EIP-712 duidelike ondertekening**; vertoon `operation` uitdruklik en dekodeer geneste calldata. Verwerp ondertekening wanneer `operation = 1`, tensy beleid dit toelaat.<sup>[[3]](#references)</sup>
- **Bedienerkant-haskontroles**: poorte/dienste wat voorstelle aanstuur, moet `safeTxHash` herbereken en valideer dat handtekeninge met die ingediende velde ooreenstem.<sup>[[3]](#references)</sup>
- **Beleid/toelaatlyste**: vooraftoetsreëls vir `to`, selektors en bateklasse, en verbied delegatecall behalwe vir goedgekeurde werkvloeie. Vereis ’n interne beleidsdiens voordat volledig ondertekende transaksies uitgesaai word.
- **Kontrakontwerp**: vermy die blootstelling van arbitrêre delegatecall in multisig-/tesouriebeursies, tensy dit streng noodsaaklik is. Behandel enige implementeringswyser as ’n opgraderingsmeganisme: beskerm dit met uitdruklike toegangsbeheer en beveilig delegatecall-teikens/selektors; om die wyser alleen na ’n ander slot te skuif, is nie ’n volledige verdediging nie.<sup>[[3]](#references)[[6]](#references)</sup>
- **Monitering**: stel waarskuwings in vir delegatecall-uitvoerings vanaf beursies wat tesouriefondse hou, en vir voorstelle wat `operation` verander vanaf tipiese `call`-patrone.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [AnChain.AI se forensiese uiteensetting van die Bybit Safe-uitbuiting](https://www.anchain.ai/blog/bybit)
- [2] [Zero Hour Technology se ontleding van die Safe-bundelkompromittering](https://www.panewslab.com/en/articles/7r34t0qk9a15)
- [3] [Diepgaande tegniese ontleding van die Bybit-inbraak (NCC Group)](https://www.nccgroup.com/research-blog/in-depth-technical-analysis-of-the-bybit-hack/)
- [4] [EIP-712](https://eips.ethereum.org/EIPS/eip-712)
- [5] [veilige-kliënt-poort (GitHub)](https://github.com/safe-global/safe-client-gateway)
- [6] [Safe-slimrekening v1.3.0-veranderingslogboek (GitHub)](https://github.com/safe-fndn/safe-smart-account/blob/main/CHANGELOG.md)

{{#include ../../banners/hacktricks-training.md}}
