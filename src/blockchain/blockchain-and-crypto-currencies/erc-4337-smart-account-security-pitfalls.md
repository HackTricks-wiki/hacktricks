# <span class="translation-source-anchor" id="erc-4337-smart-account-security-pitfalls"></span>Sicherheitsrisiken bei ERC-4337-Smart-Accounts

{{#include ../../banners/hacktricks-training.md}}

Account-Abstraktion nach ERC-4337 macht Wallets zu programmierbaren Systemen. Der zentrale Ablauf ist **erst validieren, dann ausführen** – über ein ganzes Bundle hinweg: Der `EntryPoint` validiert jede `UserOperation`, bevor er eine davon ausführt.<sup>[[5]](#references)</sup> Diese Reihenfolge schafft eine nicht offensichtliche Angriffsfläche, wenn die Validierung zu großzügig, zustandsbehaftet oder nicht mit den Simulationsregeln des Bundlers konsistent ist.

## <span class="translation-source-anchor" id="1-direct-call-bypass-of-privileged-functions"></span>1) Umgehung durch direkten Aufruf privilegierter Funktionen
Jede extern aufrufbare Funktion `execute` (oder Funktion zum Verschieben von Geldern), die nicht auf `EntryPoint` (oder ein geprüftes Executor-Modul) beschränkt ist, kann direkt aufgerufen werden, um das Konto zu leeren.<sup>[[2]](#references)</sup>

```solidity
function execute(address target, uint256 value, bytes calldata data) external {
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

Sicheres Muster: Aufrufe auf `EntryPoint` beschränken und für Admin- bzw. Selbstverwaltungsabläufe (Modulinstallation, Validatoränderungen, Upgrades) `msg.sender == address(this)` verwenden.<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
address public immutable entryPoint;

function execute(address target, uint256 value, bytes calldata data) external {
    require(msg.sender == entryPoint, "not entryPoint");
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

## <span class="translation-source-anchor" id="2-unsigned-or-unchecked-gas-fields---fee-drain"></span>2) Nicht signierte oder ungeprüfte Gasfelder → Gebührenabzug
Wenn die Signaturvalidierung nur die Absicht (`callData`), aber nicht die gasbezogenen Felder abdeckt, kann ein Bundler oder Front-Runner die Gebühren erhöhen und ETH abziehen. Die signierte Nutzlast muss mindestens Folgendes binden:<sup>[[2]](#references)</sup>

- `preVerificationGas`
- `verificationGasLimit`
- `callGasLimit`
- `maxFeePerGas`
- `maxPriorityFeePerGas`

Abwehrmaßnahme: Den von `EntryPoint` bereitgestellten Wert `userOpHash` verwenden (der die Gasfelder enthält) und/oder jedes Feld strikt begrenzen.<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(_isApprovedCall(userOpHash, op.signature), "bad sig");
    return 0;
}
```

## <span class="translation-source-anchor" id="3-stateful-validation-clobbering-bundle-semantics"></span>3) Überschreiben des Validierungszustands (Bundle-Semantik)
Da sämtliche Validierungen vor jeder Ausführung stattfinden, ist es unsicher, Validierungsergebnisse im Vertragszustand zu speichern. Eine andere Operation im selben Bundle kann sie überschreiben, sodass bei der Ausführung ein vom Angreifer beeinflusster Zustand verwendet wird.<sup>[[2]](#references)</sup>

Keine Daten in `validateUserOp` speichern. Falls es sich nicht vermeiden lässt, temporäre Daten anhand von `userOpHash` indizieren und nach der Verwendung deterministisch löschen (zustandslose Validierung ist vorzuziehen).<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-erc-1271-replay-across-accountschains-missing-domain-separation"></span>4) ERC-1271-Replay-Angriffe über Konten und Chains hinweg (fehlende Domain-Trennung)
`isValidSignature(bytes32 hash, bytes sig)` muss Signaturen an **diesen Vertrag** und **diese Chain** binden. Die Wiederherstellung der Adresse anhand eines unverschlüsselten Hashs ermöglicht Replay-Angriffe über Konten oder Chains hinweg.<sup>[[1]](#references)[[4]](#references)</sup>

EIP-712-Typdaten verwenden (die Domain enthält `verifyingContract` und `chainId`) und bei Erfolg exakt den ERC-1271-Magic-Wert `0x1626ba7e` zurückgeben.<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="5-reverts-do-not-refund-after-validation"></span>5) Nach der Validierung gibt es bei einem Revert keine Rückerstattung
Sobald `validateUserOp` erfolgreich ist, sind die Gebühren fällig, selbst wenn die Ausführung später revertiert. Angreifer können wiederholt Operationen einreichen, die fehlschlagen, und trotzdem Gebühren aus dem Konto kassieren.<sup>[[2]](#references)</sup>

Bei Paymastern ist die Zahlung aus einem gemeinsamen Pool in `validateUserOp` und die Belastung der Nutzer in `postOp` fragil, da `postOp` revertieren kann, ohne die Zahlung rückgängig zu machen. Gelder während der Validierung sichern (Nutzer-Escrow/Einzahlung), `postOp` minimal halten und Reverts vermeiden sowie `paymasterPostOpGasLimit` für den ungünstigsten Erstattungsfall bemessen.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="6-counterfactual-deployment--factory-assumptions"></span>6) Annahmen zu kontrafaktischer Bereitstellung und Factory
Die erste `UserOperation` enthält häufig `initCode`, wodurch das Konto während der Validierung über eine **Factory** bereitgestellt wird. Dieser Pfad wird leicht unzureichend geprüft, weil er nur bei der ersten Verwendung ausgeführt wird.<sup>[[5]](#references)</sup>

Häufige Fehler sind:<sup>[[5]](#references)</sup>

- Die Factory bzw. der Initializer vertraut auf `msg.sender == entryPoint`, aber beim ERC-4337-Bereitstellungspfad wird `initCode` **nicht** direkt von `EntryPoint` aufgerufen.
- Salt, Eigentümer, Validator oder Modulkonfiguration sind nicht vollständig an die signierte Absicht gebunden. Daher kann ein Front-Runner dem ersten Deployment zuvorkommen und die kontrafaktische Adresse mit vom Angreifer kontrollierten Einstellungen belegen.
- Die Factory ist nicht idempotent. Bei einem wiederholten First-Use-Ablauf wird die Wallet daher unbrauchbar, anstatt die bereits erstellte Adresse zurückzugeben.

Sicheres Muster: Den erwarteten Sender anhand der signierten Deployment-Parameter neu berechnen, das Deployment deterministisch gestalten (typischerweise mit `CREATE2`) und die Initialisierung nur einmal zulassen.<sup>[[5]](#references)</sup>

```solidity
bytes32 salt = keccak256(abi.encode(owner, validator, saltNonce));
address predicted = Create2.computeAddress(salt, keccak256(initCode));
require(predicted == sender, "bad sender");
```

## <span class="translation-source-anchor" id="7-validation-logic-that-bundlers-reject"></span>7) Validierungslogik, die Bundler ablehnen
Validierungscode kann in lokalen Tests korrekt sein und in echten Bundlern trotzdem unbrauchbar sein. Bundler führen die Validierung mehrfach aus und sollten vor dem Einreichen eine nachverfolgte Validierung des vollständigen Bundles durchführen.<sup>[[6]](#references)</sup>

Unter diesen Regeln für den Validierungsumfang sind folgende Muster gefährlich:<sup>[[6]](#references)</sup>

- Blockabhängige Opcodes wie `TIMESTAMP`, `NUMBER` oder `BLOCKHASH`
- Zugriffe auf Storage außerhalb des zulässigen Konto-/Entitätsumfangs oder unbegrenzte Iterationen über Storage
- Externe Aufrufe oder Oracle-Abfragen, die von veränderlichem Zustand außerhalb des zulässigen Validierungsumfangs abhängen

Schlechtes Beispiel:

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(block.timestamp < expiry, "expired");
    seen[userOpHash] = true; // stateful validation can be clobbered by another op
    require(oracle.isAllowed(op.sender), "oracle changed");
    return 0;
}
```

Behandeln Sie die Validierung als deterministische, begrenzte Vorabprüfung. Sind gemeinsamer Zustand oder externe Abfragen erforderlich, halten Sie sich an die Regeln für gestakte Entitäten und testen Sie denselben mehrstufigen Bundler-Simulationspfad, nicht nur Unit-Tests.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="8-erc-7702-initialization-frontrun"></span>8) Front-Running der ERC-7702-Initialisierung
ERC-7702 weist einer EOA eine dauerhafte Delegation an Smart-Account-Code zu; die Delegation führt die Initialisierung nicht atomar aus. Ist die Initialisierung extern aufrufbar, kann ein Beobachter ihr zuvorkommen und sich selbst als Eigentümer festlegen.<sup>[[7]](#references)</sup>

Abhilfe: Verlangen Sie, dass die Initialisierungs-Calldata von der EOA autorisiert ist, und lassen Sie die Initialisierung nur einmal zu. Beschränken Sie in einem ERC-4337-EIP-7702-Ablauf außerdem den Aufrufer auf `EntryPoint.senderCreator()`.<sup>[[5]](#references)[[7]](#references)</sup>

```solidity
function initialize(address newOwner, bytes calldata initSig) external {
    require(owner == address(0), "already inited");
    // Verify the EOA's signature over the complete initialization calldata.
    require(_isAuthorizedByEOA(newOwner, initSig), "bad init auth");
    owner = newOwner;
}
```

## <span class="translation-source-anchor" id="quick-pre-merge-checks"></span>Schnelle Prüfungen vor dem Mergen
- Signaturen mit `EntryPoint`s `userOpHash` validieren (bindet Gas-Felder).
- Privilegierte Funktionen je nach Bedarf auf `EntryPoint` und/oder `address(this)` beschränken.
- `validateUserOp` zustandslos und deterministisch halten und mit den Bundler-Simulationsregeln kompatibel machen.
- Die EIP-712-Domain-Separation für ERC-1271 durchsetzen und bei Erfolg `0x1626ba7e` zurückgeben.
- `postOp` minimal, begrenzt und ohne Reverts halten; Gebühren während der Validierung absichern.
- Den ersten `initCode`-Pfad separat testen: deterministisches Deployment, idempotentes Verhalten der Factory und einmalige Initialisierung.
- Vor der Veröffentlichung die mehrstufige Validierung des Bundlers und eine nachverfolgte Prüfung des vollständigen Bundles ausführen.
- Bei ERC-7702 die Initialisierung an die Autorisierung der EOA binden und nur einmal zulassen; in ERC-4337-Abläufen den Aufrufer auf `EntryPoint.senderCreator()` beschränken.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [ERC1271 Replay – mehr als 15 betroffene Teams (curiousapple)](https://paragraph.com/@curiousapple/fwlBuaAuGsWwLRPTLKxB)
- [2] [Sechs Fehler bei ERC-4337-Smart-Accounts (Trail of Bits)](https://blog.trailofbits.com/2026/03/11/six-mistakes-in-erc-4337-smart-accounts/)
- [3] [ERC-1271: Standardmethode zur Signaturvalidierung für Contracts](https://eips.ethereum.org/EIPS/eip-1271)
- [4] [EIP-712: Hashing und Signieren typisierter strukturierter Daten](https://eips.ethereum.org/EIPS/eip-712)
- [5] [ERC-4337: Account-Abstraktion mithilfe eines alternativen Mempools](https://eips.ethereum.org/EIPS/eip-4337)
- [6] [ERC-7562: Regeln zum Validierungsbereich der Account-Abstraktion](https://eips.ethereum.org/EIPS/eip-7562)
- [7] [EIP-7702: Code für EOAs festlegen](https://eips.ethereum.org/EIPS/eip-7702)

{{#include ../../banners/hacktricks-training.md}}
