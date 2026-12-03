# <span class="translation-source-anchor" id="erc-4337-smart-account-security-pitfalls"></span>ERC-4337スマートアカウントのセキュリティ上の落とし穴

{{#include ../../banners/hacktricks-training.md}}

ERC-4337のアカウント抽象化により、ウォレットはプログラム可能なシステムになります。中核となるフローは、バンドル全体にわたる**検証してから実行**です。`EntryPoint`は、いずれかを実行する前に、すべての`UserOperation`を検証します。<sup>[[5]](#references)</sup> この順序では、検証が許容的、状態依存的、またはバンドラーのシミュレーションルールと一貫していない場合に、見えにくい攻撃対象領域が生じます。

## <span class="translation-source-anchor" id="1-direct-call-bypass-of-privileged-functions"></span>1) 特権関数への直接呼び出しによるバイパス
外部から呼び出し可能な`execute`関数（または資金を移動する関数）が`EntryPoint`（または審査済みの実行モジュール）に制限されていない場合、直接呼び出してアカウントの資金を奪うことができます。<sup>[[2]](#references)</sup>

```solidity
function execute(address target, uint256 value, bytes calldata data) external {
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

安全なパターン：`EntryPoint`に呼び出し元を制限し、管理・自己管理フロー（モジュールのインストール、バリデーターの変更、アップグレード）には`msg.sender == address(this)`を使用します。<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
address public immutable entryPoint;

function execute(address target, uint256 value, bytes calldata data) external {
    require(msg.sender == entryPoint, "not entryPoint");
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

## <span class="translation-source-anchor" id="2-unsigned-or-unchecked-gas-fields---fee-drain"></span>2) 署名されていない、または未検証のガス関連フィールド -> 手数料の流出
署名検証の対象が意図（`callData`）のみで、ガス関連フィールドが含まれていない場合、バンドラーやフロントランナーが手数料を引き上げ、ETHを流出させる可能性があります。署名対象のペイロードには、少なくとも次の項目を含める必要があります。<sup>[[2]](#references)</sup>

- `preVerificationGas`
- `verificationGasLimit`
- `callGasLimit`
- `maxFeePerGas`
- `maxPriorityFeePerGas`

防御策：`EntryPoint`が提供する`userOpHash`（ガス関連フィールドを含む）を使用し、さらに／または各フィールドに厳格な上限を設けます。<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(_isApprovedCall(userOpHash, op.signature), "bad sig");
    return 0;
}
```

## <span class="translation-source-anchor" id="3-stateful-validation-clobbering-bundle-semantics"></span>3) 状態依存の検証結果の上書き（バンドルのセマンティクス）
すべての検証が実行より先に行われるため、検証結果をコントラクトの状態に保存するのは安全ではありません。同じバンドル内の別のopによって上書きされ、攻撃者の影響を受けた状態を使って実行されるおそれがあります。<sup>[[2]](#references)</sup>

`validateUserOp`内でストレージに書き込むのは避けてください。避けられない場合は、一時データを`userOpHash`ごとに管理し、使用後に確実に削除します（ステートレスな検証を推奨）。<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-erc-1271-replay-across-accountschains-missing-domain-separation"></span>4) ERC-1271署名のアカウント／チェーン間でのリプレイ（ドメイン分離の欠如）
`isValidSignature(bytes32 hash, bytes sig)`では、署名を**このコントラクト**および**このチェーン**に紐付ける必要があります。生のハッシュに対して署名を復元すると、アカウント間またはチェーン間で署名がリプレイされる可能性があります。<sup>[[1]](#references)[[4]](#references)</sup>

EIP-712の型付きデータを使用し（ドメインに`verifyingContract`と`chainId`を含める）、成功時には正確なERC-1271マジック値`0x1626ba7e`を返します。<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="5-reverts-do-not-refund-after-validation"></span>5) 検証後のリバートでは返金されない
`validateUserOp`が成功すると、その後の実行がリバートしても手数料は確定しています。攻撃者は失敗するopを繰り返し送信し、それでもアカウントから手数料を徴収できます。<sup>[[2]](#references)</sup>

ペイマスターでは、`validateUserOp`で共有プールから支払い、`postOp`でユーザーに請求する方法は脆弱です。`postOp`がリバートしても、支払いは取り消されないためです。検証中に資金を確保し（ユーザーごとのエスクロー／預託金）、`postOp`を最小限にしてリバートしないようにし、最悪の場合の払い戻し処理に備えて`paymasterPostOpGasLimit`を設定します。<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="6-counterfactual-deployment--factory-assumptions"></span>6) カウンターファクチュアルなデプロイ／ファクトリーの前提
最初の`UserOperation`には、多くの場合`initCode`が含まれており、検証中に**ファクトリー**を通じてアカウントがデプロイされます。この経路は初回使用時にしか実行されないため、監査が不十分になりがちです。<sup>[[5]](#references)</sup>

よくある問題は次のとおりです。<sup>[[5]](#references)</sup>

- ファクトリー／初期化処理が`msg.sender == entryPoint`を信頼している一方で、ERC-4337のデプロイ経路では`EntryPoint`から`initCode`が直接呼び出され**ません**。
- ソルト、所有者、バリデーター、またはモジュールの設定が署名済みの意図に完全には紐付けられていないため、フロントランナーが最初のデプロイを競り、攻撃者が制御する設定で反実仮想アドレスを使用済みにできます。
- ファクトリーが冪等でないため、初回利用フローが繰り返されると、作成済みアドレスを返さずにウォレットが使用不能になります。

安全なパターン：署名済みデプロイパラメーターから想定される送信元を再計算し、デプロイを決定的なもの（通常は `CREATE2`）にし、初期化を一度限りにします。<sup>[[5]](#references)</sup>

```solidity
bytes32 salt = keccak256(abi.encode(owner, validator, saltNonce));
address predicted = Create2.computeAddress(salt, keccak256(initCode));
require(predicted == sender, "bad sender");
```

## <span class="translation-source-anchor" id="7-validation-logic-that-bundlers-reject"></span>7) バンドラーが拒否する検証ロジック
検証コードはローカルテストでは正しくても、実際のバンドラーでは使えないことがあります。バンドラーは検証を複数回実行するため、送信前にトレース付きの完全なバンドル検証を実施する必要があります。<sup>[[6]](#references)</sup>

こうした検証範囲のルールでは、次のパターンは危険です。<sup>[[6]](#references)</sup>

- `TIMESTAMP`、`NUMBER`、`BLOCKHASH`などのブロック依存オペコード
- 許可されたアカウント／エンティティの範囲外へのストレージアクセス、またはストレージに対する無制限の反復処理
- 許可された検証範囲外の可変状態に依存する外部呼び出しやオラクルの読み取り

悪い例：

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

検証は決定的で、処理範囲が限定された事前チェック関数として扱ってください。共有状態や外部参照が必要な場合は、ステーク対象エンティティのルールに従い、単体テストだけでなく、同じ複数パスのバンドラーシミュレーション経路をテストしてください。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="8-erc-7702-initialization-frontrun"></span>8) ERC-7702の初期化フロントランニング
ERC-7702ではEOAにスマートアカウントコードへの永続的な委任が設定されますが、その委任によって初期化がアトミックに実行されるわけではありません。初期化が外部から呼び出し可能な場合、監視者がフロントランして自分自身を所有者に設定できてしまいます。<sup>[[7]](#references)</sup>

緩和策：初期化用calldataがEOAによって承認されていることを必須とし、初期化は一度しか許可しないでください。ERC-4337のEIP-7702フローでは、呼び出し元を `EntryPoint.senderCreator()` にも制限してください。<sup>[[5]](#references)[[7]](#references)</sup>

```solidity
function initialize(address newOwner, bytes calldata initSig) external {
    require(owner == address(0), "already inited");
    // Verify the EOA's signature over the complete initialization calldata.
    require(_isAuthorizedByEOA(newOwner, initSig), "bad init auth");
    owner = newOwner;
}
```

## <span class="translation-source-anchor" id="quick-pre-merge-checks"></span>マージ前の簡易チェック
- 署名の検証には `EntryPoint` の `userOpHash` を使用してください（ガス関連フィールドが紐付けられます）。
- 適切に、特権関数の呼び出し元を `EntryPoint` および／または `address(this)` に制限してください。
- `validateUserOp` はステートレスかつ決定的に保ち、バンドラーのシミュレーションルールに適合させてください。
- ERC-1271ではEIP-712のドメイン分離を徹底し、成功時には `0x1626ba7e` を返してください。
- `postOp` は最小限かつ処理範囲を限定し、リバートしないようにしてください。手数料は検証中に保護してください。
- 最初の `initCode` 経路は個別にテストしてください。デプロイの決定性、ファクトリーの冪等な動作、初期化が一度限りであることを確認します。
- リリース前に、バンドラーの複数パス検証とトレース付きの完全なバンドルチェックを実行してください。
- ERC-7702では初期化をEOAの承認に紐付け、一度だけ許可してください。ERC-4337のフローでは、呼び出し元を `EntryPoint.senderCreator()` に制限してください。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ERC1271のリプレイ攻撃 - 15以上のチームに影響（curiousapple）](https://paragraph.com/@curiousapple/fwlBuaAuGsWwLRPTLKxB)
- [2] [ERC-4337スマートアカウントにおける6つの間違い（Trail of Bits）](https://blog.trailofbits.com/2026/03/11/six-mistakes-in-erc-4337-smart-accounts/)
- [3] [ERC-1271：コントラクト向け標準署名検証方式](https://eips.ethereum.org/EIPS/eip-1271)
- [4] [EIP-712：型付き構造化データのハッシュ化と署名](https://eips.ethereum.org/EIPS/eip-712)
- [5] [ERC-4337：代替メンプールを使用したアカウント抽象化](https://eips.ethereum.org/EIPS/eip-4337)
- [6] [ERC-7562：アカウント抽象化の検証スコープ規則](https://eips.ethereum.org/EIPS/eip-7562)
- [7] [EIP-7702：EOAへのコード設定](https://eips.ethereum.org/EIPS/eip-7702)

{{#include ../../banners/hacktricks-training.md}}
