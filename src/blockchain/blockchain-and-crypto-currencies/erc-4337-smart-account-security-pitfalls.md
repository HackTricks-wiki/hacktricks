# <span class="translation-source-anchor" id="erc-4337-smart-account-security-pitfalls"></span>ERC-4337 Akıllı Hesap Güvenliğinde Tuzaklar

{{#include ../../banners/hacktricks-training.md}}

ERC-4337 hesap soyutlaması, cüzdanları programlanabilir sistemlere dönüştürür. Temel akış, tüm paket boyunca **önce doğrula, sonra yürüt** şeklindedir: `EntryPoint`, herhangi birini yürütmeden önce her `UserOperation` işlemini doğrular.<sup>[[5]](#references)</sup> Bu sıralama, doğrulamanın gevşek, durum bilgisi taşıyan veya bundler simülasyon kurallarıyla tutarsız olduğu durumlarda beklenmedik saldırı yüzeyleri oluşturur.

## <span class="translation-source-anchor" id="1-direct-call-bypass-of-privileged-functions"></span>1) Ayrıcalıklı işlevlerin doğrudan çağrıyla aşılması
Harici olarak çağrılabilen ve `EntryPoint` (veya denetlenmiş bir yürütücü modülü) ile sınırlandırılmamış herhangi bir `execute` (ya da fon taşıma) işlevi, hesabı boşaltmak için doğrudan çağrılabilir.<sup>[[2]](#references)</sup>

```solidity
function execute(address target, uint256 value, bytes calldata data) external {
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

Güvenli yaklaşım: `EntryPoint` ile sınırlandırın ve yönetim/kendi kendini yönetme akışlarında (modül yükleme, doğrulayıcı değişiklikleri, yükseltmeler) `msg.sender == address(this)` kullanın.<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
address public immutable entryPoint;

function execute(address target, uint256 value, bytes calldata data) external {
    require(msg.sender == entryPoint, "not entryPoint");
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

## <span class="translation-source-anchor" id="2-unsigned-or-unchecked-gas-fields---fee-drain"></span>2) İmzalanmamış veya denetlenmemiş gas alanları -> ücretlerin boşaltılması
İmza doğrulaması yalnızca niyeti (`callData`) kapsıyor, gas ile ilgili alanları kapsamıyorsa bir bundler veya önden işlem yapan kişi ücretleri artırıp ETH'yi boşaltabilir. İmzalı yük en azından şunları bağlamalıdır:<sup>[[2]](#references)</sup>

- `preVerificationGas`
- `verificationGasLimit`
- `callGasLimit`
- `maxFeePerGas`
- `maxPriorityFeePerGas`

Savunmacı yaklaşım: `EntryPoint` tarafından sağlanan `userOpHash` değerini (gas alanlarını içerir) kullanın ve/veya her alanı kesin biçimde sınırlandırın.<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(_isApprovedCall(userOpHash, op.signature), "bad sig");
    return 0;
}
```

## <span class="translation-source-anchor" id="3-stateful-validation-clobbering-bundle-semantics"></span>3) Durum bilgisi taşıyan doğrulama verisinin ezilmesi (paket semantiği)
Tüm doğrulamalar herhangi bir yürütme başlamadan önce yapıldığından, doğrulama sonuçlarını sözleşme durumunda saklamak güvenli değildir. Aynı paketteki başka bir işlem bu verinin üzerine yazabilir ve yürütmenin saldırganın etkilediği durumu kullanmasına yol açabilir.<sup>[[2]](#references)</sup>

`validateUserOp` içinde depolamaya yazmaktan kaçının. Kaçınılmazsa, geçici verileri `userOpHash` ile anahtarlayın ve kullanımdan sonra belirlenimci biçimde silin (durumsuz doğrulamayı tercih edin).<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-erc-1271-replay-across-accountschains-missing-domain-separation"></span>4) ERC-1271 imzalarının hesaplar/zincirler arasında yeniden oynatılması (alan ayrımının eksikliği)
`isValidSignature(bytes32 hash, bytes sig)`, imzaları **bu sözleşmeye** ve **bu zincire** bağlamalıdır. Ham bir hash üzerinden kurtarma yapmak, imzaların hesaplar veya zincirler arasında yeniden oynatılmasına olanak tanır.<sup>[[1]](#references)[[4]](#references)</sup>

EIP-712 türlendirilmiş veriyi kullanın (alan adı `verifyingContract` ve `chainId` içerir) ve başarılı olduğunda tam ERC-1271 sihirli değeri olan `0x1626ba7e` değerini döndürün.<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="5-reverts-do-not-refund-after-validation"></span>5) Geri alma, doğrulama sonrasında ücretleri iade etmez
`validateUserOp` başarılı olduğunda, yürütme daha sonra geri alınsa bile ücretler tahakkuk eder. Saldırganlar başarısız olacak işlemleri tekrar tekrar gönderebilir ve yine de hesaptan ücret tahsil edebilir.<sup>[[2]](#references)</sup>

Paymaster'lar için, `validateUserOp` içinde ortak bir havuzdan ödeme yapmak ve kullanıcılardan `postOp` içinde ücret almak kırılgandır; çünkü `postOp`, ödemeyi geri almadan geri alınabilir. Doğrulama sırasında fonları güvenceye alın (kullanıcı başına emanet/depozito), `postOp` işlevini asgari düzeyde ve geri alınmayacak şekilde tutun; en kötü durumdaki geri ödeme yolu için `paymasterPostOpGasLimit` bütçesi ayırın.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="6-counterfactual-deployment--factory-assumptions"></span>6) Karşıolgusal dağıtım / factory varsayımları
İlk `UserOperation` çoğunlukla `initCode` taşır; bu kod, doğrulama sırasında hesabın bir **factory** aracılığıyla dağıtılmasına neden olur. Bu yol, yalnızca ilk kullanımda çalıştığı için kolayca yetersiz denetlenebilir.<sup>[[5]](#references)</sup>

Yaygın hatalar şunlardır:<sup>[[5]](#references)</sup>

- Factory/başlatıcı, `msg.sender == entryPoint` koşuluna güvenir; ancak ERC-4337 dağıtım yolu `initCode` öğesini doğrudan `EntryPoint` üzerinden çağır**maz** .
- Tuz, sahip, doğrulayıcı veya modül yapılandırması imzalı niyete bütünüyle bağlanmadığından, önden işlem yapan biri ilk dağıtımda yarışa girip karşıolgusal adresi saldırganın denetimindeki ayarlarla kullanılamaz hâle getirebilir.
- Fabrika idempotent değildir; bu nedenle ilk kullanım akışının tekrarlanması, önceden oluşturulmuş adresi döndürmek yerine cüzdanı çalışamaz hâle getirir.

Güvenli yaklaşım: imzalı dağıtım parametrelerinden beklenen göndericiyi yeniden hesaplayın, dağıtımı deterministik hâle getirin (genellikle `CREATE2`) ve başlatmanın yalnızca bir kez yapılmasını sağlayın.<sup>[[5]](#references)</sup>

```solidity
bytes32 salt = keccak256(abi.encode(owner, validator, saltNonce));
address predicted = Create2.computeAddress(salt, keccak256(initCode));
require(predicted == sender, "bad sender");
```

## <span class="translation-source-anchor" id="7-validation-logic-that-bundlers-reject"></span>7) Doğrulama mantığının bundler'lar tarafından reddedilmesi
Doğrulama kodu yerel testlerde doğru çalışsa bile gerçek bundler'larda kullanılamaz olabilir. Bundler'lar doğrulamayı birden fazla kez çalıştırır ve gönderimden önce izlemeli, tam paket doğrulaması yapmalıdır.<sup>[[6]](#references)</sup>

Bu doğrulama kapsamı kuralları uyarınca aşağıdaki örüntüler tehlikelidir:<sup>[[6]](#references)</sup>

- Bloka bağlı opcode'lar: `TIMESTAMP`, `NUMBER` veya `BLOCKHASH`
- İzin verilen hesap/varlık kapsamı dışındaki depolama erişimi veya depolama üzerinde sınırlandırılmamış yineleme
- İzin verilen doğrulama kapsamı dışındaki değiştirilebilir duruma bağlı harici çağrılar veya oracle okumaları

Kötü örnek:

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

Doğrulamayı deterministik ve sınırlandırılmış bir ön kontrol işlevi olarak ele alın. Paylaşılan durum veya harici sorgular gerekliyse, paylaştırılmış varlık kurallarına uyun ve yalnızca birim testlerini değil, bundler'ın aynı çok geçişli simülasyon yolunu da test edin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="8-erc-7702-initialization-frontrun"></span>8) ERC-7702 başlatma işleminin önden çalıştırılması
ERC-7702, bir EOA'ya akıllı hesap koduna kalıcı bir delegasyon verir; bu delegasyon başlatmayı atomik olarak çalıştırmaz. Başlatma harici çağrılara açıksa, işlemleri izleyen biri başlatma işlemini önden çalıştırıp kendisini sahip olarak ayarlayabilir.<sup>[[7]](#references)</sup>

Önlem: başlatma çağrı verisinin EOA tarafından yetkilendirilmesini zorunlu kılın ve başlatmaya yalnızca bir kez izin verin. ERC-4337 EIP-7702 akışında çağıranı ayrıca `EntryPoint.senderCreator()` ile kısıtlayın.<sup>[[5]](#references)[[7]](#references)</sup>

```solidity
function initialize(address newOwner, bytes calldata initSig) external {
    require(owner == address(0), "already inited");
    // Verify the EOA's signature over the complete initialization calldata.
    require(_isAuthorizedByEOA(newOwner, initSig), "bad init auth");
    owner = newOwner;
}
```

## <span class="translation-source-anchor" id="quick-pre-merge-checks"></span>Birleştirme öncesi hızlı kontroller
- İmzaları `EntryPoint`'in `userOpHash` değeriyle doğrulayın (gaz alanlarını bağlar).
- Ayrıcalıklı işlevleri uygun şekilde yalnızca `EntryPoint` ve/veya `address(this)` için kullanılabilir hâle getirin.
- `validateUserOp` işlevini durumsuz, deterministik ve bundler simülasyon kurallarıyla uyumlu tutun.
- ERC-1271 için EIP-712 etki alanı ayrımını zorunlu kılın ve başarı durumunda `0x1626ba7e` döndürün.
- `postOp` işlevini asgari düzeyde, sınırlandırılmış ve geri döndürme yapmayacak şekilde tutun; ücretleri doğrulama sırasında güvenceye alın.
- İlk `initCode` yolunu ayrı olarak test edin: deterministik dağıtım, idempotent fabrika davranışı ve yalnızca bir kez başlatma.
- Ürünü yayımlamadan önce bundler'ın çok geçişli doğrulamasını ve izlemeli tam paket kontrolünü çalıştırın.
- ERC-7702 için başlatmayı EOA yetkilendirmesine bağlayın ve yalnızca bir kez yapılmasına izin verin; ERC-4337 akışlarında çağıranı `EntryPoint.senderCreator()` ile kısıtlayın.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [ERC1271 Tekrar Saldırısı - 15'ten Fazla Ekip Etkilendi (curiousapple)](https://paragraph.com/@curiousapple/fwlBuaAuGsWwLRPTLKxB)
- [2] [ERC-4337 akıllı hesaplarında altı hata (Trail of Bits)](https://blog.trailofbits.com/2026/03/11/six-mistakes-in-erc-4337-smart-accounts/)
- [3] [ERC-1271: Sözleşmeler için Standart İmza Doğrulama Yöntemi](https://eips.ethereum.org/EIPS/eip-1271)
- [4] [EIP-712: Türlenmiş yapılandırılmış verilerin karma değerini oluşturma ve imzalama](https://eips.ethereum.org/EIPS/eip-712)
- [5] [ERC-4337: Alternatif Mempool Kullanarak Hesap Soyutlama](https://eips.ethereum.org/EIPS/eip-4337)
- [6] [ERC-7562: Hesap Soyutlama Doğrulama Kapsamı Kuralları](https://eips.ethereum.org/EIPS/eip-7562)
- [7] [EIP-7702: EOA'lar için Kod Belirleme](https://eips.ethereum.org/EIPS/eip-7702)

{{#include ../../banners/hacktricks-training.md}}
