# <span class="translation-source-anchor" id="erc-4337-smart-account-security-pitfalls"></span>ERC-4337 스마트 계정 보안의 함정

{{#include ../../banners/hacktricks-training.md}}

ERC-4337 계정 추상화는 지갑을 프로그래밍 가능한 시스템으로 바꿉니다. 핵심 흐름은 번들 전체에 걸친 **검증 후 실행**입니다. `EntryPoint`는 어떤 작업이든 실행하기 전에 모든 `UserOperation`을 검증합니다.<sup>[[5]](#references)</sup> 이 순서에서는 검증이 관대하거나 상태를 변경하거나 번들러 시뮬레이션 규칙과 일치하지 않을 때 예상하기 어려운 공격 표면이 생깁니다. 상태를 변경하거나 번들러 시뮬레이션 규칙과 일치하지 않는 경우입니다.

## <span class="translation-source-anchor" id="1-direct-call-bypass-of-privileged-functions"></span>1) 특권 함수에 대한 직접 호출 우회
외부에서 호출 가능한 `execute` 함수(또는 자금을 이동하는 함수)가 `EntryPoint`(또는 검증된 실행 모듈)로 호출을 제한하지 않으면, 직접 호출해 계정의 자금을 빼낼 수 있습니다.<sup>[[2]](#references)</sup>

```solidity
function execute(address target, uint256 value, bytes calldata data) external {
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

안전한 패턴: `EntryPoint`로 호출을 제한하고, 관리자 또는 자체 관리 작업(모듈 설치, 검증자 변경, 업그레이드)에는 `msg.sender == address(this)`를 사용합니다.<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
address public immutable entryPoint;

function execute(address target, uint256 value, bytes calldata data) external {
    require(msg.sender == entryPoint, "not entryPoint");
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

## <span class="translation-source-anchor" id="2-unsigned-or-unchecked-gas-fields---fee-drain"></span>2) 서명되지 않았거나 검증되지 않은 가스 필드 -> 수수료 탈취
서명 검증이 의도(`callData`)만 포함하고 가스 관련 필드는 포함하지 않으면, 번들러나 선행 거래자가 수수료를 부풀려 ETH를 빼낼 수 있습니다. 서명된 페이로드에는 최소한 다음 항목이 포함되어야 합니다:<sup>[[2]](#references)</sup>

- `preVerificationGas`
- `verificationGasLimit`
- `callGasLimit`
- `maxFeePerGas`
- `maxPriorityFeePerGas`

방어 패턴: `EntryPoint`가 제공하는 `userOpHash`(가스 필드 포함)를 사용하고, 각 필드에 엄격한 상한을 설정합니다.<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(_isApprovedCall(userOpHash, op.signature), "bad sig");
    return 0;
}
```

## <span class="translation-source-anchor" id="3-stateful-validation-clobbering-bundle-semantics"></span>3) 상태를 이용한 검증 결과 덮어쓰기(번들 의미론)
모든 검증이 실행보다 먼저 수행되므로 검증 결과를 컨트랙트 상태에 저장하는 것은 안전하지 않습니다. 같은 번들의 다른 작업이 이 값을 덮어써서, 실행 시 공격자가 조작한 상태를 사용하게 만들 수 있습니다.<sup>[[2]](#references)</sup>

`validateUserOp`에서 스토리지에 기록하지 마세요. 불가피하다면 임시 데이터의 키로 `userOpHash`를 사용하고, 사용 후 결정적으로 삭제하세요(상태 비저장 검증을 권장합니다).<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-erc-1271-replay-across-accountschains-missing-domain-separation"></span>4) 계정/체인 간 ERC-1271 재생 공격(도메인 분리 누락)
`isValidSignature(bytes32 hash, bytes sig)`는 서명을 **이 컨트랙트**와 **이 체인**에 바인딩해야 합니다. 원시 해시로 서명을 복구하면 계정이나 체인 간에 서명을 재사용할 수 있습니다.<sup>[[1]](#references)[[4]](#references)</sup>

EIP-712 형식의 타입 데이터를 사용하고(도메인에 `verifyingContract`와 `chainId` 포함), 성공 시 정확한 ERC-1271 매직 값 `0x1626ba7e`를 반환하세요.<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="5-reverts-do-not-refund-after-validation"></span>5) 검증 후에는 되돌려도 환불되지 않음
`validateUserOp`가 성공하면 이후 실행이 되돌려지더라도 수수료 지불은 확정됩니다. 공격자는 실패할 작업을 반복해서 제출하고도 계정에서 수수료를 징수할 수 있습니다.<sup>[[2]](#references)</sup>

페이마스터의 경우 `validateUserOp`에서 공유 풀의 자금을 지급하고 `postOp`에서 사용자에게 청구하는 방식은 취약합니다. `postOp`가 되돌려져도 지급이 취소되지 않기 때문입니다. 검증 중 자금을 확보하고(사용자별 에스크로/예치금), `postOp`는 최소한의 작업만 수행하며 되돌려지지 않도록 하고, 최악의 경우 환급 경로에 대비해 `paymasterPostOpGasLimit`을 책정하세요.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="6-counterfactual-deployment--factory-assumptions"></span>6) 반사실적 배포/팩토리 가정
첫 번째 `UserOperation`에는 계정을 검증 중 **팩토리**를 통해 배포하는 `initCode`가 포함되는 경우가 많습니다. 이 경로는 처음 사용할 때만 실행되므로 충분히 감사되지 않기 쉽습니다.<sup>[[5]](#references)</sup>

흔한 실패 사례:<sup>[[5]](#references)</sup>

- 팩토리/초기화 함수가 `msg.sender == entryPoint`를 신뢰하지만, ERC-4337 배포 경로에서는 `initCode`를 `EntryPoint`가 직접 호출하지 **않습니다** .
- 솔트, 소유자, 검증자 또는 모듈 구성이 서명된 의도에 완전히 묶여 있지 않으면, 선점자가 첫 배포와 경쟁해 공격자가 제어하는 설정으로 반사실적 주소를 선점할 수 있습니다.
- 팩토리가 멱등적이지 않으면 첫 사용 흐름을 반복할 때 이미 생성된 주소를 반환하는 대신 지갑이 작동 불능 상태가 됩니다.

안전한 패턴: 서명된 배포 매개변수로 예상 발신자를 다시 계산하고, 배포를 결정론적으로 수행하며(일반적으로 `CREATE2`), 초기화는 한 번만 가능하게 하세요.<sup>[[5]](#references)</sup>

```solidity
bytes32 salt = keccak256(abi.encode(owner, validator, saltNonce));
address predicted = Create2.computeAddress(salt, keccak256(initCode));
require(predicted == sender, "bad sender");
```

## <span class="translation-source-anchor" id="7-validation-logic-that-bundlers-reject"></span>7) 번들러가 거부하는 검증 로직
검증 코드는 로컬 테스트에서 올바르게 작동하더라도 실제 번들러에서는 사용할 수 없을 수 있습니다. 번들러는 검증을 여러 번 실행하며 제출 전에 추적을 포함한 전체 번들 검증을 수행해야 합니다.<sup>[[6]](#references)</sup>

이러한 검증 범위 규칙에 따르면 다음 패턴은 위험합니다:<sup>[[6]](#references)</sup>

- `TIMESTAMP`, `NUMBER` 또는 `BLOCKHASH`와 같이 블록에 종속된 옵코드
- 허용된 계정/엔터티 범위를 벗어난 스토리지 접근 또는 스토리지에 대한 무제한 반복 작업
- 허용된 검증 범위 밖의 변경 가능한 상태에 종속된 외부 호출 또는 오라클 조회

잘못된 예시:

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

검증을 결정론적이고 범위가 제한된 사전 검사 함수로 취급하세요. 공유 상태나 외부 조회가 필요하다면 스테이킹된 엔터티 규칙을 따르고, 단위 테스트만이 아니라 동일한 다중 패스 번들러 시뮬레이션 경로를 테스트하세요.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="8-erc-7702-initialization-frontrun"></span>8) ERC-7702 초기화 선점 공격
ERC-7702는 EOA에 스마트 계정 코드로의 영구 위임을 부여하지만, 위임 과정에서 초기화가 원자적으로 실행되지는 않습니다. 초기화를 외부에서 호출할 수 있다면, 이를 관찰한 공격자가 먼저 실행해 자신을 소유자로 설정할 수 있습니다.<sup>[[7]](#references)</sup>

완화 방법: 초기화 호출 데이터가 EOA의 승인을 받도록 하고 초기화는 한 번만 허용하세요. ERC-4337 EIP-7702 흐름에서는 호출자를 `EntryPoint.senderCreator()`로 제한하세요.<sup>[[5]](#references)[[7]](#references)</sup>

```solidity
function initialize(address newOwner, bytes calldata initSig) external {
    require(owner == address(0), "already inited");
    // Verify the EOA's signature over the complete initialization calldata.
    require(_isAuthorizedByEOA(newOwner, initSig), "bad init auth");
    owner = newOwner;
}
```

## <span class="translation-source-anchor" id="quick-pre-merge-checks"></span>병합 전 빠른 점검
- 서명을 `EntryPoint`의 `userOpHash`로 검증하세요(가스 필드가 바인딩됩니다).
- 적절한 경우 권한이 있는 함수를 `EntryPoint` 및/또는 `address(this)`로 제한하세요.
- `validateUserOp`를 상태 비의존적이고 결정론적으로 유지하며 번들러 시뮬레이션 규칙과 호환되게 하세요.
- ERC-1271에 EIP-712 도메인 분리를 적용하고 성공 시 `0x1626ba7e`를 반환하세요.
- `postOp`를 최소한으로, 실행 범위가 제한되도록, 되돌림이 발생하지 않도록 유지하고 검증 중 수수료를 안전하게 처리하세요.
- 첫 `initCode` 경로는 별도로 테스트하세요. 결정론적 배포, 멱등적인 팩토리 동작, 한 번만 가능한 초기화를 확인하세요.
- 배포 전에 번들러의 다중 패스 검증과 추적을 포함한 전체 번들 검사를 실행하세요.
- ERC-7702의 경우 초기화를 EOA 승인에 묶고 한 번만 허용하세요. ERC-4337 흐름에서는 호출자를 `EntryPoint.senderCreator()`로 제한하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [ERC1271 재전송 공격 - 영향받은 팀 15곳 이상 (curiousapple)](https://paragraph.com/@curiousapple/fwlBuaAuGsWwLRPTLKxB)
- [2] [ERC-4337 스마트 계정의 여섯 가지 실수(Trail of Bits)](https://blog.trailofbits.com/2026/03/11/six-mistakes-in-erc-4337-smart-accounts/)
- [3] [ERC-1271: 컨트랙트용 표준 서명 검증 방식](https://eips.ethereum.org/EIPS/eip-1271)
- [4] [EIP-712: 형식화된 구조화 데이터 해싱 및 서명](https://eips.ethereum.org/EIPS/eip-712)
- [5] [ERC-4337: 대체 멤풀을 사용한 계정 추상화](https://eips.ethereum.org/EIPS/eip-4337)
- [6] [ERC-7562: 계정 추상화 검증 범위 규칙](https://eips.ethereum.org/EIPS/eip-7562)
- [7] [EIP-7702: EOA에 코드 설정](https://eips.ethereum.org/EIPS/eip-7702)

{{#include ../../banners/hacktricks-training.md}}
