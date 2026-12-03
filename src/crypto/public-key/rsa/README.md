# <span class="translation-source-anchor" id="rsa-attacks"></span>RSA 공격

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="fast-triage"></span>빠른 분류

Collect:

- `n`, `e`, `c`(및 추가 암호문)
- 메시지 간의 관계(같은 평문인가? 모듈러스를 공유하는가? 구조화된 평문인가?)
- 유출된 정보(부분적인 `p/q`, `d`의 비트, `dp/dq`, 알려진 패딩)가 있는가?

그런 다음 다음을 시도하세요:

- 인수분해 확인(작은 수라면 Factordb / `sage: factor(n)`)
- 작은 지수 패턴(`e=3`, 브로드캐스트 공격)
- 공통 모듈러스 / 반복된 소수
- 거의 알려진 정보가 있을 때 격자 기법(Coppersmith/LLL)

## <span class="translation-source-anchor" id="common-rsa-attacks"></span>일반적인 RSA 공격

### <span class="translation-source-anchor" id="common-modulus"></span>공통 모듈러스

두 암호문 `c1, c2`가 서로 다른 지수 `e1, e2`(그리고 `gcd(e1,e2)=1`)를 사용해 **같은 메시지**를 **같은 모듈러스** `n` 아래에서 암호화한 경우, 확장 유클리드 알고리즘을 사용해 `m`을 복구할 수 있습니다:

`m = c1^a * c2^b mod n`이며, `a*e1 + b*e2 = 1`입니다.

예시 개요:

1. `(a, b) = xgcd(e1, e2)`를 계산하여 `a*e1 + b*e2 = 1`이 되도록 합니다.
2. `a < 0`이면 `c1^a`를 `inv(c1)^{-a} mod n`로 해석합니다(`b`도 마찬가지).
3. 곱한 뒤 `n`으로 나눈 나머지를 구합니다.

### <span class="translation-source-anchor" id="shared-primes-across-moduli"></span>모듈러스 간에 공유되는 소수

같은 챌린지에서 여러 RSA 모듈러스를 얻었다면, 소수를 공유하는지 확인하세요:

- `gcd(n1, n2) != 1`이면 키 생성에 치명적인 오류가 있다는 뜻입니다.

CTF에서는 “많은 키를 빠르게 생성했다” 또는 “난수 생성이 좋지 않았다”는 식으로 이런 문제가 자주 나타납니다.

### <span class="translation-source-anchor" id="sparse--short-sleeve-moduli"></span>희소하거나 짧은 소매 형태의 모듈러스

일부 결함이 있는 큰 정수 생성기는 구조를 공개 모듈러스에 직접 드러냅니다. 각 림에는 작은 무작위 하위 필드만 있고 나머지 비트는 `0`입니다. 실제로는 `n` 전체에 **일정한 간격으로 배치된 0 블록**이 나타나며, 흔히 32비트 또는 128비트 림 경계에 맞춰져 있습니다.<sup>[[1]](#references)</sup>

빠른 확인:

- `n`을 16진수로 덤프하고 일정한 간격으로 반복되는 0 구간이 있는지 살펴봅니다.
- `n`을 림(`2^32`, `2^64`, `2^128`) 단위로 다시 분할하고 각 림이 비정상적으로 작은지 확인합니다.
- 호스트 키 생성이 취약하다고 의심되면 **badkeys** 같은 도구를 사용해 공개 SSH/TLS 키를 점검합니다.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

이는 통계적 편향보다 더 심각합니다. 개인 키 인수 `p`와 `q`가 모두 짧은 소매라면 모듈러스는 **인수분해하기 쉬워질** 수 있습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="polynomial-factorization-of-structured-rsa-keys"></span>구조화된 RSA 키의 다항식 인수분해

의심되는 림 너비가 `w`일 때, 모듈러스를 밑 `B = 2^w`로 나타냅니다:

- `n = Σ_i n_i B^i`
- `f_n(x) = Σ_i n_i x^i`

함숫값 계산은 곱셈을 보존하므로 `f_a(B) * f_c(B) = (f_a * f_c)(B)`입니다. 인수의 림 계수도 성기게 분포한다면 다음과 같습니다:

- `n = p*q`
- `f_n(x) = f_p(x) * f_q(x)`

공격 개요:

1. 림 너비 `w`를 추정합니다.
2. 공개 모듈러스 `n`을 밑 `2^w`를 사용해 `f_n(x)`로 변환합니다.
3. `f_n(x)`을 정수 계수에서 인수분해합니다.
4. 후보 인수를 `B = 2^w`에 대입해 값을 계산합니다.
5. 어떤 후보들의 곱이 `n`이 되는지 검증합니다.

이는 **일반적인 RSA를 깨뜨리지 않습니다**. 소인수 자체의 림 계수가 매우 작고 고도로 구조화된 경우에만 작동합니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="shifted-limb-leakage"></span>시프트된 림 정보 유출

희소한 바이트가 항상 각 림의 하위 쪽에 정렬되어 있는 것은 아닙니다. 밑이 `2^w`인 직접 변환으로 큰 계수가 나오면, 해당 림 기저에서 `2^i p`와 `2^j q`가 희소해지도록 하는 시프트 `i,j`를 찾습니다. 공개 모듈러스로부터 곱 다항식을 계속 유도하고 인수분해한 뒤, 다시 결합하여 원래의 정수 인수를 구할 수 있습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-smell-byte-to-limb-rng-bug"></span>구현상 위험 신호: 바이트-림 RNG 버그

위험한 패턴은 **32비트 림**의 개수를 계산하고, 그만큼의 **바이트**만 할당한 뒤 이를 림 배열에 복사하는 것입니다:

```csharp
int numLimbs = bits / 32;
byte[] array = new byte[numLimbs];
rngProvider.GetNonZeroBytes(array);
Array.Copy(array, 0, bignumLimbs, 0, numLimbs);
bignumLimbs[numLimbs - 1] |= 0x80000000;
```

이렇게 하면 각 32비트 림에는 **8비트의 엔트로피**만 들어가고 마지막 림에는 강제 최상위 비트가 추가됩니다. 이렇게 생성된 RSA 소수는 공개 키만으로 식별하고 인수분해할 수 있는 경우가 많습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="related-dsa-failure-mode"></span>관련 DSA 실패 유형

동일하게 잘못된 큰 정수 루틴을 DSA 개인 지수 생성에 재사용하면 공개 키 `y = g^x`에서 `x`의 탐색 공간이 **극적으로 축소되고 구조화되어** 노출될 수 있습니다. 소인수의 패턴을 파악하면 **베이비 스텝-자이언트 스텝**과 같은 이산 로그 공격이 공개 매개변수에 실용적으로 적용될 수 있습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="håstad-broadcast--low-exponent"></span>하스타드 브로드캐스트 공격 / 작은 지수 공격

같은 평문을 작은 `e`(대개 `e=3`)를 사용해 여러 수신자에게 전송하고 적절한 패딩을 적용하지 않은 경우, CRT와 정수 제곱근을 이용해 `m`을 복구할 수 있습니다.

기술적 조건:

서로소인 모듈러스 `n_i` 아래에서 같은 메시지의 암호문이 `e`개 있다면:

- CRT를 사용해 곱 `N = Π n_i`에 대해 `M = m^e`를 복구합니다.
- `m^e < N`이면 `M`은 실제 정수 거듭제곱이며, `m = integer_root(M, e)`입니다.

### <span class="translation-source-anchor" id="wiener-attack-small-private-exponent"></span>위너 공격: 작은 개인 지수

`d`가 너무 작으면 연분수를 사용해 `e/n`에서 이를 복구할 수 있습니다.

### <span class="translation-source-anchor" id="textbook-rsa-pitfalls"></span>교과서 RSA의 함정

다음과 같은 경우:

- OAEP/PSS 없이 원시 모듈러 거듭제곱을 사용하는 경우
- 결정론적 암호화

대수적 공격과 오라클 악용의 가능성이 훨씬 커집니다.

### <span class="translation-source-anchor" id="tools"></span>도구

- RsaCtfTool: https://github.com/Ganapati/RsaCtfTool
- SageMath(CRT, 근, 연분수): https://www.sagemath.org/

## <span class="translation-source-anchor" id="related-message-patterns"></span>관련 메시지 패턴

같은 모듈러스에서 메시지들이 대수적으로 연관된 두 암호문(예: `m2 = a*m1 + b`)을 발견하면, 프랭클린-라이터 공격과 같은 "관련 메시지" 공격을 살펴보세요. 일반적으로 다음 조건이 필요합니다:

- 같은 모듈러스 `n`
- 같은 지수 `e`
- 평문 사이의 관계를 알고 있음

실제로는 `n`을 법으로 하는 다항식을 설정하고 최대공약수를 계산해 Sage로 푸는 경우가 많습니다.

## <span class="translation-source-anchor" id="lattices--coppersmith"></span>격자 / 코퍼스미스

부분적인 비트 정보, 구조화된 평문 또는 미지의 값을 작게 만드는 밀접한 관계가 있을 때 사용하세요.

부분적인 정보가 있을 때는 격자 기법(LLL/Coppersmith)이 자주 등장합니다.

- 부분적으로 알려진 평문(알 수 없는 뒷부분이 있는 구조화된 메시지)
- 부분적으로 알려진 `p`/`q`(상위 비트가 유출됨)
- 서로 관련된 값 사이의 작은 미지 차이

### <span class="translation-source-anchor" id="what-to-recognize"></span>파악해야 할 점

문제에서 흔히 볼 수 있는 단서:

- "p의 상위/하위 비트가 유출되었습니다"
- "플래그는 다음과 같이 삽입되어 있습니다: `m = bytes_to_long(b\"HTB{\" + unknown + b\"}\")`"
- "RSA를 사용했지만 작은 무작위 패딩을 적용했습니다"

### <span class="translation-source-anchor" id="tooling"></span>도구

실제로는 LLL에 Sage를 사용하고, 해당 인스턴스에 맞는 템플릿을 사용합니다.

시작하기 좋은 자료:

- Sage CTF 암호 템플릿: https://github.com/defund/coppersmith
- 개요 형식의 참고 자료: https://martinralbrecht.wordpress.com/2013/05/06/coppersmiths-method/

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Trail of Bits - 다항식을 사용해 "short-sleeve" RSA 키 인수분해하기](https://blog.trailofbits.com/2026/06/12/factoring-short-sleeve-rsa-keys-with-polynomials/)
- [2] [badkeys](https://badkeys.info/)
- [3] [badkeys 독립 실행형 도구](https://github.com/badkeys/badkeys)

{{#include ../../../banners/hacktricks-training.md}}

