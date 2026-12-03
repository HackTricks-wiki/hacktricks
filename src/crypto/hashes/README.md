# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>해시, MAC 및 KDF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>일반적인 CTF 패턴

- “서명”이 실제로는 `hash(secret || message)`인 경우 → 길이 확장 공격.
- 솔트를 사용하지 않은 비밀번호 해시 → 더 빠른 반복 크래킹 및 사전 계산된 조회 공격.
- 해시와 MAC을 혼동함 (해시 != 인증).

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>선택한 입력에 대한 MD5 해시 검색

이 Python 예제는 서로 다른 두 가지 출력 패턴을 검색합니다. 지정한 접미사가 붙은 MD5와 `0e`로 시작하고 뒤에 숫자만 오는 MD5 값입니다. 두 번째 패턴은 애플리케이션이 숫자 문자열을 느슨하게 비교할 때 관련이 있습니다. PHP에 특화된 동작과 버전별 주의 사항은 [PHP의 느슨한 비교](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling)를 참조하세요.

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>MD5 해시 접미사 무차별 대입

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>느슨한 비교를 위한 MD5 0e 해시 생성

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>해시 길이 확장 공격

### <span class="translation-source-anchor" id="technique"></span>기법

서버가 다음과 같은 “서명”을 계산하는 경우 길이 확장 공격이 가능할 수 있습니다.

`sig = HASH(secret || message)`

그리고 MD5, SHA-1 또는 SHA-256과 같은 Merkle–Damgård 해시를 사용하는 경우입니다.

다음 정보를 알고 있다면:

- `message`
- `sig`
- 해시 함수
- (또는 무차별 대입으로) `len(secret)`

그러면 다음에 대한 유효한 서명을 계산할 수 있습니다.

`message || padding || appended_data`

비밀을 알지 못해도 가능합니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>중요한 제한 사항: HMAC은 영향을 받지 않습니다

길이 확장 공격은 `HASH(secret || message)`와 같은 취약한 접두사 구성에 적용됩니다. 별도의 내부 및 외부 해시 계산에 키를 결합하는 HMAC 구성(예: HMAC-SHA256)은 노출되지 않습니다.<sup>[[1]](#references)[[2]](#references)</sup>

웹 API에서 이러한 서명을 찾고 테스트하는 방법은 [요청 및 매개변수 서명](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures)을 참조하세요.

### <span class="translation-source-anchor" id="tools"></span>도구

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/), HashPump 길이 확장 도구용 Python 바인딩<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>좋은 설명

[해시 길이 확장 공격에 대해 알아야 할 모든 것](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>모호한 튜플 해싱과 MAC

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>경계 혼동 공격

증분 해시 API는 호출 경계를 인증하지 않습니다. `update(A); update(B)`는 `update(A + B)`와 동일한 바이트 문자열을 해시합니다. 따라서 원시 연결 데이터를 해시하거나 MAC을 적용해도 튜플은 인증되지 않습니다. 인접한 필드의 길이가 가변적이면 공격자는 기본 해시에서 충돌을 찾지 않고도 바이트를 다른 튜플로 재분할할 수 있습니다:<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

검증자는 다이제스트가 필드의 의미를 묶는다고 믿지만, 공격자가 제어하는 입력이 경계를 다르게 지정하는 다른 파서나 프로토콜 단계에 도달할 수 있다면 악용될 수 있습니다. 커밋먼트에 다른 개구가 생길 수 있고, Fiat–Shamir 트랜스크립트가 다른 명제로 해석될 수 있습니다. HMAC은 [해시 길이 확장](#hash-length-extension-attack)을 방지하지만, `HMAC(K, A || B)`도 두 튜플이 같은 메시지 바이트를 생성하므로 여전히 튜플 인코딩 모호성이 있습니다.<sup>[[8]](#references)[[9]](#references)</sup>

이 감사 워크플로를 사용해 모호한 튜플 인코딩이 보안 경계를 넘는지 테스트하세요.<sup>[[8]](#references)[[9]](#references)</sup>

1. `HASH(A || B)`, `HMAC(K, A || B)`, 그리고 두 개 이상의 필드에 대한 연속된 `update()`/`Write()` 호출을 찾습니다.
2. 공격자가 제어하거나 길이가 가변적인 필드를 모두 표시합니다. 전체 연결 결과는 그대로 유지하면서 각 경계를 넘어 바이트를 이동해 봅니다. 빈 필드도 포함합니다.
3. 구분자 방식에서 입력에 포함될 수 있는 구분자 바이트, 이스케이프 처리의 불일치, 일부 필드만 길이를 인코딩하는 설계를 확인합니다.
4. 인증된 바이트를 각 소비자가 어떻게 파싱하는지 추적합니다. 대체 분할이 보안 결정, 증명 명제, 레코드, 트랜잭션 또는 커밋먼트 개구를 바꾸는 경우에만 유의미한 후보입니다. 고정 너비 필드나 정규적이고 단사인 직렬화는 이 특정 공격을 방지합니다.
5. 동일한 인코딩된 다이제스트가 다른 프로토콜 버전, 메시지 유형, 라운드 또는 애플리케이션에서도 허용되는지 확인합니다. 호출자가 이들을 분리하도록 기대하지 말고 이러한 컨텍스트를 명시적으로 바인딩하세요.

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash 및 SequenceMAC

SequenceHash는 바이트 문자열 시퀀스를 위한 해시 알고리즘에 구애받지 않는 구성입니다. 각 `add()` 연산은 원자적입니다. 값을 추가하고 고정된 16바이트 리틀엔디언 길이 접미사를 내부 해시에 덧붙입니다. 빈 값도 서로 구별되는 객체로 유지됩니다. 외부 해시는 길이 확장 가능한 내부 상태가 노출되지 않도록 하며, 선택적 커스터마이즈 문자열은 도메인 분리를 제공합니다. `add()`를 내부 해시 API의 일반 쓰기 작업으로 대체하지 마세요.<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

애플리케이션, 프로토콜 버전, 메시지 유형 및 라운드를 구분하기에 충분한 정보를 포함해 커스터마이저를 프로토콜 정의의 일부로 선택하세요. SequenceHash를 사용하더라도 모든 참여자가 필드 순서, 바이트 인코딩 및 정규 직렬화에 동의해야 하며, 누락된 필드를 보호할 수는 없습니다. 포트 구현은 C2SP 중간 및 최종 테스트 벡터와 대조해 검사해야 합니다.<sup>[[8]](#references)[[11]](#references)</sup>

인증의 경우 SequenceMAC은 동일한 원자적 인코딩 및 사용자 지정 인터페이스를 제공합니다. 최소 32바이트의 키가 필요합니다. HMAC 키 전처리와 달리, SequenceMAC의 헤더에는 정확한 키 길이가 반영됩니다. 따라서 긴 원시 키는 그 키의 사전 해시값과 동일하지 않으며, 0바이트를 덧붙이면 키가 달라집니다. 서로 다른 구성 요소가 키를 다른 표현이나 길이 메타데이터로 받아들일 때 이 차이가 중요합니다.<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

Python API와 이에 상응하는 Go 및 Rust 구현을 참고 자료로 이용할 수 있지만, 프로토콜 구현은 이 요약을 바탕으로 인코딩을 재현하는 대신 최신 C2SP 사양을 따라야 합니다.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>비밀번호 해싱 및 크래킹

### <span class="translation-source-anchor" id="first-questions4"></span>먼저 확인할 사항<sup>[[4]](#references)</sup>

- **솔트가 적용**되어 있나요? (`salt$hash` 형식인지 확인)
- **빠른 해시** (MD5/SHA1/SHA256)인가요, 아니면 **느린 KDF** (bcrypt/scrypt/argon2/PBKDF2)인가요?
- **형식에 대한 단서** (hashcat 모드 / John 형식)가 있나요?

### <span class="translation-source-anchor" id="practical-workflow56"></span>실전 작업 흐름<sup>[[5]](#references)[[6]](#references)</sup>

1. 해시 식별:
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. 솔트가 없고 흔한 해시라면 온라인 DB와 암호화 작업 흐름 섹션의 식별 도구를 사용해 보세요.
3. 그 외에는 크래킹:
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>공략할 수 있는 흔한 실수

- 여러 사용자가 같은 비밀번호를 재사용함 → 하나를 크래킹한 뒤 다른 계정으로 이동.
- 해시가 잘렸거나 사용자 지정 변환이 적용됨 → 정규화한 뒤 다시 시도.
- KDF 매개변수가 취약함(예: PBKDF2 반복 횟수가 적음) → 여전히 크래킹 가능.

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>비밀값을 덧붙이는 bcrypt 선택 입력 오라클

`bcrypt(user_input || secret)`을 반환하는 호출 가능한 도우미 함수는 bcrypt 구현이 72 **바이트** 이후의 입력을 조용히 잘라내는 경우, 덧붙인 비밀값에 대한 정보를 노출할 수 있습니다. UTF-8 인코딩 전에 문자 수를 제한해도 이 바이트 제한이 적용되는 것은 아닙니다. 멀티바이트 문자가 bcrypt 입력을 채우면 비밀값의 짧은 접두부만 들어갈 여지가 남을 수 있습니다. 그런 다음 선택한 입력과 반환된 해시를 이용해 후보 접미 바이트를 오프라인으로 검증할 수 있습니다. 이를 위해서는 도우미 함수의 입력을 제어할 수 있어야 하고, 정확한 변환 및 인코딩 방식과 실제로 입력을 잘라내는 구현을 알아야 합니다. 호출 가능한 도우미 함수나 bcrypt 해시만으로는 이러한 공격 경로가 성립한다고 볼 수 없습니다. [pyca/bcrypt 문서](https://github.com/pyca/bcrypt#maximum-password-length)에 따르면 현재 `hashpw`는 72바이트가 넘는 입력에 오류를 발생시키지만, 이전 버전은 입력을 조용히 잘라냈습니다. 다른 래퍼는 긴 입력을 사전 해시하거나 거부할 수 있으므로, 입력이 잘릴 것이라고 가정하지 말고 설치된 구현을 확인하세요.

복구한 비밀을 다른 계정에 사용하려면 노출된 해시가 **동일한** 비밀과 변환으로 생성되었다는 증거와 별도의 자격 증명 또는 로그인 경로도 필요합니다. 루트 권한으로 실행되는 해싱 도우미는 권한이 낮은 사용자가 유효 정책에 따라 이를 호출할 수 있는 경우에만 오라클로 검토해야 합니다. 수동적인 호스트 열거에서는 이를 호출하거나 선택한 암호를 제출할 필요가 없습니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [SkullSecurity - 해시 길이 확장 공격에 대해 알아야 할 모든 것](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - 키 해시 메시지 인증 코드](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP 암호 저장 치트 시트](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat 예제 해시](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [John the Ripper 명령줄 옵션](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy` HashPump용 Python 바인딩](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - SequenceHash 및 SequenceMAC 사양](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash: 모두를 위한 멀티 해싱](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - SequenceHash Python 구현](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - SequenceHash 테스트 벡터](https://github.com/C2SP/CCTV/tree/main/sequencehash)
