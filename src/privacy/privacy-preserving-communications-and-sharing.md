# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>개인정보 보호형 통신 및 공유

{{#include ../banners/hacktricks-training.md}}

종단 간 암호화는 콘텐츠를 보호합니다. 하지만 계정, 전화번호, 연락처 그래프, IP 주소, 푸시 토큰, 알림 미리보기, 전송 시점, 파일 메타데이터 또는 수신자의 행동까지 자동으로 숨기지는 않습니다. 제거되는 메타데이터와 새로 추가되는 관찰자를 기준으로 도구를 선택하세요.

메신저별 메타데이터 유출과 관련해서는 [전달 확인 시점](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md)이 WhatsApp, Signal, Threema에서 클라이언트 활동 및 위치 추론을 다루는 반면, [WhatsApp 프리키 번들 고갈](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md)은 메시지 전달이 필요 없는 별도의 서버 측 재충전 오라클입니다.

## <span class="translation-source-anchor" id="compare-communication-models"></span>통신 모델 비교

| Tool/model | 유용한 특성 | 남아 있는 관찰자와 한계 |
|---|---|---|
| 시그널 | 성숙한 E2EE, 전화번호를 공유하지 않고도 사용자 이름으로 연락 시작 가능, 봉인 발신자 기능으로 서비스 메타데이터 감소 | 가입 시 전화번호 필요, 서비스·푸시 제공업체·연락처·엔드포인트에 일부 관찰 정보가 남음 |
| SimpleX | 전역 사용자 식별자 없음, 연락처별 큐, Tor 전송 선택 가능 | 릴레이의 전송 시점 및 전송 경로, 푸시 서비스, 초대, 엔드포인트에 정보가 남음. 생태계가 더 새롭고 작음 |
| Briar | 직접 동기화, 온라인에서는 Tor, 오프라인에서는 Bluetooth/Wi-Fi 사용, 중앙 메시지 저장소 없음 | 연락처와 엔드포인트, 로컬 무선 관찰자, Android 중심, 양쪽 기기가 모두 사용 가능해야 하거나 Mailbox를 사용해야 함 |
| OnionShare | 임시 onion 서비스로 파일 전송·수신, 채팅, 사이트 운영을 직접 제공하며 저장소 제공업체가 없음 | 발신자의 컴퓨터가 서비스 역할을 함. 링크를 가진 사람은 접근 사실을 알 수 있으며, 전송 시점과 엔드포인트 정보는 남음 |
| `age` 암호화 파일 | 전송 방식과 무관한 간단한 수신자 키 암호화 | 전송 과정에서 발신자·수신자·전송 시점·크기가 노출됨. 파일명·압축 파일 메타데이터와 엔드포인트도 남음 |
| 일반 이메일 + TLS | 서버 간 채널 암호화 | 두 메일 제공업체 모두 일반적으로 콘텐츠를 읽고 라우팅 및 계정 메타데이터를 보관할 수 있습니다. |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: 전화번호를 공개하지 않고 비공개로 연락하기

Signal 사용자 이름을 사용하면 새 연락처에 사용자의 전화번호를 공개하지 않고 채팅을 시작할 수 있지만, 등록하려면 여전히 전화번호가 필요합니다.<sup>[[1]](#references)</sup> 봉인 발신자는 메타데이터 보호를 보강하는 기능이지, 모든 IP/시간 상관관계 분석을 막아 주는 기능은 아닙니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>워크플로

1. 공식 앱 스토어 또는 프로젝트에서 Signal을 설치하고 먼저 OS를 업데이트하세요.
2. 법적으로 사용할 권리가 있는 번호로 등록하세요. 대여한 SMS 인증 서비스, 타인의 번호 또는 허위 신원으로 만든 서비스 계정을 사용하지 마세요.
3. **설정 → 개인정보 보호 → 전화번호**에서 위협 모델에 맞춰 전화번호를 볼 수 있는 사람과 전화번호로 계정을 찾을 수 있는 사람을 설정하세요.
4. 새 연락처가 나를 찾을 수 있도록 사용자 이름을 만드세요. 이미 인증된 채널을 통해 정확한 링크/QR 코드를 공유하세요. 사용자 이름은 변경할 수 있으며 프로필 이름과는 다릅니다.
5. 편리함보다 연결 위험이 더 크다면 연락처 업로드와 권한을 사용 중지하고, 플랫폼에서 지원하는 경우 연락처를 직접 추가하세요.
6. 민감한 내용을 보내기 전에 연락처 정보를 열어 안전 번호/QR 코드를 다른 채널이나 직접 만나서 비교하세요.
7. 연결된 기기, 등록 잠금/PIN, 알림 미리 보기, 화면 보안, 통화 중계, 사라지는 메시지 기본 설정 및 백업 동작을 검토하세요.
8. 민감하지 않은 시험 메시지를 보내고 통화해 보세요. 양쪽에서 잠금 화면, 데스크톱, 웨어러블 및 클라우드 알림 흔적을 확인하세요.
9. 안전 번호가 변경되었거나 예상치 못한 기기가 연결된 경우, 자동으로 무시할 알림이 아니라 조사해야 할 사건으로 취급하세요.

가명 프로필 사진, 소개, 그룹 가입 정보 또는 일정을 신원을 드러내는 Signal 사용 맥락과 섞지 마세요.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: 전체 사용자 식별자 없이 연락처별로 연결

SimpleX는 단방향 대기열을 통해 메시지를 전달하며 네트워크 전체에서 통용되는 사용자 식별자를 할당하지 않습니다. 다만 자체 정책에는 전송 세션, 임시 서버 데이터, 푸시 알림의 장단점 및 엔드포인트에 대한 책임이 여전히 명시되어 있습니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>워크플로

1. 공식 프로젝트나 스토어에서 유지 관리되는 클라이언트를 다운로드하고 게시자를 확인하세요. 신원을 서로 분리해야 한다면 전용 OS/앱 프로필을 사용하세요.
2. 맥락에 맞는 표시 이름과 이미지로 **로컬** 프로필을 만드세요. 백업 없이 앱을 삭제하면 프로필과 연결 정보를 잃을 수 있습니다.
3. 처음 실행할 때 알림 모드를 신중하게 선택하세요. 모바일 즉시 푸시를 사용하면 Apple/Google 인프라에 추가 메타데이터가 노출될 수 있습니다.
4. 연락처 한 명을 위한 일회용 초대 링크를 만드세요. 인증된 채널을 통해 전달하세요. 유효한 초대를 받은 사람은 누구든 사용을 시도할 수 있습니다.
5. 연결한 뒤 연락처 정보를 열고 직접 만나거나 독립적으로 확인된 채널을 통해 보안 코드를 비교하세요.<sup>[[4]](#references)</sup>
6. 지원되는 경우 서로 무관한 그룹에서 같은 프로필을 재사용하지 말고 그룹별 시크릿 프로필을 사용하세요.
7. 로컬 네트워크/서버가 직접 IP를 볼 수 없어야 한다면 클라이언트에서 지원하는 Tor 전송을 설정하세요. 변경 후 연결 여부를 확인하고 지원되지 않는 시스템 프록시를 강제로 사용하지 마세요.
8. 전달 확인, 링크 미리보기, 통화, 자동 다운로드, 데이터베이스 내보내기/백업을 검토하세요. 각각 메타데이터나 엔드포인트 노출을 변경합니다.
9. 중복된 실시간 프로필 상태를 실행하지 말고, 격리된 예비 기기에서 복구를 테스트하세요. 프로젝트는 동시에 여러 복사본을 실행하면 대화에 문제가 생길 수 있다고 경고합니다.

전역 식별자가 없더라도 연락처는 콘텐츠, 프로필 재사용, 초대 전달, 시점 또는 소셜 그래프를 통해 사용자를 식별할 수 있습니다.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: 직접적이고 중단에 강한 메시징

Briar는 온라인일 때는 Tor를 통해, 로컬 네트워크가 중단됐을 때는 Bluetooth/Wi-Fi를 통해 기기 간에 직접 동기화합니다. 공식 위협 모델은 단거리 무선 통신에 대한 제한적인 적대적 감시만을 가정하므로, 로컬 무선 통신이 보이지 않는 것은 아닙니다.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>워크플로

1. 공식 Briar 배포처에서 설치하고 패키지 출처를 확인하세요. 최신 보안 업데이트가 적용된 지원 대상 Android 기기를 사용하세요.
2. 고유한 맥락별 닉네임과 강력한 비밀번호로 로컬 계정을 만드세요. 비밀번호 재설정 방법이 없으므로 잠금 해제 비밀 정보를 복구할 수 있는지 확인하세요.
3. 가능하면 서로의 QR 코드를 스캔해 대면으로 연락처를 추가하세요. 이렇게 하면 연락처를 인증하고 연관성을 추적할 수 있는 채널로 링크를 보내지 않아도 됩니다.
4. 연결 설정에서 필요한 전송 방식만 활성화하세요. Tor/인터넷, Wi-Fi 및/또는 Bluetooth를 선택할 수 있습니다. 필요하지 않을 때는 로컬 무선 기능을 끄세요.
5. 비동기 전달을 위해 전용 전원 공급 기기에서 Briar Mailbox를 사용하는 방안을 검토하세요. 메시지 서버처럼 보유 기기 목록을 관리하고 물리적으로 보호하세요.
6. 인터넷을 사용할 수 있을 때 무해한 테스트 메시지를 보내고, 소유자가 승인한 장소에서 인터넷을 끈 상태로 계획된 중단 대응 경로를 테스트하세요.
7. Android 백업, 알림 미리보기, 스크린샷 및 내보낸 콘텐츠를 점검하세요. 엔드포인트가 잠금 해제되거나 침해되면 로컬 암호화 저장소가 노출됩니다.
8. 기기나 계정을 물리적으로 통제할 수 없게 되거나 계정 비밀번호가 유출되면 분실된 연락처/기기를 제거하고 해당 맥락 전체를 폐기하세요.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: 직접적인 임시 파일 전송

OnionShare는 송신자/수신자의 컴퓨터에서 어니언 서비스를 실행합니다. 파일은 저장소 제공업체에 업로드되지 않으며, Tor 내부에서 트래픽이 종단 간 암호화됩니다.<sup>[[6]](#references)</sup> 전체 어니언 URL은 보유자에게 권한을 부여하는 비밀 정보이므로 보호해야 합니다.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>GUI 파일 공유 절차

1. 공식 서명 배포처에서 OnionShare를 설치하고, 수신자 측에는 Tor Browser를 설치하세요.
2. 파일의 **민감 정보를 제거한 사본**을 전용 스테이징 디렉터리에 넣으세요. OnionShare가 개인 홈 디렉터리를 대상으로 하게 하지 마세요.
3. **파일 공유**를 열고 스테이징된 파일만 추가하세요. 개인 키/접근 보호 기능은 활성화된 상태로 두고, 수신자가 한 명이라면 **파일 전송 후 공유 중지**를 활성화하세요.
4. 공유를 시작하고 전체 어니언 URL을 이미 인증된 E2EE 채널로 보내세요. 이메일, 이슈 트래커 또는 공개 채팅에 붙여 넣지 마세요.
5. 수신자는 Tor Browser에서 URL을 열고, 예상 파일명/크기를 송신자와 확인한 뒤 다운로드합니다.
6. 파일 자체가 보안 경계인 경우 무결성을 확인하기 위해 사전에 합의했거나 별도로 전달한 SHA-256 다이제스트를 양쪽에서 대조하세요.
7. 다운로드 후 OnionShare가 중지됐는지 확인하세요. 그렇지 않으면 수동으로 중지하고 애플리케이션을 닫으세요.
8. 보존 정책에 따라 준비된 사본을 삭제하고, 의도치 않게 파일명이 노출되지 않았는지 OnionShare 기록/로그 설정을 확인하세요.

### <span class="translation-source-anchor" id="cli-workflow"></span>CLI 워크플로

공식 CLI는 파일을 위치 인수로 받으며, 기본적으로 공유가 한 번 완료되면 종료됩니다. 공식 CLI/Tor가 설치된 호스트에서:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

생성된 전체 URL을 안전하게 전달하세요. 위협 모델에서 그로 인한 노출을 명시적으로 요구하지 않는 한 `--public`, `--no-autostop-sharing`, 상세 파일명 로깅 또는 지속성을 추가하지 마세요.<sup>[[7]](#references)</sup>

수신한 문서는 악성일 수 있다고 간주하세요. 신원을 드러내는 호스트에서 열지 말고, 폐기 가능한 VM 또는 Dangerzone 방식의 렌더러에서 여세요.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>`age`로 파일을 별도로 암호화하기

저장소/이메일 제공업체가 파일을 볼 수 있는 경우, 전송 방식과 무관한 암호화가 유용합니다. 발신자, 수신자, 크기, 시각 또는 파일명은 별도로 처리하지 않는 한 숨겨지지 않습니다.

### <span class="translation-source-anchor" id="recipient-setup"></span>수신자 설정

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

공개 수신자 문자열의 진위를 별도의 채널로 확인하세요. 그런 다음 발신자가 다음 명령을 실행합니다:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

수신자는 새 경로에 복호화합니다:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

공식 CLI는 `-o`가 기존 출력을 덮어쓴다고 경고하므로, 새 디렉터리를 사용하고 파일을 옮기기 전에 다이제스트/내용을 확인하세요.<sup>[[8]](#references)</sup> 암호문과 함께 신원 파일을 보내지 마세요.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>재현 가능한 파일 정화 파이프라인

메타데이터 제거 방법은 파일 형식마다 다릅니다. 진본성, 포렌식 또는 증거 관리 연속성이 중요한 경우 암호화된 원본을 보존하고 사본으로 작업하세요.

### <span class="translation-source-anchor" id="jpeg-example"></span>JPEG 예시

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

이 방법은 ExifTool의 더 안전한 JPEG 지침을 따릅니다. 모든 태그를 무작정 제거하면 색상 정보도 사라질 수 있습니다.<sup>[[9]](#references)</sup> 그런 다음 얼굴, 반사된 모습, 화면, 지형지물, 고유한 손상/노이즈 패턴이 없는지 이미지를 눈으로 확인하세요.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Office/PDF 워크플로

1. 편집 가능한 원본은 암호화하여 게시 환경과 분리된 오프라인 상태로 보관하세요.
2. 작성 애플리케이션에서 댓글, 변경 내용 추적, 숨겨진 슬라이드/시트, 포함된 파일, 개인 템플릿 및 문서 속성을 제거하세요.
3. 전용 클린 프로필에서 새 PDF를 내보내세요. 클라우드 프린터로 '인쇄'하지 마세요.
4. 형식별 도구와 폐기 가능한 시각적 렌더러를 모두 사용해 검사하세요:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. 렌더링된 출력물에서 이름, 경로, 이메일 주소 및 수정 내역 텍스트를 검색하세요. 래스터화하면 활성 구조를 제거할 수 있지만 접근성과 검색 기능이 저하되며, 보이는 내용이나 문체는 제거되지 않습니다.
6. 최종 결과물의 해시를 생성하고 게시용 분리 환경을 통해 해당 사본만 **전송**하세요.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: 서비스 설계자를 위한 익명 권한 부여

Privacy Pass는 토큰 **발급**과 **사용**을 분리합니다. 오리진은 클라이언트가 발급자가 승인한 토큰을 보유한다는 사실은 알 수 있지만, 클라이언트가 토큰을 발급받은 구체적인 상호작용은 알 수 없습니다. 토큰 재사용, 고유 메타데이터, 시각 정보 또는 공모가 있으면 연결 가능성이 다시 생길 수 있습니다.<sup>[[10]](#references)</sup>

안전한 배포 패턴:

1. 토큰이 증명하는 내용을 정의하세요(예: 요청 제한 적용 자격). 숨겨진 전역 신원은 정의하지 마세요.
2. 표준화된 아키텍처와 발급 프로토콜을 사용하고, 블라인드 서명 암호화를 처음부터 구현하지 마세요.
3. 필요한 속성을 충족하기 위해 요구되는 경우 발급자/증명자와 서비스 운영 주체의 관리를 분리하세요.
4. 공개 및 비공개 토큰 메타데이터를 최소화하고 익명성 집합의 규모가 충분히 큰지 확인하세요.
5. 지원되는 경우 사용 전에 토큰을 일괄 발급하여 발급 시점과 사용 시점이 쉽게 일치하지 않게 하세요.
6. 각 토큰은 한 번만 사용하고, 출처에 바인딩된 챌린지를 검증하며, 만료된 토큰 상태를 삭제하세요.
7. 쿠키, IP 로깅, 애플리케이션 계정이 토큰의 개인정보 보호 속성을 은연중에 무력화하지 않도록 하세요.
8. 발급자와 서비스 운영 주체의 로그가 시간, 메타데이터 또는 고유 오류를 이용해 통제된 발급 및 사용 이벤트를 서로 연결할 수 있는지 테스트하세요.

Privacy Pass는 애플리케이션 기능이지, 사용자가 임의의 계정에 추가할 수 있는 기능이 아닙니다.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>커뮤니케이션 검증 체크리스트

- [ ] 연락처/초대/키를 독립적으로 인증했습니다.
- [ ] 전화번호, 사용자 이름, 프로필, 그룹 및 연락처 업로드로 인한 노출을 파악했습니다.
- [ ] 직접적인 IP 관찰자, 릴레이, Tor, 푸시 알림 제공자 및 근거리 무선 통신 관찰자를 파악했습니다.
- [ ] 알림 미리 보기, 웨어러블 기기, 연결된 데스크톱 및 백업을 테스트했습니다.
- [ ] 파일을 정제하고, 필요한 경우 암호화한 뒤, 일회용 환경에서 열었습니다.
- [ ] 서로 관련 없는 신원을 연결하지 않고도 복구할 수 있습니다.
- [ ] 로그, 기록 및 임시 공유 서비스에 종료/보존 규칙이 있습니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Signal — 전화번호 개인정보 보호 및 사용자 이름](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — 봉인 발신자](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — 개인정보 처리방침 및 이용 조건](https://simplex.chat/privacy/) 및 [프로토콜 설계](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — 개인정보 보호 및 보안 가이드](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — 작동 방식](https://briarproject.org/how-it-works/) 및 [빠른 시작](https://briarproject.org/quick-start/)
- [6] [OnionShare — 보안 설계](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — 고급 사용법 및 CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — 공식 CLI 및 사용법](https://github.com/FiloSottile/age)
- [9] [ExifTool FAQ — 메타데이터를 안전하게 제거하기](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Privacy Pass 아키텍처](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — HTTP 인증](https://www.rfc-editor.org/rfc/rfc9577.html), 및 [RFC 9578 — 발급 프로토콜](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
