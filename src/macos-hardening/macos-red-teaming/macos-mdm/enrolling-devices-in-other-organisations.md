# <span class="translation-source-anchor" id="enrolling-devices-in-other-organisations"></span>다른 조직에 기기 등록하기

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>소개

Apple 자동 기기 등록(이전 명칭 DEP)은 조직에 할당된 기기를 식별하는 것으로 시작합니다. 여기에 요약된 2018년 연구에 따르면, 해당 조직들이 적절한 추가 인증을 요구하지 않았기 때문에 할당된 일련 번호만으로 일부 조직의 등록 프로파일을 가져올 수 있었습니다. 이는 과거의 연구 결과이며, 현재 모든 MDM에 일련 번호만으로 등록할 수 있다는 주장은 아닙니다. 프로파일에는 인증서, 응용 프로그램, Wi-Fi 비밀 정보, VPN 설정 및 기타 민감한 구성 정보가 포함될 수 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

**다음은 연구 내용을 요약한 것입니다 [https://duo.com/labs/research/mdm-me-maybe](https://duo.com/labs/research/mdm-me-maybe). 더 자세한 기술 정보는 해당 자료를 확인하세요!**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="overview-of-dep-and-mdm-binary-analysis"></span>DEP 및 MDM 바이너리 분석 개요

이 연구에서는 당시 최신 macOS 버전의 DEP 및 MDM 관련 바이너리를 분석했습니다. 구성 요소의 이름과 역할은 릴리스에 따라 달라질 수 있습니다:

- **`mdmclient`**: MDM 서버와 통신하며 macOS 10.13.4 이전 버전에서 DEP 체크인을 시작합니다.
- **`profiles`**: 구성 프로파일을 관리하며 macOS 10.13.4 및 이후 버전에서 DEP 체크인을 시작합니다.
- **`cloudconfigurationd`**: DEP API 통신을 관리하고 기기 등록 프로파일을 가져옵니다.

DEP 체크인은 비공개 구성 프로파일 프레임워크의 `CPFetchActivationRecord` 및 `CPGetActivationRecord` 함수를 사용하여 활성화 레코드를 가져옵니다. 이때 `CPFetchActivationRecord`는 XPC를 통해 `cloudconfigurationd`와 통신합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tesla-protocol-and-absinthe-scheme-reverse-engineering"></span>Tesla 프로토콜 및 Absinthe 방식 역공학

DEP 체크인 과정에서는 `cloudconfigurationd`가 암호화되고 서명된 JSON 페이로드를 _iprofiles.apple.com/macProfile_ 로 전송합니다. 페이로드에는 기기의 일련 번호와 "RequestProfileConfiguration" 작업이 포함됩니다. 이때 사용되는 암호화 방식은 내부적으로 "Absinthe"라고 불립니다. 이 방식을 파악하는 작업은 복잡하고 여러 단계를 거쳐야 하므로, 활성화 레코드 요청에 임의의 일련 번호를 삽입하는 대체 방법을 모색했습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="proxying-dep-requests"></span>DEP 요청 프록시 처리

Charles Proxy와 같은 도구를 사용해 _iprofiles.apple.com_ 으로 보내는 DEP 요청을 가로채고 수정하려는 시도는 페이로드 암호화와 SSL/TLS 보안 조치로 인해 어려움을 겪었습니다. 그러나 `MCCloudConfigAcceptAnyHTTPSCertificate` 구성을 활성화하면 서버 인증서 검증을 우회할 수 있지만, 페이로드가 암호화되어 있으므로 복호화 키 없이는 일련 번호를 수정할 수 없습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="instrumenting-system-binaries-interacting-with-dep"></span>DEP와 상호 작용하는 시스템 바이너리 계측

`cloudconfigurationd`와 같은 시스템 바이너리를 계측하려면 macOS에서 시스템 무결성 보호(SIP)를 비활성화해야 합니다. SIP를 비활성화하면 LLDB와 같은 도구를 사용해 시스템 프로세스에 연결하고 DEP API 상호 작용에 사용되는 일련 번호를 변경할 수 있습니다. 이 방법은 권한 부여와 코드 서명의 복잡성을 피할 수 있어 더 적합합니다.<sup>[[1]](#references)</sup>

**바이너리 계측을 이용한 익스플로잇:**
`cloudconfigurationd`에서 JSON 직렬화 전에 DEP 요청 페이로드를 수정하는 방법이 효과적이었습니다. 이 과정은 다음과 같이 진행되었습니다.

1. `cloudconfigurationd`에 LLDB를 연결합니다.
2. 시스템 일련 번호를 가져오는 지점을 찾습니다.
3. 페이로드가 암호화되어 전송되기 전에 메모리에 임의의 일련 번호를 주입합니다.

이 방법을 통해 연구자들은 제공된, 할당된 일련 번호에 해당하는 DEP 프로파일을 가져올 수 있었습니다. 할당되지 않은 임의의 일련 번호를 유효하게 만들지는 못했습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="automating-instrumentation-with-python"></span>Python을 이용한 계측 자동화

LLDB API를 사용하는 Python으로 익스플로잇 과정을 자동화하여, 임의의 일련 번호를 프로그램으로 주입하고 해당 DEP 프로파일을 가져올 수 있었습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2025-revisit-rogue-enrollment-from-a-vm"></span>2025년 재조명: VM에서의 불법 등록

Black Hat Asia 2025 연구는 기존의 신뢰 경계 문제가 여전히 **MDM 계층**에서 중요할 수 있음을 보여 주었습니다. LLDB로 `cloudconfigurationd`를 패치하는 대신, 연구자들은 OpenCore를 사용해 QEMU/KVM에서 macOS를 실행하고, VM의 SMBIOS를 통해 후보 식별 정보를 제공했습니다. 그러면 수정되지 않은 macOS 등록 스택이 암호화된 Apple 서버와의 통신을 수행했습니다. 따라서 공개적으로 유출된 일련 번호와 유효해 보이는 후보 번호를 해당 실물 Mac 없이도 테스트할 수 있습니다. 다만 적중하려면 해당 일련 번호가 조직에 할당되어 있어야 하고, 조직의 등록 절차에 인증이 충분히 적용되어 있지 않아야 합니다.<sup>[[3]](#references)</sup>

권한이 부여된 실험실 기기의 경우, 관련 OpenCore `PlatformInfo` 값에는 제품 모델과 일련 번호가 포함됩니다(실제 배포 환경에서는 ROM과 UUID도 서로 일관되게 설정해야 합니다).<sup>[[3]](#references)</sup>

```xml
<key>SystemProductName</key>
<string>iMacPro1,1</string>
<key>SystemSerialNumber</key>
<string>AUTHORIZED_TEST_SERIAL</string>
```

같은 연구에서 비공개 파일 `/var/db/ConfigurationProfiles/Settings/.profilesDEPTimerCheck`에 있는 `CheckProfilesFetchRateLimit` 상태도 확인했습니다. 검사가 클라이언트에서 관리되었으므로 저장된 시간 값을 수정하면 검사를 우회할 수 있었습니다. 이 경로들은 문서화되지 않았으며 버전에 따라 달라지지만, 현재 macOS 빌드를 분석할 때 유용한 리버싱 단서입니다.<sup>[[3]](#references)</sup>

```bash
sudo plutil -p /var/db/ConfigurationProfiles/Settings/.profilesDEPTimerCheck 2>/dev/null
sudo plutil -p /var/db/ConfigurationProfiles/Settings/.cloudConfigRecordFound 2>/dev/null
```

두 번째 아티팩트에서는 캐시된 활성화 기록을 확인할 수 있으며, 여기에는 흐름이 직접 `ConfigurationURL`을 사용하는지, 인증된 `ConfigurationWebURL`을 사용하는지가 포함됩니다. 광고된 흐름과 MDM 전용 레거시 등록 엔드포인트를 모두 테스트하세요. 기본 웹 흐름에서만 SSO를 활성화하면 병렬로 존재하는 직접 엔드포인트는 보호되지 않습니다. 전체 프로토콜 순서는 [macOS MDM 개요](README.md)를 참조하세요.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="post-enrollment-secret-hunting"></span>등록 후 비밀 정보 찾기

불법 등록은 시작점일 뿐입니다. 등록 후에는 전달된 모든 프로파일, 부트스트랩 정책, 패키지 저장소 설정, 에이전트 설치 스크립트, 셀프서비스 항목을 살펴보세요. 2025년 연구에서는 Wi-Fi 자격 증명, 공유 로컬 관리자 암호, 서명된 클라우드 스토리지 URL, 웹훅 URL, 보안 에이전트 활성화 데이터, MDM/API 자격 증명 등의 사례를 복구했습니다. 배포된 스크립트에 테넌트 API 자격 증명이 있으면 악의적인 엔드포인트 하나가 다른 관리 기기까지 제어할 수 있으므로, 실행 중인 파일 시스템과 다운로드되거나 캐시된 정책 콘텐츠를 모두 검색하세요.<sup>[[3]](#references)</sup>

유용한 검토 대상은 다음과 같습니다.<sup>[[3]](#references)</sup>

- 설치된 `.mobileconfig` 페이로드와 구성 프로파일 데이터베이스.
- 계정을 만들거나 EDR/VPN 에이전트를 설치하는 PreStage/부트스트랩 스크립트 및 패키지.
- Munki 또는 기타 패키지 저장소 URL, 특히 베어러/SAS 방식 서명이 포함된 쿼리 문자열.
- 셀프 서비스 카탈로그와 이를 뒷받침하는 정책 API. 등록 SSO 정책이 적용되지 않을 수 있는 레거시 경로도 포함됩니다.
- 셸 기록 및 `password`, `token`, `secret`, `Authorization`, 웹후크 호스트 이름, 공급업체 API 엔드포인트가 포함된 캐시된 정책 출력.

### <span class="translation-source-anchor" id="hardening-the-trust-boundary"></span>신뢰 경계 강화

일련번호는 인벤토리/라우팅 속성으로 취급하고, 소유 증명으로 취급하지 **마세요** . 등록 및 셀프 서비스에는 사용자 인증을 요구하고, 기기마다 고유한 로컬 관리자 암호를 생성하며, 테넌트 API 자격 증명이나 재사용 가능한 인프라 비밀을 프로파일 또는 스크립트에 절대 포함하지 마세요. 부트스트랩 토큰을 불가피하게 사용해야 한다면, 프로비저닝 중인 단일 기기의 단일 작업에만 사용할 수 있도록 하고 수명을 짧게 설정하세요.<sup>[[3]](#references)</sup>

macOS 14 이상을 실행하는 Apple 실리콘 Mac에서는 관리형 기기 증명을 통해 기기 신원을 Secure Enclave에 암호학적으로 결합할 수 있습니다. Apple 루트 인증서에 기반한 이 증명에는 새 nonce와 일련번호, UDID, OS 버전, SIP 상태, 보안 부팅 상태가 포함될 수 있으며, 이후 ACME를 통해 하드웨어에 바인딩된 클라이언트 신원을 발급할 수 있습니다. 이 신원을 사용해 MDM 채널을 보호하고 중요 인증서, VPN 액세스 및 기타 리소스에 대한 접근을 제어하세요. 단, 기기 증명은 기기만 증명하고 사용자는 증명하지 않으므로 사용자 인증은 별도로 유지해야 합니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="potential-impacts-of-dep-and-mdm-vulnerabilities"></span>DEP 및 MDM 취약점의 잠재적 영향

연구에서는 다음과 같은 중대한 보안 우려가 드러났습니다.

1. **정보 노출**: DEP에 등록된 일련번호를 제공하면 DEP 프로파일에 포함된 조직의 민감한 정보를 가져올 수 있습니다.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Duo Labs — MDM Me Maybe: 기기 등록 프로그램 보안](https://duo.com/labs/research/mdm-me-maybe)
- [2] [Apple 플랫폼 배포 — 자동 기기 등록](https://support.apple.com/guide/deployment/automated-device-enrollment-and-mdm-dep73069dd57/web)
- [3] [Black Hat Asia 2025 — 사칭 증후군: 악성 기기 등록을 통한 Apple MDM 해킹](https://i.blackhat.com/Asia-25/Asia-25-Molnar-Impostor-Syndrome-Hacking-Apple-MDMs.pdf)
- [4] [Apple 플랫폼 보안 — 관리형 기기 증명](https://support.apple.com/guide/security/managed-device-attestation-sec8a37b4cb2/web)
{{#include ../../../banners/hacktricks-training.md}}
