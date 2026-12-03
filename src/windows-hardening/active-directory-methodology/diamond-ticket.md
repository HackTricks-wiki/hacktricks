# <span class="translation-source-anchor" id="diamond-ticket"></span>다이아몬드 티켓

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="diamond-ticket-1"></span>다이아몬드 티켓

**황금 티켓처럼**, 다이아몬드 티켓은 **어떤 사용자로든 어떤 서비스에나 액세스**할 수 있는 TGT입니다. 황금 티켓은 완전히 오프라인에서 위조되며, 해당 도메인의 krbtgt 해시로 암호화한 뒤 로그온 세션에 전달하여 사용합니다. 도메인 컨트롤러는 자신이 (또는 다른 도메인 컨트롤러가) 정식으로 발급한 TGT를 추적하지 않으므로, 자체 krbtgt 해시로 암호화된 TGT를 기꺼이 받아들입니다.<sup>[[1]](#references)</sup>

황금 티켓 사용을 탐지하는 일반적인 기법은 두 가지입니다.

- 대응하는 AS-REQ가 없는 TGS-REQ를 찾습니다.
- Mimikatz의 기본값인 10년 수명처럼 비정상적인 값을 가진 TGT를 찾습니다.

**다이아몬드 티켓**은 **DC가 발급한 정식 TGT의 필드를 수정해** 만듭니다. 이는 **TGT를** **요청**하고, 도메인의 krbtgt 해시로 **복호화**한 다음, 티켓에서 원하는 필드를 **수정**한 뒤 **다시 암호화**하여 구현합니다. 이렇게 하면 황금 티켓의 **앞서 언급한 두 가지 단점을 해결**할 수 있습니다.<sup>[[1]](#references)</sup>

- TGS-REQ 앞에 AS-REQ가 있습니다.
- TGT는 DC가 발급했으므로 도메인의 Kerberos 정책에 따른 올바른 세부 정보가 모두 포함됩니다. 황금 티켓에서도 이러한 정보를 정확히 위조할 수는 있지만, 더 복잡하고 실수할 여지가 있습니다.

### <span class="translation-source-anchor" id="requirements--workflow"></span>요구 사항 및 워크플로

- **암호화 자료**: TGT를 복호화하고 다시 서명하는 데 필요한 krbtgt AES256 키(권장) 또는 NTLM 해시입니다.
- **정식 TGT 데이터**: `/tgtdeleg`, `asktgt`, `s4u`를 사용하거나 메모리에서 티켓을 내보내 얻습니다.
- **컨텍스트 데이터**: 대상 사용자 RID, 그룹 RID/SID 및 (선택적으로) LDAP에서 가져온 PAC 특성입니다.
- **서비스 키** (서비스 티켓을 다시 발급하려는 경우에만): 가장할 서비스 SPN의 AES 키입니다.

1. AS-REQ를 통해 관리 가능한 사용자 아무나의 TGT를 얻습니다(Rubeus의 `/tgtdeleg`를 사용하면 자격 증명 없이도 클라이언트가 Kerberos GSS-API 절차를 수행하도록 유도할 수 있어 편리합니다).
2. 반환된 TGT를 krbtgt 키로 복호화하고 PAC 특성(사용자, 그룹, 로그온 정보, SID, 장치 클레임 등)을 수정합니다.
3. 같은 krbtgt 키로 티켓을 다시 암호화하고 서명한 뒤 현재 로그온 세션에 주입합니다(`kerberos::ptt`, `Rubeus.exe ptt`...).
4. 선택적으로 유효한 TGT 데이터와 대상 서비스 키를 제공해 서비스 티켓에 대해서도 이 과정을 반복하면 네트워크에서 은밀하게 동작할 수 있습니다.

### <span class="translation-source-anchor" id="updated-rubeus-tradecraft-2024"></span>Rubeus의 최신 트레이드크래프트(2024년 이후)

Huntress의 최근 작업은 이전에는 황금/은 티켓에만 적용되었던 `diamond` 동작의 `/ldap` 및 `/opsec` 개선 사항을 이식해 Rubeus의 기능을 현대화했습니다. `/ldap`는 LDAP를 쿼리하고 SYSVOL을 **마운트해** 계정/그룹 특성과 Kerberos/암호 정책(예: `GptTmpl.inf`)을 추출하여 실제 PAC 컨텍스트를 가져옵니다. 한편 `/opsec`는 2단계 사전 인증 교환을 수행하고 AES만 사용하며 현실적인 KDCOptions를 적용해 AS-REQ/AS-REP 흐름을 Windows와 일치시킵니다. 이렇게 하면 PAC 필드 누락이나 정책과 일치하지 않는 유효 기간처럼 눈에 띄는 지표가 크게 줄어듭니다.<sup>[[3]](#references)</sup>

```powershell
# Query RID/context data (PowerView/SharpView/AD modules all work)
Get-DomainUser -Identity <username> -Properties objectsid | Select-Object samaccountname,objectsid

# Craft a high-fidelity diamond TGT and inject it
./Rubeus.exe diamond /tgtdeleg \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /groups:512,519 \
  /krbkey:<KRBTGT_AES256_KEY> \
  /ldap /ldapuser:MARVEL\loki /ldappassword:Mischief$ \
  /opsec /nowrap
```

- `/ldap`(선택적으로 `/ldapuser` 및 `/ldappassword` 포함)은 AD와 SYSVOL을 조회하여 대상 사용자의 PAC 정책 데이터를 복제합니다.
- `/opsec`은 Windows와 유사한 AS-REQ 재시도를 강제하고, 눈에 띄는 플래그를 0으로 설정하며 AES256만 사용합니다.
- `/tgtdeleg`은 피해자의 평문 비밀번호나 NTLM/AES 키를 건드리지 않으면서도 복호화 가능한 TGT를 반환합니다.

### <span class="translation-source-anchor" id="service-ticket-recutting"></span>서비스 티켓 재가공

같은 Rubeus 업데이트에서는 다이아몬드 기법을 TGS 블롭에 적용하는 기능도 추가되었습니다. `diamond`에 **base64로 인코딩된 TGT** (`asktgt`, `/tgtdeleg` 또는 이전에 위조한 TGT에서 가져온 것), **서비스 SPN**, **서비스 AES 키**를 제공하면 KDC에 접속하지 않고도 실제와 같은 서비스 티켓을 발급할 수 있습니다. 사실상 더욱 은밀한 실버 티켓입니다.<sup>[[3]](#references)</sup>

```powershell
./Rubeus.exe diamond \
  /ticket:<BASE64_TGT_OR_KRB-CRED> \
  /service:cifs/dc01.lab.local \
  /servicekey:<AES256_SERVICE_KEY> \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /ldap /opsec /nowrap
```

이 워크플로는 이미 서비스 계정 키를 제어하고 있고(예: `lsadump::lsa /inject` 또는 `secretsdump.py`로 덤프한 키), AD 정책과 기간, PAC 데이터에 완벽히 부합하는 일회성 TGS를 만들면서 새로운 AS/TGS 트래픽은 전혀 발생시키고 싶지 않을 때 적합합니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="sapphire-style-pac-swaps-2025"></span>사파이어 스타일 PAC 교체(2025년)

때로 **사파이어 티켓**이라 불리는 새로운 변형은 다이아몬드의 "실제 TGT" 기반에 **S4U2self+U2U**를 결합하여 권한이 높은 PAC를 탈취한 뒤 자신의 TGT에 삽입합니다. 추가 SID를 만들어내는 대신, 권한이 높은 사용자를 대상으로 U2U S4U2self 티켓을 요청하면서 `sname`은 권한이 낮은 요청자를 대상으로 지정합니다. KRB_TGS_REQ에는 요청자의 TGT가 `additional-tickets`에 포함되고 `ENC-TKT-IN-SKEY`가 설정되어 서비스 티켓을 해당 사용자의 키로 복호화할 수 있습니다. 그런 다음 권한이 높은 PAC를 추출해 자신의 적법한 TGT에 끼워 넣고 krbtgt 키로 다시 서명합니다.<sup>[[2]](#references)[[5]](#references)</sup>

Impacket의 `ticketer.py`에는 이제 `-impersonate`와 `-request`(실시간 KDC 교환)를 통한 사파이어 지원이 포함되어 있습니다.<sup>[[2]](#references)[[5]](#references)</sup>

```bash
python3 ticketer.py -request -impersonate 'DAuser' \
  -domain 'lab.local' -user 'lowpriv' -password 'Passw0rd!' \
  -aesKey '<krbtgt_aes256>' -domain-sid 'S-1-5-21-111-222-333'
# inject resulting .ccache
export KRB5CCNAME=lowpriv.ccache
python3 psexec.py lab.local/DAuser@dc.lab.local -k -no-pass
```

- `-impersonate`는 사용자 이름 또는 SID를 받습니다. `-request`를 사용하려면 티켓을 복호화하고 패치할 수 있도록 실시간 사용자 자격 증명과 krbtgt 키 자료(AES/NTLM)가 필요합니다.

이 변형을 사용할 때 주목할 만한 OPSEC 징후:<sup>[[5]](#references)</sup>

- TGS-REQ에는 `ENC-TKT-IN-SKEY`와 `additional-tickets`(피해자의 TGT)가 포함됩니다. 이는 일반 트래픽에서는 드문 일입니다.
- `sname`은 요청 사용자와 같은 경우가 많으며(셀프 서비스 접근), 이벤트 ID 4769에는 호출자와 대상이 동일한 SPN/사용자로 표시됩니다.
- 클라이언트 컴퓨터는 같지만 CNAME은 다른 4768/4769 이벤트 쌍이 나타날 수 있습니다(권한이 낮은 요청자와 권한이 높은 PAC 소유자).

### <span class="translation-source-anchor" id="opsec--detection-notes"></span>OPSEC 및 탐지 참고 사항

- 기존 헌터 휴리스틱(TGS는 있지만 AS가 없거나 유효 기간이 수십 년인 경우)은 여전히 골든 티켓에 적용되지만, 다이아몬드 티켓은 주로 **PAC 내용이나 그룹 매핑이 불가능해 보일 때** 드러납니다. 모든 PAC 필드(로그온 시간, 사용자 프로필 경로, 장치 ID)를 채워 자동 비교에서 위조가 즉시 탐지되지 않도록 하세요.<sup>[[3]](#references)</sup>
- **그룹/RID를 과도하게 추가하지 마세요**. `512`(도메인 관리자)와 `519`(엔터프라이즈 관리자)만 필요하다면 거기서 멈추고, 대상 계정이 AD의 다른 곳에서도 해당 그룹에 속할 법한지 확인하세요. `ExtraSids`가 지나치게 많으면 위조의 흔적이 됩니다.
- 사파이어 스타일 스왑은 U2U 흔적을 남깁니다. 4769에서 `ENC-TKT-IN-SKEY` + `additional-tickets`와 사용자(대개 요청자)를 가리키는 `sname`이 나타나고, 위조된 티켓에서 비롯된 후속 4624 로그온이 발생합니다. AS-REQ가 없는 간격만 찾지 말고 이 필드들을 상호 연관 지어 살펴보세요.<sup>[[5]](#references)</sup>
- Microsoft는 CVE-2026-20833 때문에 **RC4 서비스 티켓 발급**을 단계적으로 중단하기 시작했습니다. KDC에서 AES 전용 etype을 적용하면 도메인 보안이 강화되는 동시에 다이아몬드/사파이어 도구와도 일치합니다(/opsec은 이미 AES를 강제합니다). 위조 PAC에 RC4를 섞으면 점점 더 눈에 띄게 됩니다.<sup>[[6]](#references)</sup>
- Splunk의 Security Content 프로젝트는 다이아몬드 티켓용 공격 범위 원격 측정 데이터와 *Windows 도메인 관리자 가장 지표* 같은 탐지 규칙을 배포합니다. 이 규칙은 비정상적인 Event ID 4768/4769/4624 시퀀스와 PAC 그룹 변경을 상호 연관 지어 탐지합니다. 해당 데이터 세트를 재생하거나(또는 위 명령으로 직접 생성하여) T1558.001에 대한 SOC 대응 범위를 검증하고, 회피해야 할 구체적인 경보 로직도 파악할 수 있습니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Palo Alto Unit 42 – 귀중한 보석: 차세대 Kerberos 공격(2022)](https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/)
- [2] [Core Security – Impacket: 티켓을 다루는 재미(2023)](https://www.coresecurity.com/core-labs/articles/impacket-we-love-playing-tickets)
- [3] [Huntress – Kerberos 다이아몬드 티켓 다시 살펴보기(2025)](https://www.huntress.com/blog/recutting-the-kerberos-diamond-ticket)
- [4] [Splunk Security Content – 다이아몬드 티켓 공격 데이터 및 탐지 규칙(2023)](https://research.splunk.com/attack_data/be469518-9d2d-4ebb-b839-12683cd18a7c/)
- [5] [Хабр – Драгоценностей теневая сторона: Diamond & Sapphire Ticket (2025)](https://habr.com/ru/articles/891620/)
- [6] [Microsoft – CVE-2026-20833에 따른 RC4 서비스 티켓 적용](https://support.microsoft.com/en-us/topic/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2026-20833-1ebcda33-720a-4da8-93c1-b0496e1910dc)

{{#include ../../banners/hacktricks-training.md}}
