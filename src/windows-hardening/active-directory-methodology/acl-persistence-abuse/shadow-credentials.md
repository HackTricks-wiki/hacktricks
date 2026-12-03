# <span class="translation-source-anchor" id="shadow-credentials"></span>섀도 자격 증명

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>소개 <a href="#3f17" id="3f17"></a>

**이 기법에 관한 [모든 정보](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)는 원문 게시물을 확인하세요.**<sup>[[1]](#references)</sup>

요약하면, 사용자 또는 컴퓨터의 **`msDS-KeyCredentialLink`** 를 제어하면 공격자가 키 자격 증명을 추가하고, PKINIT를 사용해 해당 개체로 인증할 수 있으며, KDC와 계정이 필요한 흐름을 지원하는 경우에는 결과 티켓을 `S4U2Self`/사용자 간 인증에 사용해 해당 개체의 NT 해시를 복구할 수 있습니다.<sup>[[1]](#references)</sup>

게시물에서는 대상의 NTLM 해시가 포함된 고유한 **서비스 티켓**을 획득하기 위해 **공개 키-개인 키 인증 자격 증명**을 설정하는 방법을 설명합니다. 이 과정에는 복호화할 수 있는 PAC(권한 특성 인증서)에 포함된 암호화된 NTLM_SUPPLEMENTAL_CREDENTIAL이 사용됩니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>요구 사항

이 기법을 적용하려면 다음 조건을 충족해야 합니다.<sup>[[1]](#references)</sup>

- Windows Server 2016 도메인 컨트롤러가 최소 하나 필요합니다.
- 도메인 컨트롤러에 서버 인증 디지털 인증서가 설치되어 있어야 합니다.
- 디렉터리 스키마에 `msDS-KeyCredentialLink`가 있어야 합니다. 연구에서 설명한 실질적인 플랫폼 요구 사항은 Windows Server 2016 이상 DC와 KDC의 PKINIT 지원 인증서입니다. 도메인 기능 수준 레이블만으로 악용 가능 여부가 결정된다고 가정하지 말고, 도메인의 스키마와 DC 구성을 확인하세요.
- 대상 개체의 msDS-KeyCredentialLink 특성을 수정할 수 있도록 위임된 권한이 있는 계정이 필요합니다.

## <span class="translation-source-anchor" id="abuse"></span>악용

컴퓨터 개체에 대한 Key Trust 악용은 TGT(티켓 부여 티켓)와 NTLM 해시를 얻는 것 이상의 단계를 포함합니다. 가능한 방법은 다음과 같습니다.<sup>[[1]](#references)</sup>

1. 의도한 호스트에서 권한 있는 사용자로 동작하기 위해 **RC4 실버 티켓**을 생성합니다.
2. TGT와 **S4U2Self**를 사용해 **권한 있는 사용자**를 가장합니다. 이때 서비스 이름에 서비스 클래스를 추가하도록 서비스 티켓을 수정해야 합니다.

Key Trust 악용의 주요 이점은 공격자가 생성한 개인 키만 사용한다는 점입니다. 따라서 취약할 수 있는 계정에 위임하지 않아도 되고, 제거하기 어려울 수 있는 컴퓨터 계정을 만들 필요도 없습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>도구

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker는 C#에서 DSInternals를 사용해 `msDS-KeyCredentialLink`를 조작합니다. Whisker와 그 Python 대응 도구인 **pyWhisker**는 키 자격 증명의 추가, 나열, 제거 및 삭제를 지원합니다.<sup>[[2]](#references)[[4]](#references)</sup>

**Whisker**의 기능은 다음과 같습니다.

- **추가**: 키 쌍을 생성하고 키 자격 증명을 추가합니다.
- **목록**: 모든 키 자격 증명 항목을 표시합니다.
- **제거**: 지정된 키 자격 증명을 삭제합니다.
- **모두 지우기**: 모든 키 자격 증명을 삭제하며, 이로 인해 정상적인 WHfB 사용이 중단될 수 있습니다.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker는 Impacket 및 PyDSInternals를 사용해 워크플로를 **UNIX 계열 시스템**으로 확장하며, 목록 조회/추가/제거와 JSON 가져오기/내보내기 작업을 지원합니다.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray는 작업자에게 `GenericWrite`/`GenericAll`과 같은 권한이 있는 도메인 개체를 열거하고, 광범위하게 키 자격 증명을 추가하려고 시도하며, 정리/재귀 모드를 포함합니다. 광범위한 스프레이는 서비스에 지장을 주고 눈에 띄기 쉽습니다. 명시적인 대상을 지정하고 정확하게 제거할 수 있도록 추가한 각 DeviceID를 기록해 두세요.<sup>[[3]](#references)</sup>

직접 LDAP가 필터링되는 경우 ADWS를 통해 키 자격 증명을 쓸 수 있습니다. [SOAPy ADWS 워크플로](../adws-enumeration.md#shadow-credentials-over-adws)를 참조하세요.<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Shadow Credentials: 계정 탈취를 위한 Key Trust 계정 매핑 악용](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - msDS-KeyCredentialLink 조작을 통한 AD 계정 탈취 도구](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - 도메인 전체에 Shadow Credentials를 스프레이하는 도구](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Shadow Credentials 도구의 Python 버전](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy 위키 – 사후 공격](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
