# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>상위 냉동 제어기 악용

{{#include ../banners/hacktricks-training.md}}

능동 평가에 앞서 필요한 OT 공정 안전 전제 조건은 [OT/ICS 평가 및 안전](README.md#assessment-priorities)을 참조하세요.

냉동 시스템 관리자는 압축기 및 케이스 제어기를 조정하지만, 케이스를 직접 냉각하지는 않습니다. 따라서 관리 인터페이스에 접근하면 일반적인 설정 배포를 통해 여러 하위 장치를 제어할 수 있습니다. 이는 온도 조절기 하나를 변경하거나 압축기를 직접 구동하는 것과는 다릅니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>날짜 기반 유지보수 코드 로그인

영향을 받는 Danfoss 시스템 관리자에서는 계정 비밀번호 대신 제어기의 날짜를 기반으로 생성한 코드를 허용하는 대체 XML 로그인이 있습니다.<sup>[[1]](#references)[[2]](#references)</sup> SM800 및 SC255에서는 Synacktiv는 `eds_only` 및 `quantum_only` 속성이 `xml_load_file`과 `check_authorize`를 거쳐 `check_code_of_day`로 이어지는 것을 추적했습니다. 또한 권고문에 따르면 인증 없이 `xml.cgi`의 `read_date_time`을 통해 제어기 날짜가 노출됩니다.<sup>[[1]](#references)</sup> Claroty는 AK-SM 800A에서도 이에 대응하는 `getauth` 경로를 발견했지만, 트리거 속성은 공개하지 않았습니다. 구형 모델의 속성 이름이 해당 플랫폼에서도 작동한다고 가정해서는 안 됩니다.<sup>[[2]](#references)</sup>

Synacktiv는 인증 없는 날짜 조회를 다음과 같이 설명합니다.<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

코드에는 장치별 비밀 정보가 없습니다. [펌웨어](../hardware-physical-access/firmware-analysis/)에서 알고리즘을 복원하면 동일한 취약 구현을 사용하는 장치에서 날짜에 유효한 자격 증명을 얻을 수 있습니다. <sup>[[1]](#references)[[2]](#references)</sup>먼저 모델과 펌웨어를 확인하세요. 날짜 응답만으로는 대체 로그인이 가능하거나 세션이 생성되었다고 단정할 수 없습니다.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>일괄 구성 변경과 제상 히터 악용

관리자 권한을 얻은 뒤 시스템 매니저에 매핑된 케이스 컨트롤러와 구성 배포 기능으로 여러 컨트롤러를 한꺼번에 업데이트할 수 있는지 확인합니다. 케이스의 설정 온도를 변경해도 일반적으로 캐비닛은 실내 온도까지만 따뜻해집니다. 주변 온도보다 더 높이 가열하려면 케이스 컨트롤러의 전기식 증발기 제상 히터를 제어해야 합니다. 제상 시에는 냉각이 중단되고 센서 또는 타이머가 주기를 종료할 때까지 히터가 작동합니다. 대신 제상 방식, 일정, 종료 온도 및 시간 제한을 변경하면 히터를 계속 작동시킬 수 있습니다. 관리자는 이러한 변경 사항을 여러 매장에 배포하고 관련 경보를 억제할 수 있으므로, 단 한 번의 상위 제어 시스템 침해가 매장 전체의 공정 변경으로 이어질 수 있습니다.<sup>[[3]](#references)</sup>

이는 물리적 공정에 대한 위험이며, 실제 운영 중인 시스템에서 안전하게 수행할 수 있는 개념 증명이 아닙니다. 열 차단 장치가 있으면 히터 작동을 제한할 수 있지만, 계속 작동하면 기존의 취약한 전기 연결부도 과열될 수 있습니다. 구성과 영향을 검증하는 작업은 승인된 실험실에서 수행하거나 운영자의 공정 안전 계획에 따라 진행하세요.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Synacktiv - Danfoss System-Managers SM800 및 SC255 인증 우회](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - 컨트롤러를 얼리고, 음식을 해동하세요](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - 냉장고를 데우는 데 국가 차원의 해킹 조직은 필요하지 않습니다](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
