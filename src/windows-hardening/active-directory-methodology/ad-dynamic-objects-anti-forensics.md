# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD 동적 개체(dynamicObject) 안티 포렌식

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>작동 방식 및 탐지 기본 사항

- 보조 클래스 **`dynamicObject`** 를 사용해 만든 모든 개체에는 **`entryTTL`** (초 단위 카운트다운)과 **`msDS-Entry-Time-To-Die`** (절대 만료 시각)가 설정됩니다. `entryTTL`이 0에 도달하고 **개체에 하위 개체가 없으면**, 가비지 수집기가 tombstone/휴지통을 거치지 않고 개체를 삭제하여 생성자와 타임스탬프를 지우고 복구를 차단합니다.<sup>[[4]](#references)</sup>
- **`entryTTL`은 operational/constructed 특성**이므로 LDAP 쿼리에서 명시적으로 요청해야 합니다. 만료 전에 `entryTTL`을 업데이트하거나 LDAP TTL 새로 고침 OID **`1.3.6.1.4.1.1466.101.119.1`** 를 사용해 TTL을 갱신할 수 있습니다.
- TTL 최소값/기본값은 **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`** 에 설정되는 포리스트 전체 AVA입니다. `DynamicObjectMinTTLSeconds=<seconds>` 및 `DynamicObjectDefaultTTLSeconds=<seconds>`. Microsoft 문서에 따르면 기본 TTL은 **86400초** , 유효한 기본 최소 TTL은 **900초**입니다. `entryTTL` 스키마 범위는 **1~31557600초** (1초에서 1년)입니다.<sup>[[3]](#references)</sup> 동적 개체는 **Configuration/Schema 파티션에서 지원되지 않습니다**.
- **정적 개체에서 동적 개체로의 변환은 불가능**하며 만료 후 tombstone 단계도 없습니다. IR 팀은 삭제된 개체 제어나 휴지통에 의존할 수 없으므로 GC가 제거하기 전에 활성 개체/메타데이터를 수집해야 합니다.
- 새로 고침은 **복제본에 따라 달라집니다**. 만료 시점에 너무 가깝게 TTL을 갱신하면, 새로 고침이 복제되기 전에 다른 쓰기 가능한 복제본이나 GC가 해당 복제본에서 개체를 삭제할 수 있습니다. 따라서 매우 짧은 TTL은 공격자가 악용 요청을 처리할 DC를 알고 있을 때 가장 효과적이며, 방어자는 사고 대응 중 **모든 명명 컨텍스트/복제본**을 쿼리해야 합니다.
- 가동 시간이 짧은(24시간 미만) DC에서는 삭제가 몇 분 지연될 수 있어 특성을 쿼리/백업할 짧은 대응 시간이 남습니다. **`entryTTL`/`msDS-Entry-Time-To-Die`를 가진 새 개체를 경고 대상으로 설정**하고 고아 SID/끊어진 링크와 상호 연관해 탐지하세요.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>만료 그래프 및 참조 정리의 예외 상황

- 동적 개체 아래의 모든 하위 개체도 동적 개체여야 합니다. 만료된 동적 부모 개체는 리프가 된 뒤에만 가비지 수집됩니다. 하위 개체의 `msDS-Entry-Time-To-Die`가 더 늦으면 DC는 최대 하위 개체 만료 시각보다 뒤로 부모 개체의 만료 시각을 연장합니다. 따라서 쓰기 가능한 동적 하위 트리는 **곧 사라질 것처럼 보이는 부모 개체를 고정하거나 만료를 연장할 수 있습니다**. 하위 트리 전체를 열거하고 부모 개체에서 관찰한 `entryTTL`을 정리 기한으로 삼지 마세요.<sup>[[4]](#references)</sup>
- 만료 정리는 **스키마 링크를 고려합니다**. 복제본은 삭제된 동적 개체를 참조하는 링크된 특성 값을 제거하지만, 링크되지 않은 값은 유지합니다. 일반적인 정방향/역방향 링크 멤버십은 정리되지만, `primaryGroupID`와 같은 정수/SID/문자열 참조, `nTSecurityDescriptor`에 포함된 SID 또는 `gPLink` 텍스트는 포렌식 잔여물로 남을 수 있습니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>빠른 열거/실시간 사고 대응

- 도메인 NC만이 아니라 RootDSE에서 **모든 `namingContexts`를 쿼리**하세요. 동적 개체 악용은 **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) 또는 애플리케이션 파티션에 존재할 수 있습니다.
- 개체가 아직 살아 있는 동안 즉시 **복제 메타데이터**와 링크된 특성/ACL을 덤프하세요. 만료 후에는 **끊어진 `gPLink` 값, 고아 SID 또는 캐시된 DNS 응답**만 남을 수 있습니다.<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>자동 삭제 컴퓨터를 이용한 MAQ 우회

- 기본값인 **`ms-DS-MachineAccountQuota` = 10**을 통해 인증된 사용자는 누구나 컴퓨터를 만들 수 있습니다. 컴퓨터를 만들 때 `dynamicObject`를 추가하면 컴퓨터가 자동 삭제되어 증거를 지우면서 **할당량 슬롯을 비울** 수 있습니다.
- `New-MachineAccount` 내부의 Powermad 수정 사항(objectClass 목록):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- 요청한 TTL이 **`DynamicObjectMinTTL`보다 짧으면** 생성 경로에 따라 서버 측에서 값이 조정되거나 요청이 거부될 수 있습니다. 많은 도메인에서 실제 최소값은 **900초**이고 대체값/기본값은 **86400초**입니다. ADUC에서는 `entryTTL`이 숨겨질 수 있지만 LDP/LDAP 쿼리로 확인할 수 있습니다.
- 개체가 존재하는 동안 방어자는 컴퓨터 개체의 **`msDS-CreatorSID`** 에서 권한이 없는 생성자를 여전히 확인할 수 있습니다. 동적 컴퓨터가 만료되면 해당 개체와 함께 이 귀속 정보도 사라집니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>은밀한 기본 그룹 멤버십

- **동적 보안 그룹**을 만든 다음 사용자의 **`primaryGroupID`** 를 해당 그룹의 RID로 설정하면, **`memberOf`에는 표시되지 않지만** Kerberos/액세스 토큰에서는 인정되는 실질적인 멤버십을 얻을 수 있습니다.<sup>[[1]](#references)</sup>
- TTL이 만료되면 기본 그룹 삭제 보호에도 불구하고 **그룹이 삭제되어**, 사용자의 `primaryGroupID`는 존재하지 않는 RID를 가리키는 손상된 값으로 남고 권한이 어떻게 부여되었는지 조사할 tombstone도 남지 않습니다.
- 보고 결과는 도구에 따라 다릅니다. 일반적으로 **`Get-ADGroupMember` / `net group`** 은 기본 그룹에서 파생된 멤버십을 확인하지만, **`memberOf`** 와 **`Get-ADGroup -Properties member`** 은 확인하지 않습니다. 보다 폭넓은 `primaryGroupID` 악용 기법은 [DCShadow 및 PGID 악용에 관한 다른 페이지](dcshadow.md)를 참조하세요.
- **AdminSDHolder 보호 대상이 아닌** 대상의 경우, 공격자는 동적 그룹 기법에 **`primaryGroupID` 읽기를 거부하는 DACL** (또는 그룹의 `member` 특성)을 결합해 그룹이 만료되기 전에도 여러 LDAP/PowerShell 워크플로에서 연결 관계를 숨길 수 있습니다.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>AdminSDHolder 고아 SID 오염

- **수명이 짧은 동적 사용자/그룹**의 ACE를 **`CN=AdminSDHolder,CN=System,...`** 에 추가합니다. TTL이 만료되면 템플릿 ACL의 SID를 **확인할 수 없게 되어(“알 수 없는 SID”)** , **SDProp(~60분)** 이 해당 고아 SID를 모든 Tier-0 보호 개체에 전파합니다.
- 주체가 사라지고(삭제된 개체 DN도 없음) 포렌식에서 귀속 정보를 확인할 수 없습니다. **새 동적 주체와 AdminSDHolder/권한 있는 ACL에 갑자기 나타나는 고아 SID**를 모니터링하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>증거를 자동 삭제하는 동적 GPO 실행

- 악성 **`gPCFileSysPath`** (예: GPODDITY 방식의 SMB 공유)를 포함하는 **동적 `groupPolicyContainer`** 개체를 만들고, **`gPLink`를 통해** 대상 OU에 연결합니다.
- 클라이언트는 정책을 처리하고 공격자의 SMB에서 콘텐츠를 가져옵니다. TTL이 만료되면 GPO 개체(및 `gPCFileSysPath`)가 사라지고, **끊어진 `gPLink`** GUID만 남아 실행된 페이로드의 LDAP 증거가 제거됩니다.
- 이는 기존 **GPODDITY 방식**의 정리보다 운영상 더 깔끔합니다. 원래 `gPCFileSysPath`를 직접 복구하는 대신, 타이머가 만료되면 AD가 악성 GPC를 자동으로 제거합니다.<sup>[[1]](#references)</sup> 프로토콜 및 도구 세부 정보는 여기서 중복 설명하는 대신 [ACL 지속성 악용](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity)을 참조하세요.

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>일시적인 AD 통합 DNS 리디렉션

- AD DNS 레코드는 **DomainDnsZones/ForestDnsZones**에 있는 **`dnsNode`** 개체입니다. 이를 **동적 개체**로 만들면 호스트를 일시적으로 리디렉션할 수 있습니다(자격 증명 탈취/MITM). 클라이언트는 악성 A/AAAA 응답을 캐시합니다. 이후 레코드는 자동 삭제되어 영역이 깨끗해 보입니다(DNS 관리자의 화면을 새로 고치려면 영역을 다시 불러와야 할 수 있음).
- 탐지: 복제/이벤트 로그를 통해 **`dynamicObject`/`entryTTL`이 포함된 모든 DNS 레코드**에 경고를 설정하세요. 일시적인 레코드는 일반 DNS 로그에 거의 나타나지 않습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>하이브리드 Entra ID 델타 동기화 공백(참고)

- Entra Connect 델타 동기화는 삭제를 감지할 때 **tombstone**에 의존합니다. **온-프레미스 동적 사용자**가 Entra ID와 동기화된 뒤 만료되어 tombstone 없이 삭제되면 델타 동기화는 클라우드 계정을 제거하지 못합니다. 그 결과 **고아 상태의 활성 Entra 사용자**가 남으며, **초기/전체 동기화**를 강제로 실행하거나 클라우드에서 수동으로 정리해야 제거됩니다.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Active Directory의 동적 개체: 은밀한 위협](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [기본 그룹 동작, 보고 및 악용에 관한 탐구](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [TTL 제한 구성](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: 동적 개체 요구 사항](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
