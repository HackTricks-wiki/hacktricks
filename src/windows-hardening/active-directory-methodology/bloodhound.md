# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound 및 기타 Active Directory 열거 도구

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> 참고: 이 페이지에서는 Active Directory 관계를 **열거**하고 **시각화**하는 데 유용한 주요 유틸리티를 소개합니다. 은밀한 **Active Directory Web Services(ADWS)** 채널을 통한 수집은 위의 참고 자료를 확인하세요.

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer)(Sysinternals)는 다음 기능을 제공하는 고급 **AD 뷰어 및 편집기**입니다.

* 디렉터리 트리를 GUI로 탐색
* 개체 특성 및 보안 설명자 편집
* 오프라인 분석을 위한 스냅샷 생성 및 비교

### <span class="translation-source-anchor" id="quick-usage"></span>빠른 사용법

1. 도구를 실행하고 도메인 자격 증명을 사용해 `dc01.corp.local`에 연결합니다.
2. `File ➜ Create Snapshot`을 통해 오프라인 스냅샷을 생성합니다.
3. `File ➜ Compare`를 사용해 두 스냅샷을 비교하고 권한 변경 사항을 확인합니다.

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon)은 도메인에서 다양한 아티팩트(ACL, GPO, 트러스트, CA 템플릿 등)를 추출하고 **Excel 보고서**를 생성합니다.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound(그래프 시각화)

[BloodHound](https://github.com/SpecterOps/BloodHound)는 그래프 이론을 사용해 온프레미스 AD, Entra ID 및 OpenGraph를 통해 수집한 추가 공격 표면 데이터에서 숨겨진 권한 관계를 밝혀냅니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>배포(Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>수집기

* `SharpHound.exe` / `Invoke-BloodHound` – 네이티브 또는 PowerShell 버전
* `RustHound-CE` – Linux, macOS 및 Windows용 크로스 플랫폼 CE 수집기
* `NetExec --bloodhound` – Linux에서 LDAP 기반으로 빠르게 수집
* `AzureHound` – Entra ID 열거
* **SoaPy + BOFHound** – ADWS 수집(위의 링크 참조)

> BloodHound CE `v8+`에서는 OpenGraph 도입과 함께 수집기 출력 형식이 변경되었습니다. 기존 BloodHound 또는 이전 CE 설치 버전에서 업그레이드한 후에는 데이터를 가져오기 전에 최신 수집기를 사용해 검색을 다시 실행하세요.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>일반적인 SharpHound 모드

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

수집기는 BloodHound GUI에서 수집하는 JSON을 생성합니다.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>도메인에 가입되지 않은 Windows 호스트에서 SharpHound 실행

운영자 VM이 대상 도메인에 가입되어 있지 않다면 DNS가 DC를 가리키도록 설정하고, **네트워크 전용** 셸을 시작한 뒤 DC의 `SYSVOL`/`NETLOGON`에 접근할 수 있는지 확인하고 원격 도메인을 대상으로 수집합니다:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

이는 도메인에 가입시키지 않아야 하는 폐기 가능한 점프 박스나 운영자 워크스테이션에서 유용합니다.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Linux/macOS에서 크로스 플랫폼 수집

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

Windows가 아닌 호스트에서 CE 호환 출력을 원한다면 `RustHound-CE`를 기본 선택지로 사용하면 좋습니다.<sup>[[2]](#references)</sup> LDAP 유효성 검사나 스프레이에 이미 `NetExec`을 사용 중이며 그래프를 빠르게 가져오고 싶다면 편리합니다. 비 AD 데이터 세트의 경우 [ShareHound](../../network-services-pentesting/pentesting-smb/README.md)와 같은 수집기를 사용해 BloodHound OpenGraph를 확장할 수 있습니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder(OpenGraph 경로 우선순위 지정)

그래프가 너무 커서 수동으로 탐색하기 어려울 때 [ADPathFinder](https://github.com/NetSPI/AD-PathFinder)는 BloodHound CE/OpenGraph 위에서 작동합니다. 한 주체가 한 대상에 도달할 수 있는지만 묻는 대신, 권한이 낮은 여러 사용자와 컴퓨터에서 가치가 높은 개체까지의 최단 경로를 계산하고, 동일한 엣지를 재사용하는 경로를 그룹화하며, 가장 먼저 개선해야 할 공통 병목 지점을 드러냅니다.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

`MSSQLHound` 및 `ConfigManBearPig` 데이터를 가져오면 하나의 발견 사항이 [AD CS](ad-certificates.md), [MSSQL AD 악용](abusing-ad-mssql.md), [SCCM 공격 경로](sccm-management-point-relay-sql-policy-secrets.md)를 아우르므로 각각을 별개의 단서로 남겨 두지 않아도 됩니다.<sup>[[4]](#references)</sup> 공통 경로 예시:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- 각 엣지에서 **실효 보안 컨텍스트**를 추적하세요. 일반 사용자 계정에서 시작했더라도 한 번의 전환이 권한 있는 도메인 ID로 실행되는 순간 경로는 도메인에 치명적인 위협이 됩니다.
- 그룹화된 발견 사항은 **병목 지점 개선**에 적합합니다. SQL 가장 권한, 연결된 서버 신뢰, 인증서 템플릿 악용 경로 또는 SCCM 할당을 하나만 제거해도 여러 최단 경로를 한 번에 없앨 수 있습니다.
- **그래프 컨텍스트**를 고려해 "중간" 등급 발견 사항의 우선순위를 다시 정하세요. SMB 서명 비활성화, WebClient 노출, 위임 설정 오류 또는 NTLM 릴레이가 가능한 SQL 서버는 침해된 노드에서 Domain Admins, Domain Controllers, CA 또는 SCCM 사이트 서버로 이어지는 경로가 있다면 더 높은 우선순위를 부여해야 합니다.
- `NTDS.dit` 출력과 hashcat potfile도 있다면 `--pwd`를 사용해 크랙된 암호를 BloodHound 속성과 대조할 수 있습니다. 이를 통해 일반적인 암호 재사용과 권한이 있거나 Kerberoast 대상이거나 AS-REP roast 대상이거나 경로상 중요한 계정의 크랙된 자격 증명을 빠르게 구분할 수 있습니다.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>권한 및 로그온 권한 수집

Windows **토큰 권한** (예: `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`)은 DACL 검사를 우회할 수 있으므로 도메인 전체에서 이를 매핑하면 ACL만 사용하는 그래프에서 놓치는 로컬 LPE 경로를 드러낼 수 있습니다. **로그온 권한** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` 및 이에 대응하는 `SeDeny*` 항목)은 토큰이 생성되기도 전에 LSA에서 적용되며, 거부 권한이 우선 적용되므로 횡적 이동(RDP/SMB/예약 작업/서비스 로그온)을 실질적으로 제한합니다.<sup>[[3]](#references)</sup>

가능하면 **수집기를 상승된 권한으로 실행**하세요. UAC는 대화형 관리자에 대해 필터링된 토큰을 생성하고(`NtFilterToken` 사용), 민감한 권한을 제거하며 관리자 SID를 거부 전용으로 표시합니다. 상승되지 않은 셸에서 권한을 열거하면 가치가 높은 권한이 보이지 않으며 BloodHound가 해당 엣지를 가져오지 못합니다.<sup>[[3]](#references)</sup>

이제 서로 보완적인 SharpHound 수집 전략 두 가지를 사용할 수 있습니다:<sup>[[3]](#references)</sup>

- **GPO/SYSVOL 파싱(은밀하고 낮은 권한으로 수행):**
  1. LDAP를 통해 GPO를 열거하고(`(objectCategory=groupPolicyContainer)`) 각 `gPCFileSysPath`를 읽습니다.
  2. SYSVOL에서 `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf`를 가져와 권한/로그온 권한 이름을 SID에 매핑하는 `[Privilege Rights]` 섹션을 파싱합니다.
  3. OU/사이트/도메인의 `gPLink`를 통해 GPO 링크를 확인하고, 연결된 컨테이너의 컴퓨터를 나열한 다음 해당 권한을 그 컴퓨터에 연결합니다.
  4. 장점: 일반 사용자 계정으로도 조용히 수행할 수 있습니다. 단점: GPO를 통해 적용된 권한만 확인할 수 있어 로컬에서 변경된 설정은 놓칩니다.

- **LSA RPC 열거(탐지되기 쉽지만 정확함):**
  - 대상 시스템의 로컬 관리자 권한이 있는 컨텍스트에서 로컬 보안 정책을 열고, 각 권한/로그온 권한에 대해 `LsaEnumerateAccountsWithUserRight`를 호출하여 RPC를 통해 할당된 주체를 열거합니다.
  - 장점: 로컬에서 설정되었거나 GPO 외부에서 설정된 권한도 확인할 수 있습니다. 단점: 네트워크 트래픽이 많이 발생하고 모든 호스트에 대한 관리자 권한이 필요합니다.

**이러한 엣지를 통해 드러나는 악용 경로 예:** `CanRDP` ➜ 사용자에게 `SeBackupPrivilege`도 있는 호스트 ➜ 필터링된 토큰을 피하기 위해 권한 상승 셸 시작 ➜ 백업 의미 체계를 이용해 제한적인 DACL에도 불구하고 `SAM` 및 `SYSTEM` 하이브 읽기 제한적인 DACL에도 불구하고 ➜ 데이터를 반출하고 `secretsdump.py`를 오프라인으로 실행해 로컬 Administrator의 NT 해시를 복구한 뒤 측면 이동/권한 상승에 사용합니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>BloodHound로 Kerberoasting 우선순위 지정

그래프 컨텍스트를 활용해 Kerberoasting 대상을 좁힙니다:

1. ADWS 호환 수집기로 한 번 수집한 뒤 오프라인에서 작업합니다:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. ZIP을 가져오고, 침해된 주체를 소유 대상으로 표시한 다음 기본 제공 쿼리(*Kerberoast 가능한 사용자*, *도메인 관리자까지의 최단 경로*)를 실행해 관리자/인프라 권한이 있는 SPN 계정을 찾습니다.
3. 영향 범위를 기준으로 SPN의 우선순위를 정하고, 크래킹 전에 `pwdLastSet`, `lastLogon` 및 허용된 암호화 유형을 검토합니다.
4. 선택한 티켓만 요청해 오프라인으로 크래킹한 다음, 새 액세스 권한으로 BloodHound를 다시 쿼리합니다:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r)는 **그룹 정책 개체**를 열거하고 잘못된 구성을 찾아냅니다.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/)은 Active Directory의 **상태 점검**을 수행하고 위험도 점수가 포함된 HTML 보고서를 생성합니다.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [BloodHound Community Edition v8, OpenGraph와 함께 출시: Active Directory 및 Entra ID를 넘어선 ID 공격 경로](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [ACL을 넘어서: BloodHound로 Windows 권한 상승 경로 매핑하기](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: BloodHound CE에서 OpenGraph 공격 경로 매핑](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
