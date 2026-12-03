# <span class="translation-source-anchor" id="ad-cs-certificate-theft"></span>AD CS 인증서 탈취

{{#include ../../../banners/hacktricks-training.md}}

**다음은 훌륭한 연구 자료인 [https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)의 탈취 챕터를 간략히 요약한 내용입니다.**<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="what-can-i-do-with-a-certificate"></span>인증서로 무엇을 할 수 있나요?

인증서를 탈취하는 방법을 살펴보기 전에, 인증서의 용도를 파악하는 방법에 관한 정보를 먼저 확인해 보세요.

```bash
# Powershell
$CertPath = "C:\path\to\cert.pfx"
$CertPass = "P@ssw0rd"
$Cert = New-Object
System.Security.Cryptography.X509Certificates.X509Certificate2 @($CertPath, $CertPass)
$Cert.EnhancedKeyUsageList

# cmd
certutil.exe -dump -v cert.pfx
```

## <span class="translation-source-anchor" id="exporting-certificates-using-the-crypto-apis--theft1"></span>Crypto API를 사용한 인증서 내보내기 – THEFT1

**대화형 데스크톱 세션**에서는 사용자 또는 컴퓨터 인증서와 해당 개인 키를 쉽게 추출할 수 있습니다. 특히 **개인 키를 내보낼 수 있는 경우** 더욱 그렇습니다. `certmgr.msc`에서 인증서로 이동해 마우스 오른쪽 버튼으로 클릭한 다음 `All Tasks → Export`를 선택하면 암호로 보호된 .pfx 파일을 생성할 수 있습니다.<sup>[[1]](#references)</sup>

**프로그래밍 방식**으로는 PowerShell의 `ExportPfxCertificate` cmdlet이나 [TheWover’s CertStealer C# project](https://github.com/TheWover/CertStealer)와 같은 프로젝트를 사용할 수 있습니다. 이러한 도구는 **Microsoft CryptoAPI** (CAPI) 또는 Cryptography API: Next Generation(CNG)을 사용해 인증서 저장소와 상호작용합니다. 이 API는 인증서 저장 및 인증에 필요한 서비스를 포함해 다양한 암호화 서비스를 제공합니다.

그러나 개인 키가 내보내기 불가능으로 설정되어 있으면 CAPI와 CNG는 일반적으로 해당 인증서의 추출을 차단합니다. 이 제한을 우회하려면 **Mimikatz**와 같은 도구를 사용할 수 있습니다. Mimikatz는 해당 API를 패치해 개인 키를 내보낼 수 있도록 `crypto::capi` 및 `crypto::cng` 명령을 제공합니다. 구체적으로 `crypto::capi`는 현재 프로세스의 CAPI를 패치하고, `crypto::cng`는 패치를 위해 **lsass.exe**의 메모리를 대상으로 합니다.

## <span class="translation-source-anchor" id="user-certificate-theft-via-dpapi--theft2"></span>DPAPI를 이용한 사용자 인증서 탈취 – THEFT2

DPAPI에 관한 자세한 정보:


{{#ref}}
../../windows-local-privilege-escalation/dpapi-extracting-passwords.md
{{#endref}}

Windows에서 **인증서의 개인 키는 DPAPI로 보호됩니다**. **사용자 및 컴퓨터 개인 키의 저장 위치**는 서로 다르며, 운영 체제에서 사용하는 암호화 API에 따라 파일 구조도 달라진다는 점을 알아두는 것이 중요합니다. **SharpDPAPI**는 DPAPI 블롭을 복호화할 때 이러한 차이를 자동으로 처리할 수 있는 도구입니다.<sup>[[1]](#references)</sup>

**사용자 인증서**는 주로 레지스트리의 `HKEY_CURRENT_USER\SOFTWARE\Microsoft\SystemCertificates`에 저장되지만, 일부는 `%APPDATA%\Microsoft\SystemCertificates\My\Certificates` 디렉터리에서도 찾을 수 있습니다. 이 인증서에 해당하는 **개인 키**는 일반적으로 **CAPI** 키의 경우 `%APPDATA%\Microsoft\Crypto\RSA\User SID\`에, **CNG** 키의 경우 `%APPDATA%\Microsoft\Crypto\Keys\`에 저장됩니다.

**인증서와 연결된 개인 키를 추출하는** 과정은 다음과 같습니다.

1. 사용자 저장소에서 **대상 인증서를 선택**하고 해당 키 저장소 이름을 가져옵니다.
2. 해당 개인 키를 복호화하는 데 필요한 **DPAPI 마스터 키를 찾습니다** .
3. 일반 텍스트 DPAPI 마스터 키를 사용하여 **개인 키를 복호화합니다** .

**일반 텍스트 DPAPI 마스터 키를 획득**하는 데 다음 방법을 사용할 수 있습니다.

```bash
# With mimikatz, when running in the user's context
dpapi::masterkey /in:"C:\PATH\TO\KEY" /rpc

# With mimikatz, if the user's password is known
dpapi::masterkey /in:"C:\PATH\TO\KEY" /sid:accountSid /password:PASS
```

마스터 키 파일과 개인 키 파일의 복호화 작업을 간소화하려면 [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)의 `certificates` 명령이 유용합니다. 이 명령은 `/pvk`, `/mkfile`, `/password` 또는 `{GUID}:KEY`를 인수로 받아 개인 키와 연결된 인증서를 복호화한 다음 `.pem` 파일을 생성합니다.

```bash
# Decrypting using SharpDPAPI
SharpDPAPI.exe certificates /mkfile:C:\temp\mkeys.txt

# Converting .pem to .pfx
openssl pkcs12 -in cert.pem -keyex -CSP "Microsoft Enhanced Cryptographic Provider v1.0" -export -out cert.pfx
```

## <span class="translation-source-anchor" id="machine-certificate-theft-via-dpapi--theft3"></span>DPAPI를 통한 머신 인증서 탈취 – THEFT3

Windows가 레지스트리의 `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates`에 저장하는 머신 인증서와 관련 개인 키는 `%ALLUSERSPROFILE%\Application Data\Microsoft\Crypto\RSA\MachineKeys` (CAPI의 경우) 및 `%ALLUSERSPROFILE%\Application Data\Microsoft\Crypto\Keys`(CNG의 경우)에 있으며, 머신의 DPAPI 마스터 키를 사용해 암호화됩니다. 이러한 키는 도메인의 DPAPI 백업 키로 복호화할 수 없습니다. 대신 SYSTEM 사용자만 액세스할 수 있는 **DPAPI_SYSTEM LSA 비밀**이 필요합니다.<sup>[[1]](#references)</sup>

수동으로 복호화하려면 **Mimikatz**에서 `lsadump::secrets` 명령을 실행해 DPAPI_SYSTEM LSA 비밀을 추출한 다음, 이 키로 머신 마스터 키를 복호화할 수 있습니다. 또는 앞서 설명한 대로 CAPI/CNG를 패치한 뒤 Mimikatz의 `crypto::certificates /export /systemstore:LOCAL_MACHINE` 명령을 사용할 수 있습니다.

**SharpDPAPI**의 certificates 명령을 사용하면 이 과정을 더 자동화할 수 있습니다. 관리자 권한으로 `/machine` 플래그를 사용하면 SYSTEM 권한으로 상승하고 DPAPI_SYSTEM LSA 비밀을 덤프한 뒤, 이를 사용해 머신 DPAPI 마스터 키를 복호화합니다. 그런 다음 이 일반 텍스트 키를 조회 테이블로 사용해 머신 인증서 개인 키를 복호화합니다.

## <span class="translation-source-anchor" id="finding-certificate-files--theft4"></span>인증서 파일 찾기 – THEFT4

인증서는 파일 공유나 다운로드 폴더처럼 파일 시스템에서 직접 발견되는 경우도 있습니다. Windows 환경을 대상으로 할 때 가장 흔히 접하는 인증서 파일 형식은 `.pfx` 및 `.p12`입니다. 빈도는 낮지만 `.pkcs12` 및 `.pem` 확장자를 가진 파일도 발견됩니다. 주목할 만한 기타 인증서 관련 파일 확장자는 다음과 같습니다.<sup>[[1]](#references)</sup>

- 개인 키는 `.key`,
- 인증서만 포함하는 파일은 `.crt`/`.cer`,
- 인증서나 개인 키가 포함되지 않는 인증서 서명 요청은 `.csr`,
- Java 애플리케이션에서 사용하는 인증서와 개인 키를 담을 수 있는 Java 키스토어는 `.jks`/`.keystore`/`.keys`입니다.

PowerShell이나 명령 프롬프트에서 앞서 언급한 확장자를 검색해 이러한 파일을 찾을 수 있습니다.

PKCS#12 인증서 파일이 발견되고 암호로 보호되어 있다면 [fossies.org](https://fossies.org/dox/john-1.9.0-jumbo-1/pfx2john_8py_source.html)에서 제공하는 `pfx2john.py`를 사용해 해시를 추출할 수 있습니다. 그런 다음 JohnTheRipper를 사용해 암호 크래킹을 시도할 수 있습니다.

```bash
# Example command to search for certificate files in PowerShell
Get-ChildItem -Recurse -Path C:\Users\ -Include *.pfx, *.p12, *.pkcs12, *.pem, *.key, *.crt, *.cer, *.csr, *.jks, *.keystore, *.keys

# Example command to use pfx2john.py for extracting a hash from a PKCS#12 file
pfx2john.py certificate.pfx > hash.txt

# Command to crack the hash with JohnTheRipper
john --wordlist=passwords.txt hash.txt
```

## <span class="translation-source-anchor" id="ntlm-credential-theft-via-pkinit--theft5-unpac-the-hash"></span>PKINIT를 통한 NTLM 자격 증명 탈취 – THEFT5 (해시 언PAC)

제공된 내용은 THEFT5라는 탈취 방식으로 PKINIT를 통해 NTLM 자격 증명을 탈취하는 방법을 설명합니다. 해당 내용을 수동태로 다시 설명하고, 적절한 경우 익명화하여 요약하면 다음과 같습니다.<sup>[[1]](#references)</sup>

Kerberos 인증을 지원하지 않는 애플리케이션에서 NTLM 인증 `MS-NLMP`을 지원하기 위해, KDC는 PKCA를 사용할 때 사용자의 NTLM 단방향 함수(OWF)를 권한 특성 인증서(PAC) 내에 반환하도록 설계되어 있습니다. 구체적으로는 `PAC_CREDENTIAL_INFO` 버퍼에 반환됩니다. 따라서 계정이 PKINIT를 통해 인증하고 티켓 부여 티켓(TGT)을 획득하면, 레거시 인증 프로토콜을 지원하기 위해 현재 호스트에서 TGT로부터 NTLM 해시를 추출할 수 있는 메커니즘이 제공됩니다. 이 과정에는 `PAC_CREDENTIAL_DATA` 구조체의 복호화가 포함됩니다. 이 구조체는 기본적으로 NTLM 평문을 NDR로 직렬화한 표현입니다.

**Kekeo**([https://github.com/gentilkiwi/kekeo](https://github.com/gentilkiwi/kekeo))는 이 특정 데이터가 포함된 TGT를 요청하여 사용자의 NTLM을 가져올 수 있는 도구로 언급됩니다. 이 용도에 사용되는 명령은 다음과 같습니다.

```bash
tgt::pac /caname:generic-DC-CA /subject:genericUser /castore:current_user /domain:domain.local
```

**`Rubeus`** 도 **`asktgt [...] /getcredentials`** 옵션으로 이 정보를 가져올 수 있습니다.

또한 PIN을 가져올 수 있다면 Kekeo가 스마트카드로 보호된 인증서를 처리할 수 있다고 언급하며, 자세한 내용은 [https://github.com/CCob/PinSwipe](https://github.com/CCob/PinSwipe)을 참조합니다. **Rubeus**([https://github.com/GhostPack/Rubeus](https://github.com/GhostPack/Rubeus))도 같은 기능을 지원하는 것으로 나와 있습니다.

이 설명은 PKINIT를 통한 NTLM 자격 증명 탈취 과정과 관련 도구를 개괄하며, PKINIT를 사용해 얻은 TGT에서 NTLM 해시를 가져오는 방법과 이를 지원하는 유틸리티에 초점을 맞춥니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [인증서 소유: Active Directory 인증서 서비스 악용](https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf)

{{#include ../../../banners/hacktricks-training.md}}
