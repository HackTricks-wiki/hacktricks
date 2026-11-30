# <span class="translation-source-anchor" id="databases-and-secret-material-on-linux-hosts"></span>Linux 호스트의 데이터베이스 및 비밀 정보

{{#include ../../banners/hacktricks-training.md}}

데이터베이스 및 애플리케이션 자격 증명은 지원하는 서비스 가까이에 있는 경우가 많습니다. 계정이 데이터를 읽거나 권한이 높은 작업을 실행할 수 있는지 테스트하기 전에 프로세스, 로컬 소켓 또는 포트, 구성 및 자격 증명 파일을 파악하세요.

## <span class="translation-source-anchor" id="locate-local-data-services-and-credentials"></span>로컬 데이터 서비스 및 자격 증명 찾기

```bash
ss -lntup
ss -lnx
ps -eo user,pid,args | grep -E '[m]ysqld|[m]ariadbd|[p]ostgres|[r]edis-server|[m]ongod'
find /etc /opt /var/www /home -type f \( -name '*.env' -o -name '*config*' -o -name '.my.cnf' -o -name '.pgpass' \) -ls 2>/dev/null | head -100
```

읽을 수 있는 애플리케이션 설정 파일, 배포 파일, 서비스 환경 파일, 백업에서 연결 문자열이나 키를 찾으세요. DB 프로세스의 Unix 소켓에는 TCP 리스너와 다른 접근 규칙이 적용될 수 있습니다. 데이터베이스 권한은 OS 권한과 다릅니다. 복구한 DB 암호로 부여되는 권한은 다른 경로가 입증되지 않는 한 해당 DB 계정에 할당된 역할에 한정됩니다. PostgreSQL에서는 행 수준 보안 정책으로 특정 역할에서 레코드를 숨길 수 있으며, 정책 관리 권한이 있는 역할은 그 조회 결과를 바꿀 수 있습니다. 데이터 접근과 정책 관리를 구분하세요. [MySQL/MariaDB](../../network-services-pentesting/pentesting-mysql.md), [PostgreSQL](../../network-services-pentesting/pentesting-postgresql.md), [Redis](../../network-services-pentesting/6379-pentesting-redis.md)에 관한 서비스별 가이드를 참조하세요.

다른 계정의 홈 디렉터리에 있는 읽기 가능한 자동화 스크립트에는 파일명에 암호가 언급되지 않더라도 자격 증명이 들어 있을 수 있습니다. 예를 들어 Python 스크립트가 `su`를 실행하고 [`pexpect.sendline`](https://pexpect.readthedocs.io/en/latest/api/pexpect.html)을 사용해 암호 프롬프트에 리터럴 값을 전달할 수 있습니다. [`su`](https://man7.org/linux/man-pages/man1/su.1.html)는 여전히 자체 인증 정책을 적용합니다. 현재 사용자가 해당 디렉터리를 탐색하고 정확한 스크립트를 읽을 수 있는지, 리터럴 값이 대상 계정의 암호로 쓰이도록 지정된 것인지, 계정 전환으로 간주하기 전에 해당 자격 증명이 여전히 유효한지 확인하세요. 스크립트의 텍스트에 비밀이 노출되는 데 스크립트가 성공적으로 실행될 필요는 없습니다. 수동 확인 출력에는 값을 출력하거나 로그인을 시도하지 말고 경로와 권한만 표시해야 합니다.

읽을 수 있는 SQLite 애플리케이션 데이터베이스에는 수신 대기 중인 데이터베이스 서비스가 없어도 사용자 이름과 암호 해시가 들어 있을 수 있습니다. 해시를 오프라인 감사의 단서로 보기 전에 스키마와 파일 권한을 확인하세요. 복구한 애플리케이션 암호로 OS 계정이나 로컬 관리자 패널에 접근할 수 있는 것은 암호 재사용이 별도로 확인된 경우뿐입니다. 해시 형식이나 일치하는 사용자 이름만으로는 암호 재사용이 입증되지 않습니다.

Apache OFBiz는 `runtime/data/derby/<database>/` 아래에 임베디드 Derby 데이터베이스를 둘 수 있습니다. Derby의 `service.properties` 파일은 데이터베이스 디렉터리를 표시하며, 그와 같은 수준의 `seg0` 디렉터리에는 테이블 파일이 들어 있습니다. `USER_LOGIN` 같은 애플리케이션 레코드를 살펴보기 전에 데이터베이스 디렉터리 전체의 권한을 확인하세요. 표시 파일을 읽을 수 있다고 해서 테이블도 읽을 수 있거나, 암호를 복구할 수 있거나, 애플리케이션 자격 증명이 Unix 계정에서 작동한다는 뜻은 아닙니다. 일상적인 열거 출력에 데이터베이스 내용과 암호 해시를 포함하지 마세요. [Derby 데이터베이스 디렉터리 문서](https://db.apache.org/derby/docs/10.4/devguide/cdevdvlp40724.html)와 [OFBiz 로그인 API](https://nightlies.apache.org/ofbiz/stable/javadoc/org/apache/ofbiz/common/login/LoginServices.html)를 참조하세요.

TeamCity는 설정 가능한 데이터 디렉터리(흔히 `.BuildServer`) 아래에 서버 데이터를 보관합니다. `config/projects/<project>/pluginData/ssh_keys`, `config/database.properties`, 임베디드 HSQLDB를 사용하는 경우 `system/buildserver.*`, 그리고 `backup/TeamCity_Backup_*.zip`의 권한을 확인하세요. 업로드된 SSH 키와 기타 보안 설정은 암호화되어 있을 수 있으므로, 경로를 읽을 수 있다는 사실만으로 사용 가능한 개인 키가 있다고 단정할 수 없습니다. 데이터베이스나 백업에는 애플리케이션 사용자와 암호 해시가 들어 있을 수 있습니다. 이를 Unix 계정에 사용하려면 암호 재사용에 대한 별도의 근거가 필요합니다. 열거 중에는 키, 해시 또는 데이터베이스 행을 출력하는 대신 경로와 접근 권한을 기록하세요. TeamCity의 [데이터 디렉터리](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html), [SSH 키](https://www.jetbrains.com/help/teamcity/ssh-keys-management.html), [백업](https://www.jetbrains.com/help/teamcity/manual-backup-and-restore.html) 문서를 참조하세요.

Duplicati 백업 서버는 `Duplicati-server.sqlite`에 설정을 보관합니다. 데이터 디렉터리는 서비스 계정의 홈 디렉터리, `/var/lib/Duplicati` 또는 컨테이너 볼륨 아래에 있을 수 있으며, `--server-datafolder`나 `DUPLICATI_HOME`으로 경로를 바꿀 수 있습니다. 읽을 수 있는 데이터베이스는 연결 자격 증명과 서버 서명 자료가 들어 있을 수 있으므로 중요한 단서지만, 최신 설치에서는 민감한 필드를 암호화하고 디렉터리 접근을 제한할 수 있습니다. 데이터베이스의 권한을 실제 서버 계정 및 인증된 UI나 ServerUtil 접근과 대조하세요. 해당 서버가 컨테이너에 호스트의 `/`를 마운트한 상태로 root 권한으로 실행되는 경우, 승인된 백업 복원과 작업 후크를 통해 호스트 파일 시스템 경계를 넘을 수 있습니다. 루프백 리스너나 데이터베이스 파일 이름만으로 제어 권한이 입증되지는 않습니다. 구버전의 nonce 기반 로그인 동작이 현재 버전에도 적용된다고 가정하지 마세요. 현재 버전은 다른 [인증 모델](https://docs.duplicati.com/technical-details/server-authentication-model)을 사용합니다. 버전별 세부 정보는 Duplicati의 [서버 데이터베이스](https://docs.duplicati.com/database-and-storage/the-server-database) 및 [ServerUtil](https://docs.duplicati.com/duplicati-programs/command-line-interface-cli-1/serverutil) 문서를 참조하세요.

PostgreSQL에서는 `pg_policies`와 `pg_class.relrowsecurity`를 확인해 쿼리 결과가 필터링된 것인지 레코드가 없는 것인지 구분하세요. 정책을 변경하거나 비활성화하려면 적절한 테이블 소유권 또는 관리자 권한이 필요합니다. 별도로 유출된 유지보수 계정에는 애플리케이션 계정에는 없는 권한이 있을 수 있습니다. 인증되지 않은 Redis 리스너도 별개의 발견 사항입니다. 이를 비밀 정보의 출처로 보기 전에 리스너가 루프백에만 바인딩되는지, 보호 모드나 ACL이 현재 연결을 제한하는지 확인하세요.

## <span class="translation-source-anchor" id="read-systemd-credentials-from-a-compromised-service"></span>손상된 서비스에서 systemd 자격 증명 읽기

서비스는 `LoadCredential=`, `LoadCredentialEncrypted=`, `ImportCredential=` 또는 `SetCredentialEncrypted=`를 통해 자격 증명을 받을 수 있습니다. systemd 관리자는 원본을 읽거나 복호화한 뒤, 유닛에 별도의 읽기 전용 사본을 제공합니다. 해당 유닛의 `User=` 또는 `DynamicUser=`로 실행되는 코드는 root 소유 원본을 읽거나 저장된 암호문을 복호화할 수 없더라도 전달된 파일을 읽을 수 있습니다. 이는 해당 유닛의 자격 증명에 대한 접근이지, 모든 서비스의 자격 증명에 대한 접근은 아닙니다.<sup>[[1]](#references)</sup> 마운트 네임스페이스를 사용하면 각 유닛을 서로의 자격 증명 디렉터리로부터 추가로 격리할 수 있습니다.<sup>[[2]](#references)</sup>

영향받은 서비스 컨텍스트 **내부의 셸에서** `$CREDENTIALS_DIRECTORY`를 사용해 값을 출력하지 않고 자격 증명 이름을 열거하세요. 시스템 서비스의 디렉터리는 보통 `/run/credentials/<unit>`이지만, 사용자 서비스에서도 환경 변수를 사용할 수 있습니다.<sup>[[1]](#references)</sup> `systemd-creds list`는 이름, 크기, 보안 상태를 보고합니다. 범위와 권한을 확인한 뒤 `systemd-creds cat <credential-name>`으로 선택한 값 하나를 읽을 수 있습니다. 해당 자격 증명이 호스트 권한을 부여한다고 가정하지 말고, 원래 용도인 서비스에서 유효성을 확인하세요.<sup>[[3]](#references)</sup>

```bash
printf 'credential directory: %s\n' "${CREDENTIALS_DIRECTORY:-unset}"
systemd-creds list
# Inspect only names and permissions if the variable is set:
[ -n "${CREDENTIALS_DIRECTORY:-}" ] && find "$CREDENTIALS_DIRECTORY" -maxdepth 1 -type f -printf '%f %m %u\n'
```

unit 파일 및 프로세스 환경 변수 탐색에 대해서는 [Linux 포스트 익스플로잇](../post-exploitation/#systemd-stored-credentials-in-unit-files-environment)을 참조하세요.

## <span class="translation-source-anchor" id="review-key-and-token-stores"></span>키 및 토큰 저장소 검토

```bash
find /home /root -maxdepth 4 -type f \( -name 'id_*' -o -name '*.ppk' -o -name '*.p12' -o -name '*.pfx' -o -name '*.kdb' -o -name '*.kdbx' -o -name '*.gpg' -o -name '.git-credentials' \) -ls 2>/dev/null
find /home /root -maxdepth 4 -type d -name '.gnupg' -ls 2>/dev/null
printenv SSH_AUTH_SOCK KRB5CCNAME GNUPGHOME 2>/dev/null
```

현재 사용자가 접근할 수 있고 필요한 암호문구나 정책이 사용을 허용하는 경우에만 SSH private key, agent socket, Kerberos cache, GPG keyring 또는 PKCS#12 bundle이 유용합니다. 먼저 소유권과 권한을 확인하세요. [사용자 및 세션](../user-information/user-and-session-triage.md), [Linux AD](../user-information/linux-active-directory.md), [포스트 익스플로잇](../post-exploitation/README.md) 페이지에서 이에 해당하는 접근 경로를 설명합니다. Git history, 오래된 백업, shell history에도 실제 설정을 정리한 뒤 비밀 정보가 남아 있을 수 있습니다. 읽을 수 있는 `.git` 디렉터리에는 작업 트리가 비어 있더라도 삭제된 소스 코드와 이전에 커밋된 자격 증명이 보존될 수 있습니다. 접근 권한을 확인하고 history를 수동으로 검토하세요. 자동 열거 중에 내용을 덤프하지 마세요.

`/boot` 아래에서 읽을 수 있는 boot image도 살펴볼 만한 아카이브입니다. [Initramfs boot scripts and copied helpers](https://manpages.debian.org/testing/initramfs-tools-core/initramfs-tools.7.en.html)에는 [`cryptsetup --key-file=-`](https://manpages.debian.org/testing/cryptsetup-bin/cryptsetup.8.en.html)에 키를 제공하는 사용자 지정 로직이 포함될 수 있습니다. 이미지의 접근 권한을 확인하고, 권한이 부여된 오프라인 복사본에서 관련 boot script와 helper만 검토하세요. 내장되었거나 파생된 디스크 잠금 해제 암호문구가 자동으로 Unix 계정 암호가 되는 것은 아닙니다. 이를 계정 전환으로 간주하기 전에 helper의 입력, 실제 boot 경로, 별도의 자격 증명 재사용 여부를 확인하세요. 정기적인 열거 중에는 이미지를 압축 해제하거나 helper를 실행하거나 후보 키를 출력하지 마세요.

Vault CLI는 [일반적으로 인증 토큰을 `~/.vault-token`에 캐시합니다](https://developer.hashicorp.com/vault/docs/commands/token-helper). 하지만 사용자 지정 token helper는 토큰을 다른 곳에 저장할 수 있습니다. 읽을 수 있는 경로는 자격 증명이 있을 가능성을 보여주는 단서일 뿐입니다. secret engine에 접근할 수 있다고 추론하기 전에 토큰의 유효성과 정책을 확인하세요. [Vault SSH 일회용 암호](https://developer.hashicorp.com/vault/docs/secrets/ssh/one-time-ssh-passwords)를 사용하려면, 토큰에 의도한 계정과 호스트가 포함된 사용자 및 CIDR을 지정하는 role에 대한 자격 증명을 발급할 권한이 있어야 합니다. 해당 호스트에는 SSH verification helper도 설정되어 있어야 하며 로그인을 허용해야 합니다. role에서 `root`를 지정하거나 토큰 파일이 있다는 사실만으로는 root 접근이 입증되지 않습니다. 수동적 열거에서는 OTP를 요청하거나 토큰을 읽지 말고 파일 경로만 기록해야 합니다.

[KeePass 1.x는 `.kdb`를 사용하고 KeePass 2.x는 `.kdbx`를 사용합니다](https://keepass.info/help/v2/version.html). 다른 제품에서도 `.kdb` 접미사를 사용할 수 있으므로 일치하는 파일 이름은 암호화된 vault일 가능성이 있는 것으로 취급하세요. 필요한 master password 또는 key file 없이는 읽을 수 있는 vault의 항목을 확인할 수 없습니다. 첨부 파일로 저장된 SSH key는 별도의 단서이며, 호스트 접근 여부를 검증해야 합니다. [KeePass는 이미지를 포함한 임의의 파일을 key file로 허용합니다](https://keepass.info/help/base/keys.html). 하지만 근처에 있는 파일은 역할, 필요한 모든 master-key 구성 요소, 더 높은 권한의 계정 로그인이 각각 독립적으로 확인되기 전까지 후보일 뿐입니다.

지원 아카이브에는 KeePass vault와 프로세스 메모리 덤프가 모두 들어 있을 수 있습니다. [2.54 이전 KeePass 2.x에서는 CVE-2023-32784](https://nvd.nist.gov/vuln/detail/CVE-2023-32784)로 인해 해당 vault에 대응하는 덤프에서 master password를 복구할 가능성이 있습니다. 암호화된 vault만 있거나 관련 없는 덤프만 있는 경우는 충분하지 않습니다. 정기적인 열거 중에는 대량으로 압축을 풀거나 비밀 정보를 출력하지 말고, 아카이브 항목과 접근 권한을 수동으로 확인하세요. PuTTY private key는 `.ppk` 파일 또는 vault 항목 내 `PuTTY-User-Key-File` 텍스트로 나타날 수 있습니다. 해당 키의 대상 계정, 암호화 여부, 허용되는 호스트를 각각 확인하세요.

읽을 수 있는 `.har` HTTP archive에는 인증 헤더, 쿠키, form field를 포함한 브라우저 요청과 응답이 보존될 수 있습니다. 파일을 직접 저장했거나 지원 첨부 파일 안에 저장했을 수 있습니다. 먼저 소유권과 접근 권한을 확인한 다음, 관련 항목만 검토하세요. 파일 이름만으로 재사용 가능한 자격 증명이 있다고 단정할 수는 없습니다. 자동 열거에서는 캡처된 값을 출력하지 말고 archive 경로만 나열해야 합니다. [Microsoft Edge 문서](https://learn.microsoft.com/en-us/microsoft-edge/devtools/network/reference#save-all-network-requests-to-a-har-file)에서 민감한 데이터의 내보내기 옵션을 설명합니다.

암호화된 데이터베이스 백업의 경우, 결론을 내리기 전에 읽을 수 있는 archive, 접근 가능한 private-key 자료, 암호문구 요구 사항을 서로 대조하세요. 권한이 있는 경우, 보호된 키의 암호문구 복구와 복호화된 백업 데이터 검사는 별도로 수동으로 수행해야 합니다. 데이터베이스의 `root` 자격 증명은 Unix의 `root` 자격 증명이 아닙니다. 두 계정에서 암호를 재사용하는지는 별도로 권한을 받아 검증해야 합니다. 웹 애플리케이션의 파일 시스템 신뢰 경계로 인해 이러한 자료의 소유 계정이 노출될 수도 있습니다. [Django 파일 캐시 검토](../../network-services-pentesting/pentesting-web/django.md#cache-manipulation-to-rce)를 참조하세요.

컨테이너 root와 호스트 root는 서로 다른 ID입니다. 컨테이너 내부에서 root가 된 뒤에만 읽을 수 있는 private SSH key로 호스트 계정에 인증할 수는 있지만, 키 파일 이름이나 공개 키 주석만으로 그 접근이 입증되지는 않습니다. 마찬가지로 타임스탬프가 있는 암호 변경 기록 옆에서 발견한 사용자 지정 암호 생성기는 수동 분석을 위한 단서일 뿐입니다. 시간값을 seed로 사용하는 비암호학적 생성기의 경우 후보 seed 범위가 좁을 수 있지만, 시간대, 시계 정밀도, 라이브러리 동작, 이후 암호 변경 여부가 재구성에 영향을 줍니다. 권한이 있는 경우에만 후보 자격 증명을 검증하세요. 생성된 후보를 확인된 암호로 간주하지 마세요.

컨테이너 내부의 서비스 계정은 디렉터리에 접근할 수 있고 파일 권한이 허용하는 경우, 명목상 권한이 높은 홈 디렉터리의 오래된 provisioning script를 읽을 수 있습니다. 내장된 애플리케이션 관리자 암호는 자격 증명 노출 가능성을 보여주는 단서일 뿐, 호스트 root 접근을 의미하지는 않습니다. script와 자격 증명이 실제로 사용 중이었는지, 해당 값이 어느 계정에 속하는지, 별도의 호스트 계정에서 여전히 같은 암호를 허용하는지 확인하세요. 수동적 열거 중에는 비밀 정보를 출력하거나 호스트 인증을 시도하지 말고 파일 경로와 접근 권한을 기록하세요.

읽을 수 있는 `.p12` 또는 `.pfx` bundle에 애플리케이션 설정의 암호가 노출되어 있다면 `openssl pkcs12 -info -in bundle.p12 -noout`으로 검사하세요. bundle에 내보낼 수 있는 private key가 포함된 경우 `openssl pkcs12 -in bundle.p12 -nocerts -nodes -out extracted.key`는 암호화되지 않은 키를 기록합니다. 출력 파일을 안전하게 보호하고 분석이 끝나면 제거하세요. 복구한 키는 실제로 일치하는 서비스나 ciphertext에만 사용하세요. bundle이 있다고 해서 그 private key가 다른 애플리케이션에도 유용한 것은 아닙니다.


## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [systemd.exec — 자격 증명](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec)
- [2] [시스템 및 서비스 자격 증명](https://systemd.io/CREDENTIALS/)
- [3] [systemd-creds](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)
{{#include ../../banners/hacktricks-training.md}}
