# <span class="translation-source-anchor" id="symlinks-hardlinks-and-file-descriptors"></span>심볼릭 링크, 하드 링크, 파일 디스크립터

{{#include ../../banners/hacktricks-training.md}}

경로는 확인되는 시점에 객체를 가리키며, 열린 파일 디스크립터는 경로명이 바뀐 뒤에도 해당 객체에 대한 참조를 유지합니다. 이 차이로 심볼릭 링크 경쟁 상태, 숨겨진 하드 링크, 삭제된 파일 복구, 상속된 디스크립터 누수를 설명할 수 있습니다. inode와 마운트에 대한 배경은 [파일 시스템, inode 및 복구](filesystem-inodes-and-recovery.md)를 참조하세요.

## <span class="translation-source-anchor" id="inspect-links-and-path-ownership"></span>링크와 경로 소유권 검사

```bash
namei -l /path/to/privileged/input
stat -c '%D %i %h %U:%G %a %n' /path/to/file
readlink -f /path/to/link
find /path/to/tree -type l -ls 2>/dev/null
find /path/to/tree -type f -links +1 -ls 2>/dev/null
```

심볼릭 링크는 경로 확인을 다른 곳으로 돌리고, 하드 링크는 같은 파일 시스템에서 동일한 inode를 가리키는 또 다른 이름입니다. 권한이 있는 작업이 사용자가 쓰기 가능한 디렉터리 안의 예측 가능한 경로를 읽거나 쓴다면, 사용자가 그 경로를 민감한 대상에 연결할 수 있습니다. 최종 파일뿐 아니라 모든 상위 디렉터리의 소유권과 권한을 확인하세요. `fs.protected_symlinks`와 `fs.protected_hardlinks`는 흔한 사용자 간 공격을 줄여 주지만, 임의의 쓰기 가능한 경로를 안전하게 만들지는 않습니다.

권한이 있는 작업이 셸 글로브를 사용해 권한을 변경하는 경우, **명령줄 피연산자**로 확장되는 링크와 나중에 재귀 순회 중 발견되는 링크를 구분하세요. [GNU `chmod`는 명령줄에 지정된 심볼릭 링크의 대상에 적용되지만](https://www.gnu.org/software/coreutils/manual/html_node/chmod-invocation.html), 재귀 작업 중 발견된 심볼릭 링크는 보통 무시합니다. `-R`만으로는 두 경우가 같아지지 않습니다. 실제로 예약된 작업의 실행 계정과 명령, 신뢰할 수 없는 사용자가 글로브에 일치하는 항목을 만들 수 있는지, 설치된 `chmod`의 동작과 옵션, 그리고 제안된 대상에 적용되는 결과적 접근 권한을 검토하세요. 쓰기 가능한 디렉터리나 심볼릭 링크만으로는 권한이 있는 모드 변경이 발생한다고 단정할 수 없습니다. 수동으로 열거하는 동안 링크를 만들거나 작업을 실행하지 말고 스크립트와 경로 메타데이터를 검사하세요.

예약된 권한 보유 프로세스가 무작위처럼 보이는 해시가 파일명에 들어 있어도 출력 경로를 예측 가능하게 만들 수 있습니다. [C의 `rand()`는 동일한 `srand()` 시드에서 같은 수열을 반복합니다](https://man7.org/linux/man-pages/man3/rand.3.html). 여기에는 알려진 실행 시점에서 도출한 시드도 포함됩니다. 작업이 이름을 만들 때 호출자가 수정 가능한 데이터베이스 행도 읽는다면, 행에서 이름으로 이어지는 정확한 알고리즘, 시드와 libc 동작, 예약 일정, 호출자의 행 쓰기 및 디렉터리 생성 권한을 확인하고, 권한 있는 프로세스가 파일을 열기 전에 기존 심볼릭 링크를 놓아둘 수 있는지도 확인하세요. [`fopen(..., "w")`는 확인된 파일을 만들거나 내용을 비웁니다](https://man7.org/linux/man-pages/man3/fopen.3.html). 실제 구현에서 링크 안전성이 보장되는 열기 플래그나 원자적 교체를 사용하는지, 유효 쓰기 계정, 대상 권한, 스티키 디렉터리의 심볼릭 링크 정책도 확인하세요. 예측 가능한 이름이나 쓰기 가능한 행만으로는 조사할 단서일 뿐입니다. 수동으로 열거하는 동안 행을 삽입하거나 작업을 실행하지 말고 코드, 예약 일정, 메타데이터를 검사하세요.

다른 사용자 계정으로 실행되는 파일 변환 서비스를 검토할 때는 호출자가 출력 경로나 확장자를 선택할 수 있는지, 변환기가 기존 출력 심볼릭 링크를 따라가는지 확인하세요. 일부 변환기는 경로명 확장자로 출력 형식을 선택합니다. 허용된 확장자를 가진 링크가 확장자 없는 민감한 대상을 가리킬 수도 있습니다. 사용자 간 쓰기가 성공하려면 서비스에 접근할 수 있고, 호출자가 경로와 링크를 제어할 수 있으며, 변환기가 링크를 출력용으로 열고, 서비스 계정에 쓰기 권한이 있어야 합니다. Linux의 `fs.protected_symlinks=1`은 **스티키 비트가 설정된 모든 사용자 쓰기 가능 디렉터리**에서 다른 사용자의 링크를 따라가는 것을 제한합니다. 일반 사용자 소유 디렉터리의 링크에는 같은 보호를 제공하지 않습니다. 결론을 내리기 전에 확인된 경로와 상위 디렉터리의 소유권을 점검하세요. [calibre의 출력 파일 처리 방식](https://manual.calibre-ebook.com/generated/en/ebook-convert.html)과 [Linux 심볼릭 링크 정책](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/fs.html#protected-symlinks)을 참조하세요.

sudo 실행이 허용된 다운로드 래퍼가 호출자가 선택한 데이터를 가져오면서 호출자가 제어하는 작업 디렉터리를 유지한다면, 동일하게 출력 경로를 검토해야 합니다. 실제 다운로드 프로그램과 선택된 기본 파일 이름, 충돌 처리 또는 기존 심볼릭 링크가 권한이 부여된 쓰기 작업을 다른 곳으로 유도할 수 있는지 점검하세요. URL을 선택하거나 심볼릭 링크가 있다는 사실만으로는 충분하지 않습니다. [Axel은 사용자별 `~/.axelrc` 파일을 문서화하고 있으며](https://github.com/axel-download-accelerator/axel/blob/master/doc/axel.txt), 해당 [예제 구성에는 `default_filename`과 `no_clobber`가 포함되어](https://github.com/axel-download-accelerator/axel/blob/master/doc/axelrc.example), Axel을 사용하는 래퍼는 해당 파일의 출력 이름 설정도 물려받을 수 있습니다. 적용되는 `HOME`을 확인하세요. [sudo는 정책에 따라 HOME을 재설정하거나 유지할 수 있으며](https://man7.org/linux/man-pages/man8/sudo.8.html), 사용자의 `.axelrc`는 권한이 부여된 다운로드 프로그램이 실제로 해당 파일을 읽을 때만 관련이 있습니다. 수동 점검 중에는 다운로드를 시작하지 말고 규칙, 래퍼, 설정 파일 경로와 권한, 최종 출력 이름, 대상 파일 상태를 확인하세요.

sudo 실행이 허용된 ACL 래퍼의 경우, 호출자가 선택한 파일을 검증한 뒤 `setfacl`을 호출하는 방식을 점검하세요. 경로의 문자열 접두부만 확인하고 `..`을 거부해도 허용 디렉터리 안의 심볼릭 링크가 경로를 외부로 연결하는 것을 막을 수 없습니다. `test -f`도 링크를 따라갑니다. 래퍼가 충분한 권한으로 ACL 작업을 수행하는지, 호출자가 링크를 제어하는지, 그리고 결과 ACL이 대상 파일 **및 상위 디렉터리**에 필요한 접근 권한을 부여하는지 확인하세요. 일부 프로그램은 ACL에서 쓰기 권한을 부여받았거나 권한 설정이 느슨한 파일을 거부하므로, ACL 변경만으로 실제 권한 상승 경로가 성립한다고 볼 수는 없습니다.

## <span class="translation-source-anchor" id="review-privileged-writes-into-user-mounted-fuse-filesystems"></span>사용자가 마운트한 FUSE 파일 시스템에 대한 권한 있는 쓰기를 검토하세요

`/etc/fuse.conf`에 활성화된 단독 `user_allow_other` 줄이 있으면, 루트가 아닌 사용자도 FUSE 마운트에 `allow_other` 또는 `allow_root`를 요청할 수 있습니다. 이러한 마운트 옵션을 사용하면 루트 프로세스가 마운트한 사용자가 구현한 파일 시스템에 접근할 수 있습니다. sudo 실행이 허용된 헬퍼가 호출자가 제어하는 작업 디렉터리를 기준으로 비밀 정보가 담긴 로그나 다른 출력을 쓴다면, 해당 디렉터리가 사용자가 마운트한 FUSE 파일 시스템일 수 있는지 검토하세요. 일반 파일 시스템에서 결과 파일이 루트 소유로 보이거나 권한이 `0600`으로 표시되더라도 FUSE 구현은 쓰기 내용을 확인할 수 있습니다.

```bash
grep -n '^[[:space:]]*user_allow_other[[:space:]]*$' /etc/fuse.conf 2>/dev/null
sudo -l
```

이는 정보 유출의 증거가 아니라 **가능성**입니다. 실제 sudo/실행 사용자 ID와 인수, 헬퍼의 출력 경로와 민감한 내용, `/dev/fuse`에 대한 접근 권한, `allow_other` 또는 `allow_root`를 사용한 마운트 성공 여부, 그리고 권한이 부여된 프로세스가 해당 마운트에 진입할 수 있는지 확인하세요. 일상적인 점검 중에는 권한이 부여된 헬퍼를 실행하거나 파일 시스템을 마운트하지 마세요. [libfuse 정책 설명](https://github.com/libfuse/libfuse/blob/master/util/fuse.conf)과 [libfuse 접근 FAQ](https://github.com/libfuse/libfuse/wiki/FAQ#why-dont-other-users-have-access-to-the-mounted-filesystem)를 참조하세요.

## <span class="translation-source-anchor" id="look-for-path-races"></span>경로 경합을 살펴보세요

위험한 패턴은 권한이 부여된 프로그램이 한 경로명을 검사한 다음, 검사 대상 객체에 대한 안전한 참조를 유지하지 않은 채 나중에 같은 경로명을 여는 것입니다. 상위 디렉터리를 제어하는 공격자는 두 작업 사이에 파일이나 심볼릭 링크를 바꿔치기할 수 있습니다. 임시 파일, 타이머로 실행되는 스크립트, 아카이브 추출 및 백업 작업에서도 같은 문제가 발생합니다. 영향을 주장하기 전에 실제 읽기/쓰기 작업과 대상의 권한을 확인하세요.

아카이브 **생성**으로도 서로 다른 사용자 간에 파일이 노출될 수 있습니다. Info-ZIP `zip -r`은 일반적으로 소스 트리 안에 있는 심볼릭 링크를 따라가 대상의 내용을 저장합니다. 반면 `-y`/`--symlinks`는 링크 자체를 저장합니다. 권한이 낮은 사용자가 백업 대상 디렉터리에 링크를 추가할 수 있다면, 실제 아카이버와 옵션, 백업 작업의 읽기 권한 사용자, 그리고 해당 사용자가 생성된 아카이브를 읽을 수 있는지 확인하세요. 소스 디렉터리에 쓰기 권한이 있거나 심볼릭 링크가 있다는 사실만으로 정보 노출이 입증되지는 않습니다. 열거 과정에서 백업을 실행하거나 비밀 내용을 추출하지 말고 링크와 아카이브 메타데이터를 검토하세요. [Info-ZIP 옵션 문서](https://sources.debian.org/src/zip/3.0-3/man/zip.1/#L1638)를 참조하세요.

GNU `tar`의 기본 동작은 다릅니다. 일반적으로 심볼릭 링크를 링크 자체로 저장하지만, 아카이브 생성 시 [`-h` / `--dereference` 옵션은 링크를 따라갑니다](https://www.gnu.org/software/tar/manual/html_node/dereference.html). 권한이 높은 예약 백업 작업에서는 실제 `tar` 호출 방식, `tar`가 입력 경로를 읽기 전에 권한이 낮은 사용자가 해당 경로를 바꿀 수 있는지, 그리고 그 사용자가 생성된 아카이브에 접근할 수 있는지 확인하세요. 쓰기 가능한 스테이징 디렉터리에 있는 임시 체크섬 파일 등의 보조 파일도 이후 `tar -h` 명령에 명시적으로 지정되면 이러한 입력이 될 수 있습니다. 경쟁 조건이 발생하는 시간 범위, 작업의 실행 사용자, 심볼릭 링크 정책, 해당 사용자의 대상 파일 읽기 가능 여부, 아카이브 ACL을 모두 확인해야 합니다. 수동 점검 중에는 파일을 교체하거나 작업을 실행하거나 민감한 아카이브를 풀지 마세요.

권한이 높은 작업이 권한이 낮은 사용자가 교체할 수 있는 아카이브를 읽으면 아카이브 **추출** 과정에서 다른 경계가 노출됩니다. [GNU tar는 슈퍼유저로 실행할 때 일반적으로 아카이브에 기록된 소유권을 복원하며](https://www.gnu.org/software/tar/manual/html_node/Option-Summary.html), 해당 [권한 복원 옵션](https://www.gnu.org/software/tar/manual/html_node/Setting-Access-Permissions.html)은 추출된 파일의 모드 비트에 영향을 줍니다. 실제 추출기와 플래그, 아카이브를 교체할 수 있는 시간 범위, 숫자 형식의 소유자 및 모드 메타데이터, 추출 디렉터리 권한, 정리 작업 후에도 결과에 접근할 수 있는지 검토하세요. root 소유의 SUID 항목은 추출 후에도 해당 모드가 유지되고 대상 마운트 및 프로세스 정책에서 사용자 ID 변경이 허용되는 경우에만 문제가 됩니다. 신뢰할 수 없는 아카이브나 쓰기 가능한 스테이징 경로만으로는 이를 입증할 수 없습니다. 수동 열거 중에 아카이브를 교체하거나 추출하지 말고 작업과 메타데이터를 확인하세요.

추출된 심볼릭 링크는 이후 권한이 높은 비교 작업을 통해 보호된 파일을 노출할 수도 있습니다. [GNU `diff`는 디렉터리를 비교할 때 일반적으로 심볼릭 링크를 따라갑니다](https://www.gnu.org/software/diffutils/manual/html_node/Special-Files.html). 따라서 root 권한으로 신뢰할 수 없는 추출 트리를 대상으로 `diff -r`를 실행하면 링크 대상의 내용을 읽고, 차이가 있는 내용을 출력에 포함할 수 있습니다. 아카이브를 교체할 수 있는지, 비교 작업이 실제로 방문하는 경로에 링크가 연결되는지, 작업 실행 사용자가 대상을 읽을 수 있는지, 그리고 권한이 낮은 사용자가 비교 결과나 오류 로그를 읽을 수 있는지 확인하세요. 링크나 아카이브만으로는 정보 노출이 입증되지 않습니다. 열거 과정에서 비교 작업을 실행하거나 보호된 내용을 읽지 말고 작업, 경로 메타데이터, 로그 권한을 검토하세요.

호스트 측에서 반복 전송을 수행하면 신뢰할 수 없는 아카이브 항목이 이후의 출력 경로가 될 수 있습니다. 권한이 더 높은 작업이 신뢰 수준이 낮은 컨테이너에서 아카이브를 복사하고, 다음 전송의 대상 파일명과 같은 이름의 심볼릭 링크를 추출한 다음 같은 경로에 기록하면, 이후 쓰기 작업이 링크 대상에 도달할 수 있습니다. 아카이브 멤버 이름과 대상, 추출 플래그 및 디렉터리, 추출기가 실제로 해당 링크를 그대로 두는지, 전송 구현이 기존 대상 링크를 처리하는 방식, 그리고 호스트 작업의 유효 쓰기 사용자 ID를 확인하세요. [GNU tar 문서에서는 추출 시 기존 파일과 심볼릭 링크를 처리하는 방법을 설명합니다](https://www.gnu.org/software/tar/manual/html_section/extract-options.html); [최신 버전에서는 OpenSSH scp가 기본적으로 SFTP를 사용합니다](https://man.openbsd.org/scp.1). 따라서 모든 `scp` 버전이 링크를 따라 쓰는 것으로 가정하지 말고, 설치된 전송 동작을 확인하세요. 컨테이너에서 보이는 `scp` 프로세스나 쓰기 가능한 아카이브만으로는 호스트의 압축 해제 및 이후 쓰기가 입증되지 않습니다. 열거 과정에서 조작된 아카이브를 전송하거나 압축을 풀지 말고 작업과 경로의 메타데이터를 살펴보세요.

Ansible의 [`synchronize` 모듈](https://docs.ansible.com/projects/ansible/latest/collections/ansible/posix/synchronize_module.html)은 rsync를 감싸며, `copy_links: true`는 심볼릭 링크 대신 링크가 가리키는 대상을 복사합니다. 예약된 백업의 경우, 권한이 더 낮은 사용자가 정확한 소스 트리 안에 링크를 만들 수 있는지, 동기화 사용자 ID가 링크 대상에 접근할 수 있는지, 그리고 그 사용자가 결과로 생성된 사본이나 아카이브를 읽을 수 있는지 확인하세요. 플레이북, 링크 위치, 실행 사용자 ID, 출력 권한이 모두 맞아야 합니다. 쓰기 가능한 업로드 디렉터리나 `copy_links` 설정만으로는 검토 단서에 불과합니다. 링크를 만들거나 작업을 실행하지 말고 메타데이터와 플레이북을 살펴보세요.

## <span class="translation-source-anchor" id="inspect-open-descriptors"></span>열린 파일 디스크립터 살펴보기

```bash
ls -l /proc/<PID>/fd 2>/dev/null
lsof -p <PID> 2>/dev/null
lsof +L1 2>/dev/null
```

프로세스는 파일이 삭제되거나 이름이 바뀐 뒤에도 파일에 대한 접근 권한을 유지할 수 있습니다. 권한이 높은 프로세스가 Unix 소켓을 통해 파일 디스크립터를 전달할 수도 있고, close-on-exec 설정이 없으면 `execve()` 이후에도 의도치 않게 디스크립터를 열어 둘 수 있습니다. `/proc/<PID>/fd` 대상에서 민감한 파일, 삭제된 파일, 컨테이너 안에서 보이는 호스트 경로, 예상치 못한 소켓을 확인하세요. 다른 프로세스의 파일 디스크립터를 역참조할 때는 커널 접근 검사가 적용됩니다. 심볼릭 링크가 보인다고 해서 그 내용을 읽을 수 있다는 보장은 없습니다.

사용자 지정 SUID 헬퍼는 보호된 경로를 열고 유효 UID를 낮춘 뒤에도 파일 디스크립터를 열린 상태로 둘 수 있습니다. 그 후 프로세스가 자신을 덤프 가능 상태로 설정하면 `/proc/<PID>/fd`의 소유권과 접근 권한이 달라질 수 있습니다. 정확한 자격 증명 전환, [`PR_SET_DUMPABLE`](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html), procfs/ptrace 정책, 대상 파일 모드를 검토하세요. 디스크립터 경로를 다시 열면 접근할 수 없는 **상위 디렉터리**를 우회할 수 있지만, 호출자가 읽을 수 없는 파일에 대한 접근은 여전히 실패할 수 있습니다. 디스크립터 대상이 보이거나 SUID 비트가 설정되어 있다는 사실만으로는 정보 노출이 입증되지 않습니다.

충돌 아티팩트는 별도의 조사 단서입니다. 코어 덤프에는 더 높은 권한으로 읽은 데이터를 포함해 프로세스 메모리가 담길 수 있습니다. Ubuntu에서는 [Apport가 일반적으로 보고서를 `/var/crash`에 저장합니다](https://documentation.ubuntu.com/project/contributors/debugging/apport/). 다른 시스템에서는 다른 `core_pattern` 핸들러나 systemd 저장소를 사용할 수 있습니다. 일상적인 열거 중에는 보고서 경로, 소유자, 모드, 읽기 권한만 확인하세요. 관련 프로세스가 덤프 가능 상태였고, 충돌 처리기가 민감한 바이트를 보존했으며, 현재 사용자가 해당 보고서에 접근할 수 있는 경우에만 읽을 수 있는 보고서가 의미가 있습니다. 수동 열거의 일환으로 헬퍼를 충돌시키거나 덤프 파일의 압축을 풀지 마세요. SUID 및 덤프 생성 조건은 [`core(5)`](https://man7.org/linux/man-pages/man5/core.5.html)를 참조하세요.

서비스에서 상속된 파일 디스크립터를 사용하는 경우, 셸 리디렉션이나 `/proc/self/fd/<N>`을 시도하기 전에 실행 체인과 디스크립터 번호를 검토하세요. 파일이 삭제되었지만 여전히 열려 있다면, [삭제된 파일 복구](filesystem-inodes-and-recovery.md#deleted-file-recovery-through-open-fds)를 통해 증거를 보존하거나 콘텐츠를 복구할 수 있습니다. 프로세스 수준의 초기 분류를 위해 [프로세스 열거 및 서비스 경로](../processes-crontab-systemd-dbus/process-enumeration-and-service-paths.md)를 계속 살펴보세요.
{{#include ../../banners/hacktricks-training.md}}
