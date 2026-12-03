# <span class="translation-source-anchor" id="databases-and-secret-material-on-linux-hosts"></span>Linux 主机上的数据库与机密材料

{{#include ../../banners/hacktricks-training.md}}

数据库和应用程序凭据通常存放在其所支持的服务附近。测试某个账户能否读取数据或执行特权操作之前，先梳理进程、本地套接字或端口、配置文件和凭据文件。

## <span class="translation-source-anchor" id="locate-local-data-services-and-credentials"></span>查找本地数据服务和凭据

```bash
ss -lntup
ss -lnx
ps -eo user,pid,args | grep -E '[m]ysqld|[m]ariadbd|[p]ostgres|[r]edis-server|[m]ongod'
find /etc /opt /var/www /home -type f \( -name '*.env' -o -name '*config*' -o -name '.my.cnf' -o -name '.pgpass' \) -ls 2>/dev/null | head -100
```

检查可读取的应用程序配置、部署文件、服务环境文件和备份，查找连接字符串或密钥。数据库进程的 Unix 套接字可能采用与其 TCP 监听器不同的访问规则。数据库权限不同于操作系统权限：找回的数据库密码仅授予分配给该数据库账户的角色权限，除非另有证据证明存在其他途径。在 PostgreSQL 中，行级安全策略可以对某个角色隐藏记录，而拥有策略管理权限的角色可以更改此视图；应区分数据访问和策略管理。请参阅针对 [MySQL/MariaDB](../../network-services-pentesting/pentesting-mysql.md)、[PostgreSQL](../../network-services-pentesting/pentesting-postgresql.md) 和 [Redis](../../network-services-pentesting/6379-pentesting-redis.md) 的服务专用指南。

另一个账户主目录中可读取的自动化脚本可能嵌有凭据，即使文件名没有提到密码。例如，Python 脚本可以启动 `su`，并通过 [`pexpect.sendline`](https://pexpect.readthedocs.io/en/latest/api/pexpect.html) 将明文传给密码提示；[`su`](https://man7.org/linux/man-pages/man1/su.1.html) 仍会执行其身份验证策略。在将其视为账户切换之前，请确认当前用户可以遍历该目录并读取确切的脚本，明文确实是目标账户的密码，并且该凭据仍然有效。即使脚本无法成功运行，其文本仍可能泄露机密。被动输出应显示路径和权限，而不打印凭据值或尝试登录。

可读取的 SQLite 应用程序数据库可能包含用户名和密码哈希，而无需运行任何数据库监听服务。在将哈希视为离线审计线索之前，先检查其架构和文件权限。找回的应用程序密码只有在另行确认重复使用后，才能用于访问操作系统账户或本地管理面板；哈希格式或用户名匹配并不能证明密码被重复使用。

Apache OFBiz 可以在 `runtime/data/derby/<database>/` 下使用嵌入式 Derby 数据库。Derby 的 `service.properties` 文件标示数据库目录；其同级的 `seg0` 目录存放表文件。查看整个数据库目录的权限，然后再检查 `USER_LOGIN` 等应用程序记录。可读取的标记并不能证明表可读、密码可以找回，或应用程序凭据可用于 Unix 账户。避免在常规枚举输出中包含数据库内容和密码哈希。请参阅 [Derby 数据库目录文档](https://db.apache.org/derby/docs/10.4/devguide/cdevdvlp40724.html)和 [OFBiz 登录 API](https://nightlies.apache.org/ofbiz/stable/javadoc/org/apache/ofbiz/common/login/LoginServices.html)。

TeamCity 会将服务器数据存放在可配置的数据目录下（通常为 `.BuildServer`）。检查 `config/projects/<project>/pluginData/ssh_keys`、`config/database.properties`、使用嵌入式 HSQLDB 时的 `system/buildserver.*`，以及 `backup/TeamCity_Backup_*.zip` 的权限。上传的 SSH 密钥和其他安全设置可能经过加密，因此仅凭路径可读并不能证明私钥可用。数据库或备份可能包含应用程序用户和密码哈希；要将其用于 Unix 账户，还需要另外证明密码被重复使用。枚举时记录路径和访问权限，不要输出密钥、哈希或数据库行。参阅 TeamCity 的[数据目录](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html)、[SSH 密钥](https://www.jetbrains.com/help/teamcity/ssh-keys-management.html)和[备份](https://www.jetbrains.com/help/teamcity/manual-backup-and-restore.html)文档。

Duplicati 备份服务器将配置保存在`Duplicati-server.sqlite`中。其数据目录可能位于服务账户的主目录、`/var/lib/Duplicati`或容器卷中，而`--server-datafolder`或`DUPLICATI_HOME`可以更改该目录。可读取的数据库是重要线索，因为其中可能包含连接凭据和服务器签名材料；不过，较新的安装可能会加密敏感字段并限制目录访问。应结合实际服务器账户以及任何已认证的 UI 或 ServerUtil 访问，核对其权限。如果该服务器以 root 身份运行，且将主机的`/`挂载到其容器中，那么经授权的备份恢复和作业钩子可以越过主机文件系统边界；仅凭回环监听器或数据库文件名并不能证明已取得控制权。旧版本基于随机数的登录行为不应套用到当前版本；当前版本采用不同的[身份验证模型](https://docs.duplicati.com/technical-details/server-authentication-model)。有关特定版本的详情，请参阅 Duplicati 的[服务器数据库](https://docs.duplicati.com/database-and-storage/the-server-database)和[ServerUtil](https://docs.duplicati.com/duplicati-programs/command-line-interface-cli-1/serverutil)文档。

对于 PostgreSQL，检查`pg_policies`和`pg_class.relrowsecurity`，以区分查询结果经过筛选与记录缺失。更改或禁用策略需要相应的表所有权或管理权限。即使应用程序账户没有这些权限，另行泄露的维护账户也可能拥有这些权限。未经过身份验证的 Redis 监听器是另一项独立发现：在将其视为机密来源之前，请确认它是否仅绑定到回环地址，以及保护模式或 ACL 是否限制了当前连接。

## <span class="translation-source-anchor" id="read-systemd-credentials-from-a-compromised-service"></span>读取已遭入侵服务的 systemd 凭据

服务可以通过`LoadCredential=`、`LoadCredentialEncrypted=`、`ImportCredential=`或`SetCredentialEncrypted=`接收凭据。systemd 管理器会读取或解密源凭据，并向该单元提供一份独立的只读副本。以该单元的`User=`或`DynamicUser=`身份运行的代码可以读取交付的文件，即使它无法读取由 root 所有的源文件或解密存储的密文。这意味着可以访问该单元的凭据，而非所有服务的凭据。<sup>[[1]](#references)</sup>挂载命名空间还可以进一步隔离各单元的凭据目录。<sup>[[2]](#references)</sup>

在**受影响服务的上下文内部**打开 shell，使用`$CREDENTIALS_DIRECTORY`枚举凭据名称，而不输出其值。对于系统服务，该目录通常为`/run/credentials/<unit>`，但用户服务也可以使用此环境变量。<sup>[[1]](#references)</sup> `systemd-creds list`会报告名称、大小和安全状态。确认范围并获得授权后，`systemd-creds cat <credential-name>`可读取选定的某个值；应针对凭据预定的服务进行验证，而不要想当然地认为它赋予了主机权限。<sup>[[3]](#references)</sup>

```bash
printf 'credential directory: %s\n' "${CREDENTIALS_DIRECTORY:-unset}"
systemd-creds list
# Inspect only names and permissions if the variable is set:
[ -n "${CREDENTIALS_DIRECTORY:-}" ] && find "$CREDENTIALS_DIRECTORY" -maxdepth 1 -type f -printf '%f %m %u\n'
```

有关单元文件和进程环境的发现方法，请参阅[Linux 后渗透](../post-exploitation/#systemd-stored-credentials-in-unit-files-environment)。

## <span class="translation-source-anchor" id="review-key-and-token-stores"></span>检查密钥和令牌存储位置

```bash
find /home /root -maxdepth 4 -type f \( -name 'id_*' -o -name '*.ppk' -o -name '*.p12' -o -name '*.pfx' -o -name '*.kdb' -o -name '*.kdbx' -o -name '*.gpg' -o -name '.git-credentials' \) -ls 2>/dev/null
find /home /root -maxdepth 4 -type d -name '.gnupg' -ls 2>/dev/null
printenv SSH_AUTH_SOCK KRB5CCNAME GNUPGHOME 2>/dev/null
```

SSH 私钥、代理套接字、Kerberos 缓存、GPG 密钥环或 PKCS#12 捆绑包，只有在当前用户能够访问，且任何必需的密码短语或策略允许使用时才有用。首先检查所有权和权限。[用户和会话](../user-information/user-and-session-triage.md)、[Linux AD](../user-information/linux-active-directory.md)和[后期利用](../post-exploitation/README.md)页面说明了相应的访问途径。Git 历史记录、旧备份和 Shell 历史记录也可能在当前配置清理后仍保留机密信息。即使工作树为空，只要能够读取 `.git` 目录，其中仍可能留存已删除的源代码和先前提交的凭据；请检查访问权限并手动审查历史记录，不要在自动化枚举期间将其全部转储出来。

`/boot` 下可读取的启动映像也是一种归档线索。[Initramfs 启动脚本和复制的辅助程序](https://manpages.debian.org/testing/initramfs-tools-core/initramfs-tools.7.en.html)可能包含自定义逻辑，用于 向 [`cryptsetup --key-file=-`](https://manpages.debian.org/testing/cryptsetup-bin/cryptsetup.8.en.html)提供密钥。检查映像的访问权限，并且只在经授权的离线副本中审查相关的启动脚本和辅助程序。嵌入其中或由其导出的磁盘解锁密码短语，并不自动等同于 Unix 账户密码：在将其视为账户权限转换之前，请确认辅助程序的输入、实际启动路径，以及凭据是否被单独复用。常规枚举不应解包映像、执行其辅助程序或输出候选密钥。

Vault CLI [通常会将其身份验证令牌缓存于 `~/.vault-token`](https://developer.hashicorp.com/vault/docs/commands/token-helper)，但自定义令牌辅助程序也可能将其存储在其他位置。可读取的路径只能作为凭据线索：在推断可访问任何秘密引擎之前，请先验证令牌是否有效以及其策略。对于[Vault SSH 一次性密码](https://developer.hashicorp.com/vault/docs/secrets/ssh/one-time-ssh-passwords)，令牌必须获准为某个角色签发凭据，且该角色的用户和 CIDR 范围必须包含目标账户和主机；该主机还必须配置 SSH 验证辅助程序，并接受登录。角色名称为 `root` 或仅有令牌文件，都不能证明拥有 root 访问权限。被动枚举应报告文件路径，而不应读取令牌或请求一次性密码。

[KeePass 1.x 使用 `.kdb`，而 KeePass 2.x 使用 `.kdbx`](https://keepass.info/help/v2/version.html)。应将匹配的文件名视为可能的加密密码库，因为其他产品也可能使用 `.kdb` 后缀。即使密码库可读，没有所需的主密码或密钥文件也无法查看其中的条目；作为附件存储的 SSH 密钥是另一条线索，必须验证其主机访问权限。[KeePass 接受任意文件（包括图像）作为密钥文件](https://keepass.info/help/base/keys.html)，但在独立确认其用途、所有必需的主密钥组件以及任何更高权限账户的登录之前，附近的文件都只能算候选文件。

支持归档中可能同时包含 KeePass 密码库和进程内存转储。对于[2.54 之前的 KeePass 2.x，CVE-2023-32784](https://nvd.nist.gov/vuln/detail/CVE-2023-32784)可能使主密码能够从相应的转储中恢复；仅有加密密码库或无关的转储并不足以恢复密码。请手动检查归档条目和访问权限，常规枚举期间不要批量提取或输出机密信息。PuTTY 私钥可能以 `.ppk` 文件形式出现，也可能作为密码库条目中的 `PuTTY-User-Key-File` 文本出现；请分别确认密钥对应的账户、加密情况以及目标主机是否接受该密钥。

可读取的 `.har` HTTP 归档可以保留浏览器请求和响应，包括身份验证标头、Cookie 和表单字段。它可能直接保存，也可能位于支持附件中。先确认所有权和访问权限，再检查相关条目；仅凭文件名无法证明其中包含可复用的凭据。自动化枚举应列出归档路径，但不要打印捕获的值。[Microsoft Edge 文档](https://learn.microsoft.com/en-us/microsoft-edge/devtools/network/reference#save-all-network-requests-to-a-har-file)介绍了导出敏感数据的选项。

对于加密的数据库备份，在得出结论之前，应核实可读取的归档、可访问的私钥材料以及是否需要密码短语。在获得授权的情况下，恢复受保护密钥的密码短语与检查解密后的备份数据是两个独立的手动步骤。数据库 `root` 凭据并不等同于 Unix `root` 凭据；若要验证这两个账户是否复用了密码，必须另行获得授权。Web 应用中的文件系统信任边界也可能暴露拥有这些材料的账户；请参阅 [Django 文件缓存审查](../../network-services-pentesting/pentesting-web/django.md#cache-manipulation-to-rce)。

容器 root 和主机 root 是不同的身份。在容器内成为 root 后才能读取的私有 SSH 密钥，如果主机接受该密钥，或可用于验证主机账户身份；但密钥文件名或公钥注释并不能证明拥有访问权限。同样，在带时间戳的密码更改记录旁发现自定义密码生成器，只能作为手动分析线索：以时间为种子的非加密安全生成器可能对应较小的候选种子范围，但时区、时钟精度、库的行为以及之后的密码更改都会影响还原结果。仅在获得授权时验证候选凭据；不要将生成的候选值当作已确认的密码。

如果名义上属于特权用户的主目录具有可遍历权限，且文件权限允许，容器内的服务账户可能能够读取其中旧的配置脚本。嵌入的应用管理员密码只是凭据暴露的线索，并不意味着可以访问主机 root：请确认脚本和凭据是否仍在使用、该值属于哪个账户，以及是否有独立的主机账户仍接受相同密码。被动枚举期间，记录文件路径和访问权限，但不要打印秘密，也不要尝试通过主机身份验证。

如果可读取的 `.p12` 或 `.pfx` 证书包的密码暴露在应用配置中，可使用 `openssl pkcs12 -info -in bundle.p12 -noout` 检查。如果证书包包含可导出的私钥，`openssl pkcs12 -in bundle.p12 -nocerts -nodes -out extracted.key`会以未加密的形式写出该密钥。请妥善保护输出文件，并在分析后将其删除；恢复出的密钥只能用于与之实际匹配的服务或密文。仅有证书包并不意味着其中的私钥可用于其他应用。


## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [systemd.exec — 凭据](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec)
- [2] [系统和服务凭据](https://systemd.io/CREDENTIALS/)
- [3] [systemd-creds](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)
{{#include ../../banners/hacktricks-training.md}}
