# <span class="translation-source-anchor" id="local-web-and-authentication-services"></span>本地 Web 与身份验证服务

{{#include ../../banners/hacktricks-training.md}}

Linux shell 提供了从主机侧查看 Web 和身份验证服务的视角：进程参数、监听器、单元文件、配置、日志以及仅限本地访问的接口。利用这些信息，将可访问的服务与其实际使用的账户和文件关联起来。

## <span class="translation-source-anchor" id="map-the-local-web-stack"></span>梳理本地 Web 服务栈

```bash
ss -lntup
ps -eo user,pid,args | grep -E '[a]pache|[n]ginx|[p]hp-fpm|[j]enkins'
systemctl list-units --type=service --state=running 2>/dev/null
find /etc/apache2 /etc/httpd /etc/nginx -maxdepth 3 -type f 2>/dev/null | head -80
```

检查虚拟主机名称、文档根目录、代理路由、上传目录、PHP 执行设置，以及包含凭据的配置文件。可通过代理或 SSH 隧道访问仅在回环地址上监听的服务。要针对本地监听器测试指定的虚拟主机，请发送预期的 `Host` 标头，或使用正确地址和端口的 `curl --resolve`。虚拟主机枚举还可能发现默认响应中未显示的名称。在将可写上传目录视为代码执行途径之前，请检查 Apache 是否允许 `.htaccess` 覆盖设置，以及上传路径是否能够执行 PHP。已部署的 JavaScript 源映射可能会泄露源代码路径或客户端机密；将找回的值视为线索，并验证其实际权限。有关 Web 专项检查，请参阅 [Apache](../../network-services-pentesting/pentesting-web/apache.md) 和 [Nginx](../../network-services-pentesting/pentesting-web/nginx.md)。

对于使用 [mpm-itk](https://mpm-itk.sesse.net/) 的 Apache，启用的 `AssignUserID` 可以让虚拟主机以不同的用户和组身份运行。如果低权限账户可以在该主机的 `DocumentRoot` 中写入脚本，请检查是否存在可访问的路由会以指定身份实际执行该脚本。确认已加载该模块，并检查生效的虚拟主机配置（包括基于表达式的身份覆盖）、目录的写入和搜索权限、脚本处理程序以及监听器访问权限。仅有被突出显示的指令或可写目录，并不能证明可以跨用户执行代码。

通过 Web 服务器公开的主目录，即使实时的 `.ssh` 目录是私有的，也可能泄露 SSH 身份文件的备份归档。例如，[Nostromo 的 `homedirs_public` 设置](https://www.nazgul.ch/dev/nostromo_man.html)会选择从用户主目录中提供服务的子目录。仅命中归档路径只是一个线索：请核实服务器的实际映射、本地可读性或 HTTP 授权、归档内容、私钥口令，以及相应账户是否确实接受该密钥。日常主机枚举时，不要解压归档或输出密钥材料。

可读取的高权限本地 Web 应用备份，即使其线上源代码无法访问，也可能揭示身份验证和文件读取逻辑。依赖备份中的信息之前，请先将其与已部署的服务进行比较。尤其值得审查这样一种 Cookie：它通过加密由调用方控制的文本、随后拼接的机密和角色标志来构造；如果应用使用确定性的 ECB 分块，并会针对给定文本返回新的 Cookie， 而后又按未转义的分隔符拆分解密后的值，则更应仔细检查。[NIST 解释了 ECB 独立且可重复的分块映射方式](https://csrc.nist.gov/news/2022/proposal-to-revise-sp-800-38a)；这一特性可用于比较选择输入，但它本身并不会授予更高角色。请确认实际运行的路由、会话前提条件、确切的解析器和数据流、服务身份，以及独立的特权操作或文件读取路径。被动盘点应报告备份元数据和监听器归属，而不读取归档内容或发送身份验证探测。

同样的源码审查方法也适用于特权**非 HTTP**环回服务，例如自定义的 SSH 后端接口。如果可访问的源代码备份显示某条命令接受调用方指定的文件路径，请检查其身份验证门槛、路径解析方式，以及它是否会在打开文件前验证解析后的文件仍位于预期目录之下。在 Go 中，[`filepath.Join`](https://pkg.go.dev/path/filepath#Join)会规范化路径，但不会强制确保路径包含关系。确认备份与当前运行的构建版本相符、监听器可访问、低权限账户能够使用该命令，并且进程能够读取目标文件；持有可读取的 SSH 密钥属于单独的登录策略问题。报告源代码归档路径和服务归属，但不要将归档内容或密钥解压到自动化输出中。

即使网站启用了身份验证，监听 TCP 环回地址的 PHP-FPM 池也可能被其他本地账户访问。[PHP 警告称，能够连接到 FastCGI 的客户端可以控制请求设置，包括 `auto_prepend_file`](https://www.php.net/manual/en/install.fpm.php)。检查池的 `listen` 和 `listen.allowed_clients` 设置，并结合实际监听器、工作进程 UID、现有脚本路径，以及任何 `security.limit_extensions` 或 `php_admin_value` 限制进行审查。池配置文件的 `env[...]` 指令中可能包含凭据，因此自动化盘点应报告文件路径，而非文件内容。仅凭配置文件或端口不能证明存在跨用户执行路径；协议详情请参阅 [FastCGI 指南](../../network-services-pentesting/9000-pentesting-fastcgi.md)。

对于特权本地 API，除了代码执行，也要追踪授权机制。低权限账户可更改的数据库角色可能会解锁某个 API 路由，但接下来的边界取决于该路由的实现方式。例如，将请求 JSON 合并到 JavaScript 对象后调用 [`child_process.exec`](https://nodejs.org/api/child_process.html)，应审查是否存在 [从原型污染到代码执行的数据流](../../pentesting-web/deserialization/nodejs-proto-prototype-pollution/prototype-pollution-to-rce.md)。验证实际使用的合并库及其版本、输入验证、可访问的路由、进程身份和子进程选项；仅凭由 root 所有的 Node 监听器或易受攻击的依赖项名称，都只能作为线索。

基于文件的 CMS 存储可能会在常规 `.php` 配置文件之外保存管理员密码验证值。例如，站点的 `data/database.js` 或 `data/settings/pass.php`。手动审查前请检查文件的所有权和可读性，并避免将哈希值写入自动化共享输出。可恢复的应用程序密码与 Unix 账户属于不同的权限边界：请针对具体账户及允许的身份验证方式，验证所声称的密码复用情况。

应用程序的身份验证控制器也可能在源代码中直接包含明文登录密码，而非将其存放在配置文件中。如果低权限用户能够读取已部署的控制器，请在本地审查其中的身份验证比对逻辑，并确保任何密码值都不会出现在共享的枚举输出中。在声称存在本地权限提升之前，请确认该代码路径处于活动状态、密码对该应用程序有效，并且另一个更高权限的 Unix 账户确实接受同一密码。控制器文件名本身只能作为审查线索。

Dolibarr 会在 `htdocs/conf/conf.php` 中存储数据库连接设置，包括 `dolibarr_main_db_pass`（[配置参考](https://wiki.dolibarr.org/index.php/Configuration_file)）。可读取的文件只能作为凭据线索；只有另行验证账户密码复用，或发现其他数据库权限，才能据此认定存在本地权限提升。先检查权限，并避免在自动化输出中打印该值。

GitLab Linux 软件包的配置文件通常是 `/etc/gitlab/gitlab.rb`，但部署中也可能在其他位置保留可读取的副本。[GitLab 文档说明](https://docs.gitlab.com/omnibus/settings/smtp/)，该文件可能包含 `gitlab_rails['smtp_password']`， 不过，加密的 SMTP 设置可能会将密码保存在明文文件之外。将可读取的配置视为凭据线索：确认配置当前处于启用状态、凭据仍有效，并且某个具体的高权限账户接受该凭据，然后再声称存在密码复用。另外，[在执行 `gitlab-ctl reconfigure` 期间，GitLab 会以 root 身份将 `gitlab.rb` 作为 Ruby 代码运行](https://docs.gitlab.com/omnibus/settings/configuration/)；可写的活动配置文件或被包含的 `from_file` 文件，必须确实存在特权重新配置路径，才能认定为代码执行问题。配置预览可能会暴露凭据值，因此应将其输出视为敏感信息，并改为分享路径和权限。

自托管的 Mattermost 安装可能会将 `SqlSettings.DataSource` 保存在 `/opt/mattermost/config/config.json` 中；[Mattermost 文档同时说明](https://docs.mattermost.com/deployment-guide/server/troubleshooting)了这一常见路径，以及将活动配置改存于数据库中的部署方式。可读取的文件可能会暴露应用程序数据库凭据，但这并不能证明拥有数据库访问权限或 Unix root 权限。请验证活动配置的来源、数据库角色的实际权限、是否另行获取了应用程序密码，以及该密码能否用于某个具体的高权限 Unix 账户。Mattermost 的密码哈希格式可能随版本而异；枚举期间应记录配置路径和访问元数据，不要打印连接字符串或查询数据库。

```bash
curl -i -H 'Host: admin.example.local' http://127.0.0.1:8080/
ffuf -w wordlist.txt -u http://127.0.0.1:8080/ -H 'Host: FUZZ.example.local' -fs 1234 # replace 1234 with the default response size
grep -R 'sourceMappingURL' /var/www /opt 2>/dev/null | head
```

将虚拟主机结果与默认响应大小或其他稳定基线进行比较筛选，避免每个猜测的名称看起来都有效。只有在源映射确实已部署或可通过其他方式读取时，它才有用。

反向代理可能会改变应用程序信任的客户端标头。应比较直连请求和经代理的请求，再判断 `X-Forwarded-For`、`X-Forwarded-Host` 或类似标头是否能证明调用方身份。应一并检查代理和应用程序配置。

如果 PHP 将 `$_SERVER['HTTP_X_FORWARDED_FOR']` 复制到传给 [`system()`](https://www.php.net/manual/en/function.system.php) 的字符串中，请检查可访问的请求路径是否允许调用方提供标头，以及 shell 元字符是否会原样进入该字符串。在命令开头嵌入类似 `sudo iptables` 的命令，**并不**意味着后续以 shell 分隔的命令也会以 root 身份运行；除非另有有效的 sudo 规则允许提权，否则这些命令会以 Web 工作进程的身份运行。在声称存在 root 提权路径之前，应确认工作进程的身份、`sudo -l` 授权的具体内容及其认证要求，以及命令参数的边界。在例行主机枚举期间，应检查源代码和策略，不要发送注入探测请求。

## <span class="translation-source-anchor" id="privileged-loopback-apis-after-a-web-foothold"></span>取得 Web 立足点后的特权环回 API

即使本地 HTTP 服务只监听 `127.0.0.1`，Web 进程的 shell 仍可调用这些服务。在报告中提及的易受攻击 Control Web Panel 版本中，账户仪表板以托管用户身份运行，而位于 `https://127.0.0.1:2302` 的用户 API 则以 root 身份运行。其 `/v1/restoredatabase/` POST 路由省略了访问令牌检查，并将 `file` 字段传入 `shell_exec('mysql ... < ' . $file)`。因此，从托管用户的立足点出发，`file` 中的 shell 分隔符会以 root 身份执行。确认路由的访问门控和实际 API 进程身份；仅绑定到环回地址并不等于经过身份验证。获取这一立足点的一种方法，请参阅[重定向后的 PHP 执行](../../pentesting-web/login-bypass/#php-execution-after-redirect)。报告的漏洞已在 CWP 1.29 中彻底修复。<sup>[[1]](#references)</sup>

```bash
curl -sk 'https://127.0.0.1:2302/v1/restoredatabase/' \
  --data-urlencode 'file=/dev/null ; id > /tmp/root-proof ; echo'
```

同一 API 还存在一个独立的身份验证门控漏洞：`access_token()` 会将提供的令牌插入`WHERE authorization_code='$access_token' AND client_id='$user'`。带有预期列且过期时间在未来的 `UNION` 行，可以在令牌检查中通过，同时注释掉原有的客户端 ID 条件。这会解锁受保护的路由，例如 `/v1/newpass/`；在该路由中，原始的 `user` 会被追加到由 root 拥有的 `passwd` shell 命令中。令牌注入绕过了门控；但命令执行仍取决于第二个注入点。请参阅[SQL 注入身份验证绕过](../../pentesting-web/login-bypass/#sql-injection-authentication-bypass)。<sup>[[1]](#references)</sup>

对于披露的六列门控，注入的令牌可以提供一个未来的过期时间，并抑制其余谓词；这种列结构仅适用于该版本。<sup>[[1]](#references)</sup>

```sql
' UNION SELECT 'a','x','c','d','2099-01-01 00:00:00','f' -- -
```

另有一个无需令牌的 `/v1/user_panel_dashboard/` 路由，会将 `user` 插入 `oauth_clients` 查询中。这是利用 API 的 MySQL root 连接进行的盲数据库读取，**不是**以 root 身份执行操作系统命令：MySQL 服务器以操作系统用户 `mysql` 的身份运行。当被查询的表为空时，使用[常量派生表计时探测](../../pentesting-web/sql-injection/#exploiting-time-based-sqli)，可以避免因缺少行而无法获得延迟。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="login-credentials-in-access-logs"></span>访问日志中的登录凭据

如果应用使用 `GET` 提交登录表单，用户名和密码可能会成为请求 URI 中的查询参数。`POST` 请求也可以包含查询字符串；使用 `POST` 并不能隐藏意外放入 URI 的秘密，其中也包括在不相关表单字段中输入的密码。当配置格式使用 `%r` 时，[Apache 常见访问日志中的请求行](https://httpd.apache.org/docs/2.4/logs.html)会记录方法和 URI，包括其中的查询字符串。因此，有权读取这些日志的账户（例如在某些 Linux 系统上属于 `adm` 组的账户）可能会发现凭据线索。检查实际的日志格式和权限，然后确认该值确实是秘密、该账户接受它，并且它能跨越权限边界。不要假定请求正文已被记录，也不要将候选值复制到共享输出中。

只检查有权限读取的访问日志，并避免在共享命令输出中暴露凭据值。较长的请求行中也可能包含引荐来源网址和用户代理，因此短行筛选可能会隐藏真正相关的请求。Apache、httpd 和 Nginx 常见的访问日志位置分别为 `/var/log/apache2/access.log`、`/var/log/httpd/access_log` 和 `/var/log/nginx/access.log`。轮转日志中可能包含较早的凭据。[通过 LFI 访问日志文件](../../pentesting-web/file-inclusion/README.md#read-access-logs-to-harvest-get-based-auth-tokens-token-replay)是获取同一数据的另一种途径。

应用程序的身份验证日志也可能暴露因登录失败而被意外输入到**用户名**字段中的密码。首先确认日志可读，且其格式会记录提交的用户名；仅在本地检查一小段相关内容，不要将疑似凭据复制到共享输出中。看起来像密码的用户名只是线索，并不能证明它是有效密码或具有更高权限。在声称发生权限转换之前，请确认目标账户，并核实凭据是否在特定服务或 Unix 账户之间复用。

如果由其他身份运行的定时客户端会向某个端点提交凭据，那么可写的 Web 登录处理程序值得单独审查。请确认对**正在使用的**处理程序具有写入权限、客户端实际的运行计划和请求路径、它发送的是谁的凭据，以及该应用密码是否也独立地适用于权限更高的操作系统账户。仅凭可写页面或定时进程本身，无法证明发生了这种权限转换。被动盘点应报告路径权限和作业元数据，不应修改处理程序或收集密码。

启用 FTP 事件日志记录后，Suricata 的 EVE JSON 日志也可以记录 FTP `USER` 和 `PASS` 命令及其 `command_data`。在查看本地一小段相关内容之前，请先检查 `/var/log/suricata/eve*.json*` 是否可读，包括轮转或压缩后的文件。可读取的 EVE 文件仅是线索：请确认其中记录了 FTP 事件、数据包含可用凭据，并且这些凭据跨越了权限边界。避免在共享的枚举输出中打印 `command_data`。Suricata 的文档介绍了[FTP 事件字段](https://docs.suricata.io/en/suricata-8.0.2/output/eve/eve-json-format.html)以及[EVE 轮转和文件名变体](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-output.html)。

## <span class="translation-source-anchor" id="generated-apache-configuration-and-piped-logs"></span>生成的 Apache 配置和管道日志

[remco](https://github.com/HeavyHorst/remco)可以监视键值后端，将模板渲染到 Apache 配置文件中，并运行重新加载命令。请检查正在运行的 remco 进程身份、配置的模板来源和目标位置、所监视的键前缀，以及后端值是否被直接插入 Apache 指令（例如 `ServerName`）中。本地后端监听器本身并不能证明当前用户可以写入受监视的键；在声称存在提权途径之前，请核实后端的身份验证和权限。

后端值可写且未转义的换行符，可能会将原本预期的单条指令值变成额外的 Apache 指令。[Apache 管道日志](https://httpd.apache.org/docs/2.4/logs.html#piped)尤其敏感：带有 `|` 命令的 `CustomLog` 或 `ErrorLog` 会以父级 httpd 的身份（通常是 root）启动辅助进程；`|$` 则要求 Apache 使用 shell。检查生成的配置及其重新加载路径；枚举期间不要更改后端数据或重启服务。请勿公开完整的管道命令，因为其参数可能包含机密信息。

## <span class="translation-source-anchor" id="authentication-and-service-identities"></span>身份验证和服务身份

Monit 的控制文件通常是 `~/.monitrc` 或 `/etc/monitrc`，但 `monit -c` 可以指定其他路径。可读取的文件可能包含供其 Web 界面使用的 `set httpd` 和 `allow user:password` 条目，该界面通常位于本地端口 2812。查看文件之前，请检查其所有者和权限，并避免在共享的枚举输出中泄露密码值。Web 凭据仅授予配置的 Monit 角色；只读用户无法调用控制操作。要进一步提升为独立的 Unix 账户，必须确认密码复用，或确认已认证角色能够实际触发某项特权 Monit 操作。请参阅 [Monit 控制文件与身份验证文档](https://www.mmonit.com/monit/documentation/monit.html)。

对于 Webmin，`/etc/webmin/miniserv.conf`列出服务器设置，`/etc/webmin/webmin.acl`记录用户可访问的模块；[Webmin 文档说明了模块授权的边界](https://webmin.com/docs/development/creating-modules/)。Unix 密码或可读的 ACL 文件本身并不代表能够登录 Webmin。请确认实际的身份验证映射、可访问的侦听器、已认证账户、有效的 Package Updates 模块权限、已安装的代码或供应商修复，以及 Webmin 进程的运行身份。在受影响的 1.910 及更早版本中，拥有该模块权限的账户可利用 [CVE-2019-12840](https://nvd.nist.gov/vuln/detail/CVE-2019-12840) 通过其更新处理程序执行命令。被动枚举时报告配置路径和权限，不要输出凭据，也不要尝试更新。

```bash
find /etc/pam.d /etc/sssd /etc/postfix -maxdepth 2 -type f -ls 2>/dev/null
systemctl cat sssd postfix jenkins 2>/dev/null
getent passwd
```

- [PAM](pam-pluggable-authentication-modules.md) 控制特定服务的身份验证；可写的策略或模块路径可能改变登录行为。
- LDAP/SSSD 配置可能会暴露目录端点、绑定身份和访问规则。找回的绑定密码可能允许查询超出当前 OS 账户权限范围的 LDAP 信息；请测试确切的绑定身份和目录 ACL。检查机密信息前，先审查文件权限；[Linux Active Directory](../user-information/linux-active-directory.md) 和 [FreeIPA](freeipa-pentesting.md) 涉及票据和目录的使用。
- Postfix 别名可以将收到的邮件通过管道传递给本地命令。如果权限较低的用户可以修改别名所指向的脚本，邮件投递就可能以投递身份触发其代码。在断言存在这条利用路径前，请检查别名映射和脚本所有权；另请参阅 [SMTP 与邮件服务测试](../../network-services-pentesting/pentesting-smtp/README.md)。
- Jenkins 和其他 CI 服务可能会以本地高权限账户运行作业。测试流水线或插件之前，请检查服务用户、可写的作业/工作区路径以及本地管理界面。还要检查**作业可用的凭据**以及凭据可用于验证身份的账户：使用 [SSH Agent 步骤](https://www.jenkins.io/doc/pipeline/steps/ssh-agent/)的 Pipeline 可以凭 SSH 凭据用户的身份访问主机， 即使 Jenkins 自身以权限较低的 Unix 账户运行也是如此。在声称可借此提升主机权限前，请确认当前 Jenkins 身份拥有 `Job/Create`、`Job/Configure` 权限，或其他能够修改 Pipeline 的有效途径；确认该作业可使用该凭据，并确认目标 SSH 账户接受此密钥。仅凭凭据的显示名称或 ID，无法证明上述任何条件成立。Jenkins 警告称，作业创建者以及通常也包括作业配置者，都可以任意使用其权限范围内的凭据；因此，[凭据范围](https://www.jenkins.io/doc/book/security/credentials/)和 [Pipeline 信任](https://www.jenkins.io/doc/book/security/securing-org-folders-and-multibranch-pipelines/)与服务 UID 同样重要。请勿在共享的枚举输出中包含凭据值或私钥。

## <span class="translation-source-anchor" id="gogs-repository-file-writes"></span>Gogs 仓库文件写入

对于本地 Gogs 服务，将 `gogs web` 进程的所有者与可执行文件版本及 `custom/conf/app.ini` 关联起来。配置可能会揭示服务身份、仓库根目录、监听地址，以及是否禁用了注册。仅监听回环地址的服务仍可由本地用户访问。0.13.3 及更早版本的 Gogs 存在经过身份验证的 `PutContents` 符号链接文件写入问题（[CVE-2025-8110](https://github.com/advisories/GHSA-mq8m-42gh-wq7r)）：仓库写入者可以提交符号链接，然后引导 API 通过该链接写入。由此产生的文件访问权限与 Gogs 进程相同，因此以 root 身份运行的实例需要立即处理。在声称存在可用攻击路径之前，请验证已部署的修复及身份验证要求；API 错误并不能证明文件写入失败。

## <span class="translation-source-anchor" id="gitea-repository-description-xss-and-privileged-viewers"></span>Gitea 仓库描述中的 XSS 与高权限查看者

Gitea 1.22.0 允许在仓库描述中存储 JavaScript（[CVE-2024-6886](https://github.com/advisories/GHSA-4h4p-553m-46qh)）；1.22.1 已修复此问题。如果有权编辑描述的用户查看仓库并点击恶意链接，就可能影响权限更高的浏览器会话。随后，该浏览器身份可能会泄露私有仓库内容或其他应用数据。若要进一步实现本地权限提升，还需要能够通过这些内容获取凭据或权限，例如重复使用的管理员密码；仅凭 Gitea 进程的所有者身份，不能证明会影响 root。在声称攻击链成立之前，请检查已部署版本、描述编辑权限、查看者的操作流程，以及实际的浏览器交互。

## <span class="translation-source-anchor" id="cobbler-provisioning-api"></span>Cobbler 部署 API

Cobbler 的管理服务会公开 XML-RPC API，通常使用端口 `25151`。评估其影响之前，请检查监听端口及 `cobblerd` 进程的所有者；仅监听回环地址的 API 仍可由主机上的用户访问。检查 `/etc/cobbler/modules.conf` 中的身份验证和授权模块、`/etc/cobbler/settings` 或 `/etc/cobbler/settings.yaml` 中的服务设置，以及 `/etc/cobbler/users.conf`、`/etc/cobbler/users.digest` 和 `/var/lib/cobbler/web.ss` 的权限。摘要文件和共享密钥文件包含凭据材料，因此应记录其可读性，默认情况下不要打印其内容。

```bash
ps -eo user,pid,args | grep '[c]obblerd'
ss -ltn 2>/dev/null | grep ':25151'
for file in /etc/cobbler/modules.conf /etc/cobbler/settings /etc/cobbler/settings.yaml \
            /etc/cobbler/users.conf /etc/cobbler/users.digest /var/lib/cobbler/web.ss; do
    [ -e "$file" ] && ls -l "$file"
done
```

**CVE-2024-47533** 是 Cobbler 3.0.0 至 3.2.2 以及 3.3.0 至 3.3.6 中的 XML-RPC 身份验证绕过漏洞。读取共享密钥失败时会返回可预测的值 `-1`，而 API 会将其作为密码接受。相应的修复版本为 3.2.3 和 3.3.7。软件包版本只能作为线索；报告存在风险之前，请验证已部署的代码以及是否有回移的修复。

如果 `cobblerd` 以 root 身份运行，经过身份验证的 API 会话可能成为高权限执行路径。在受影响的实现中，`background_import` 会将用户控制的 `rsync_flags` 传入 shell 命令，而渲染用户控制的 Cheetah 自动安装模板则可能执行 Python 代码。在测试任一路径之前，请检查 API 权限和已安装版本。限制对管理 API 的访问，修补身份验证绕过漏洞，并确保只有服务管理员可以读取配置文件和凭据文件。

## <span class="translation-source-anchor" id="motion-and-motioneye-configuration"></span>Motion 和 motionEye 配置

检查 `/etc/motioneye/motioneye.conf` 中的 `conf_path`，然后查看该目录中的 `motion.conf` 和少量 `camera-*.conf` 文件。报告是否存在可读取的 `# @admin_password` 哈希，但不要打印它。[较早版本的 motionEye 会以宽泛的读取权限写入这些文件](https://github.com/motioneye-project/motioneye/security/advisories/GHSA-rhgp-6wq6-9j67)；此问题已在 0.44.0 中修复。同时检查 Motion 的 `webcontrol_port`、`webcontrol_parms`、`webcontrol_auth_method` 和 `webcontrol_localhost` 设置：若启用了高级控制（`2` 或 `3`）且未启用身份验证，本地用户可能执行具有强大权限的操作， 包括通过回环监听器进行的操作。[Motion 文档说明了这些值及其默认值](https://motion-project.github.io/motion_config.html)。

在 0.43.1b5 之前，motionEye 的管理员会话可以将摄像头文件名设置转变为命令执行，条件是 Motion 对其进行处理（[CVE-2025-60787](https://github.com/motioneye-project/motioneye/security/advisories/GHSA-j945-qm58-4gjx)）。在声称存在权限提升之前，请确认正在运行的版本、服务身份、可用的身份验证路径，以及是否已配置摄像头。仅凭配置无法证明服务正在运行或具有特权。

服务名称或已安装的软件包只能作为线索。权限边界取决于可访问的输入、进程身份、可写配置，以及它最终控制的命令或文件。

## <span class="translation-source-anchor" id="local-aws-emulators-and-stored-credentials"></span>本地 AWS 模拟器和存储的凭据

主机用户可能通过已发布的回环端点访问运行在容器中的 AWS 兼容模拟器。关联正在运行的监听器、客户端选用的端点和账户， 并核实模拟器已安装的授权设置，然后再评估能否访问 [Secrets Manager](https://docs.localstack.cloud/aws/services/secretsmanager/) 或 [KMS](https://docs.localstack.cloud/aws/services/kms/)。在 LocalStack 中，[IAM 策略实施是一个独立设置](https://docs.localstack.cloud/aws/developer-tools/security-testing/iam-policy-enforcement/)；不要仅凭凭据文件、IAM 策略或监听器推断实际生效的 API 权限。确认已安装版本及其配置的实际行为。

存储的密钥只有在当前 API 身份能够检索它，且另一个具有更高权限的账户接受取回的凭据时，才可用于本地权限提升。加密的本地数据块还需要具备文件读取权限、匹配且可用的 KMS 密钥和算法，以及有效的解密权限。对于[非对称 KMS 密钥](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)，解密请求必须指定用于加密该数据块的算法。自动主机清点仅收集进程、监听器、配置路径和文件权限方面的证据；在常规枚举期间，不要请求或打印密钥值或解密后的明文。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [VulnCheck - CWP2Shell：永不拒绝登录的页面](https://www.vulncheck.com/blog/control-web-panel-pre-auth-module-dispatch-rce)
