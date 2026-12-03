# <span class="translation-source-anchor" id="macos-useful-commands"></span>macOSの便利なコマンド

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="macos-automatic-enumeration-tools"></span>macOS自動列挙ツール

- **MacPEAS**：[https://github.com/carlospolop/PEASS-ng/tree/master/linPEAS](https://github.com/carlospolop/PEASS-ng/tree/master/linPEAS)
- **Metasploit**：[https://github.com/rapid7/metasploit-framework/blob/master/modules/post/osx/gather/enum_osx.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/post/osx/gather/enum_osx.rb)
- **SwiftBelt**：[https://github.com/cedowens/SwiftBelt](https://github.com/cedowens/SwiftBelt)

### <span class="translation-source-anchor" id="specific-macos-commands"></span>macOS固有のコマンド

macOSのリリースとビルドの確認には`sw_vers`を使います。<sup>[[2]](#references)</sup>ハードウェアの値は`sysctl`で、メモリページの統計情報は`vm_stat`で取得します。Linux専用の`/proc/cpuinfo`、`/proc/meminfo`、`free`コマンドは使いません。<sup>[[3]](#references)[[4]](#references)</sup>

```bash
#System info
date
cal
uptime #show time from starting
w #list users
whoami #this user
finger username #info about user
uname -a #Darwin kernel information
sw_vers #macOS version and build
sysctl -n hw.model #Hardware model identifier
sysctl -n hw.memsize #Physical memory in bytes
vm_stat #Memory statistics in pages
df #check disk

launchctl list #List services
atq #List "at" tasks for the user
sysctl -a #List kernel configuration
diskutil list #List connected hard drives
nettop #Monitor network usage of processes in top style

system_profiler SPSoftwareDataType #System info
system_profiler SPPrintersDataType #Printer
system_profiler SPApplicationsDataType #Installed Apps
system_profiler SPFrameworksDataType #Installed framework
system_profiler SPDeveloperToolsDataType #Developer tools info
system_profiler SPStartupItemDataType #Startup Items
system_profiler SPNetworkDataType #Network Capabilities
system_profiler SPFirewallDataType #Firewall Status
system_profiler SPNetworkLocationDataType #Known Network
system_profiler SPBluetoothDataType #Bluetooth Info
system_profiler SPEthernetDataType #Ethernet Info
system_profiler SPUSBDataType #USB info
system_profiler SPAirPortDataType #Airport Info


#Searches
mdfind password #Show all the files that contains the word password
mdfind -name password #Search indexed file names for password


#Open any app
open -a <Application Name> --hide #Open app hidden
open some.doc -a TextEdit #Open a file in one application


#Computer doesn't go to sleep
caffeinate &


#Screenshot
# May prompt for Screen Recording permission; -x does not bypass it
screencapture -x /tmp/ss.png #Save screenshot; -x only suppresses the sound


#Get clipboard info
pbpaste


#system_profiler
system_profiler --help #This command without arguments take lot of memory and time.
system_profiler -listDataTypes
system_profiler SPSoftwareDataType SPNetworkDataType


#Network
arp -i en0 -l -a #Print the macOS device's ARP table
lsof -i -P -n | grep LISTEN
smbutil statshares -a #View smb shares mounted to the hard drive

#networksetup - set or view network options: Proxies, FW options and more
networksetup -listallnetworkservices #List network services
networksetup -listallhardwareports #Hardware ports
networksetup -getinfo Wi-Fi #Wi-Fi info
networksetup -getautoproxyurl Wi-Fi #Get proxy URL for Wifi
networksetup -getwebproxy Wi-Fi #Wifi Web proxy
networksetup -getftpproxy Wi-Fi #Wifi ftp proxy
scutil --proxy #Current system proxy configuration
scutil --dns #Current DNS resolver configuration
scutil --nc list #Configured VPN services


#Brew
brew list #List installed
brew search <text> #Search package
brew info <formula>
brew install <formula>
brew uninstall <formula>
brew cleanup #Remove older versions of installed formulae.
brew cleanup <formula> #Remove older versions of specified formula.


#Make the machine talk
say hello -v diego
#spanish: diego, Jorge, Monica
#mexican: Juan, Paulina
#french: Thomas, Amelie

########### High privileges actions
sudo purge #purge RAM
#Sharing preferences
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist (enable ssh)
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist (disable ssh)
#Start apache
sudo apachectl (start|status|restart|stop)
 ##Web folder: /Library/WebServer/Documents/
#Remove DNS cache
dscacheutil -flushcache
sudo killall -HUP mDNSResponder
```

`mdfind`はSpotlightのメタデータインデックスを検索するため、結果が見つからなくてもファイルが存在しないとは限りません。<sup>[[5]](#references)</sup>アクセス可能なパスをファイルシステムから検索するには、`find "$HOME" -iname '*password*' 2>/dev/null`を使います。<sup>[[11]](#references)</sup>TCCで保護されたディレクトリには、呼び出し元のプロセスから引き続きアクセスできない場合があります。<sup>[[9]](#references)</sup>

ネットワークの偵察では、`networksetup`で確認できるサービスの保存済みプロキシ設定と、現在のプロキシ、DNS、`scutil`で確認できるVPNの状態を比較します。<sup>[[6]](#references)[[12]](#references)</sup>VPNによってプロキシ設定が適用されることがあり、その設定は`scutil --proxy`で確認できます。<sup>[[13]](#references)</sup>ネットワーク拡張機能は、従来型のプロキシとして表示されずに通信をフィルタリングすることがあります。<sup>[[10]](#references)</sup>直接外部へ通信できると決めつける前に、[macOSの防御用ツール](macos-security-and-privilege-escalation/macos-defensive-apps.md#quick-triage-of-defensive-tooling)を確認してください。

### <span class="translation-source-anchor" id="screen-capture-from-an-ssh-session"></span>SSHセッションからの画面キャプチャ

リモートシェルが、ログイン中のユーザーのGUIブートストラップに自動的に属するとは限りません。必要な権限があり、アクティブなGUIセッションが存在する場合は、そのセッションに対応する`loginwindow`のPIDを特定し、`launchctl bsexec`を使って`screencapture`をそのブートストラップ内で実行します。<sup>[[7]](#references)</sup>これにより、Machブートストラップと監査セッションのコンテキストは引き継がれますが、**プロセスのUIDやTCCの画面収録許可は**引き継がれません。<sup>[[8]](#references)</sup>キャプチャが拒否されたり、許可を求めるプロンプトが表示されたりする場合があります。[画面キャプチャのアクセス許可](macos-security-and-privilege-escalation/macos-security-protections/macos-input-monitoring-screen-capture-accessibility.md#screen-capture-ktccservicescreencapture)を参照してください。<sup>[[9]](#references)</sup>

```bash
pgrep -fl loginwindow # Identify the loginwindow PID for the target GUI session
LOGINWINDOW_PID=1234 # Replace with that PID
sudo launchctl bsexec "$LOGINWINDOW_PID" /usr/sbin/screencapture -x /tmp/ss.png
```

### <span class="translation-source-anchor" id="quick-anti-analysis--virtualization-check"></span>簡易的な解析回避／仮想化チェック

一部のmacOSスティーラーは`system_profiler`を呼び出して仮想マシンを検出し、サンドボックスでの実行を避けるために**固有の終了コード（例：100）で処理を中断します** <sup>[[1]](#references)</sup>：

```bash
if system_profiler SPHardwareDataType SPDisplaysDataType | grep -Eiq 'qemu|kvm|vmware|virtualbox'; then
  exit 100
fi
```

### <span class="translation-source-anchor" id="installed-software--services"></span>インストール済みソフトウェアとサービス

インストール済みの**不審な**アプリケーションと、インストール済みリソースに対する**権限**を確認します：

```
system_profiler SPApplicationsDataType #Installed Apps
system_profiler SPFrameworksDataType #Installed framework
lsappinfo list #Installed Apps
launchctl list #Services
```

### <span class="translation-source-anchor" id="user-processes"></span>ユーザープロセス

```bash
# will print all the running services under that particular user domain.
launchctl print gui/<users UID>

# will print all the running services under root
launchctl print system

# will print detailed information about the specific launch agent. And if it’s not running or you’ve mistyped, you will get some output with a non-zero exit code: Could not find service “com.company.launchagent.label” in domain for login
launchctl print gui/<user's UID>/com.company.launchagent.label
```

### <span class="translation-source-anchor" id="create-a-user"></span>ユーザーを作成

プロンプトなし

<figure><img src="../images/image (79).png" alt=""><figcaption></figcaption></figure>



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [2025年、インフォスティーラーの年](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Apple sw_vers マニュアル](https://keith.github.io/xcode-man-pages/sw_vers.1.html)
- [3] [Apple sysctl マニュアル](https://keith.github.io/xcode-man-pages/sysctl.8.html)
- [4] [Apple 仮想メモリ使用状況の確認](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/ManagingMemory/Articles/VMPages.html)
- [5] [Apple mdfind マニュアル](https://keith.github.io/xcode-man-pages/mdfind.1.html)
- [6] [Apple scutil マニュアル](https://keith.github.io/xcode-man-pages/scutil.8.html)
- [7] [Apple screencapture マニュアル](https://keith.github.io/xcode-man-pages/screencapture.1.html)
- [8] [Apple launchctl マニュアル](https://keith.github.io/xcode-man-pages/launchctl.1.html)
- [9] [Apple プラットフォームセキュリティ](https://help.apple.com/pdf/security/en_US/apple-platform-security-guide.pdf)
- [10] [Santa ネットワーク拡張機能の導入ドキュメント](https://github.com/northpolesec/santa/blob/main/docs/docs/deployment/profile-network-extension.md)
- [11] [Apple find マニュアル](https://keith.github.io/xcode-man-pages/find.1.html)
- [12] [Apple networksetup マニュアル](https://keith.github.io/xcode-man-pages/networksetup.8.html)
- [13] [Cisco Secure Client 管理者ガイド](https://www.cisco.com/c/en/us/td/docs/security/vpn_client/anyconnect/Cisco-Secure-Client-5/admin/guide/b-cisco-secure-client-admin-guide-5-1.pdf)
{{#include ../banners/hacktricks-training.md}}
