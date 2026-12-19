# VPS Manager MVP

面向个人 VPS 的 Control Plane：设备私钥只在本地生成，服务器信任 VPS Manager SSH User CA，客户端按需取得短期 SSH Certificate 后直连目标 VPS。

## 已实现

- Docker Compose 部署
- Web 首次初始化和管理员登录
- 新设备配对审批，设备私钥不上传
- SQLite Server Inventory、标签和审计日志
- 独立 signer 容器和 Unix Socket
- 8 小时 SSH User Certificate
- Host Key 指纹保存和严格校验
- 未填写 Region 时按服务器公网 IP 自动识别国家/行政区（例如 `US-CA`）
- `vps login / ls / add / ssh / device revoke / sync / doctor`
- `vps add` 保留远端 `authorized_keys`，只增加 `TrustedUserCAKeys`

Passkey、恢复码、临时共享、CA rotation 和完整 WebAuthn 流程属于后续阶段，当前页面不会把它们标记为已完成。

## 部署

```bash
sudo ./deploy/install.sh
sudo awk -F= '$1 == "VPSMANAGER_SETUP_TOKEN" {print $2}' .env
```

打开 `https://vps-auth.olivame.xyz/setup`，使用令牌创建管理员密码。`.env`、SQLite 和 CA 私钥都在项目目录的受保护文件中；CA 私钥只挂载到 signer 容器。

常用维护：

```bash
sudo docker compose ps
sudo docker compose logs --tail=100 manager signer
sudo docker compose up -d --build
```

## 客户端

构建客户端（也可以只从 `bin/` 取对应平台文件）：

```bash
./deploy/build-cli.sh
```

在新电脑执行：

```bash
curl -fsSL https://vps-auth.olivame.xyz/download/vps-linux-amd64 -o /tmp/vps
chmod +x /tmp/vps
sudo install -m 0755 /tmp/vps /usr/local/bin/vps
vps login --server https://vps-auth.olivame.xyz
vps ls
vps ssh gpu01
```

Windows 10/11（PowerShell）安装：

```powershell
$bin = "$env:USERPROFILE\bin"
New-Item -ItemType Directory -Force $bin | Out-Null
Invoke-WebRequest https://vps-auth.olivame.xyz/download/vps-windows-amd64.exe -OutFile "$bin\vps.exe"
$env:Path = "$bin;$env:Path"
[Environment]::SetEnvironmentVariable("Path", "$bin;" + [Environment]::GetEnvironmentVariable("Path", "User"), "User")
Get-Command ssh,ssh-keygen,ssh-keyscan
vps login --server https://vps-auth.olivame.xyz
```

如果 `Get-Command` 找不到 OpenSSH Client，请在管理员 PowerShell 执行：

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0
```

然后在浏览器批准这台新 Windows 设备，之后执行 `vps ls` 和 `vps ssh yanhuo-us`。Windows 会生成自己的 `%USERPROFILE%\.vpsmanager\device_ed25519`，不需要也不应该从其他电脑复制私钥。

纳管已有 VPS：

```bash
vps add root@1.2.3.4 --name hk01 --provider Bandwagon
# 也可以手动覆盖自动识别结果
vps add root@1.2.3.4 --name hk01 --provider Bandwagon --region HK
```

命令会先显示扫描到的 Host Key 指纹，输入大写 `YES` 后，使用当前电脑已有的 SSH 凭据把 CA 公钥写入远端。未指定 `--region` 时，Control Plane 会解析主机名对应的公网 IP 并自动探测地区；探测服务不可用时不会阻止纳管。它不会删除或改写 `authorized_keys`。首次纳管需要配置远端 SSH 证书信任并重载 SSH 服务，非 root 账号需要 `sudo` 权限。CLI 会分配交互终端，支持按提示输入远端用户的 `sudo` 密码，也支持免密 `sudo`。后续 `vps ssh` 以配置的普通用户登录。

Web 添加服务器时，主机名或 IP 失去焦点后会自动预览地区；Region 仍可手动修改。默认使用 `https://ipwho.is/{ip}`，可通过 `.env` 中的 `VPSMANAGER_GEOIP_URL` 替换为自己的 HTTPS GeoIP 服务。

### 终端恢复和客户端更新

交互式 `vps ssh` 和 `vps add` 启动 SSH 前会保存本地终端设置。SSH 退出时会关闭鼠标上报和增强键盘模式。异常断线时，客户端会在退出备用屏幕前后分别重置键盘模式，避免松键事件被本地 Shell 误读成第二次按键，并恢复光标。远端命令和重定向输出不会混入清理序列。若整个客户端被强制终止，清理代码可能无法运行。

Windows Terminal 中的交互式 SSH 默认采用普通键盘输入。检测到 `WT_SESSION` 且输入、输出均为本地控制台时，客户端会拦截远端应用对 Kitty 键盘协议的协商，避免意外断开后把松键事件送入 PowerShell。这也适用于 `vps add` 的交互环节。依赖该协议的组合键可能回退到传统行为。需要透传时，在启动连接前执行 `$env:VPS_SSH_KITTY = '1'`，用 `Remove-Item Env:VPS_SSH_KITTY` 恢复默认行为。

受旧会话影响的窗口可以新开标签页。只需在发起 SSH 的电脑上更新客户端即可应用这项修复。该设置不改变 SSH 超时和保活策略。

旧版客户端需要先通过可信渠道手动安装一次带更新公钥的发行版。覆盖原程序即可，保留原用户的 `~/.vpsmanager`。之后在本地终端执行以下命令。

```bash
vps version          # 显示版本和平台，不联网
vps update --check   # 只下载并验证版本清单
vps update           # 有更高的稳定版时下载、验证并替换程序
```

只在执行 `update` 时检查更新。更新请求发往 `https://vps-auth.olivame.xyz/download/`，不附带设备令牌。客户端验证清单签名、对应平台文件的 SHA-256 和新程序报告的版本。替换成功后，上一版保留在同目录的 `vps.old` 或 `vps.exe.old`。需要回退时，关闭正在使用该程序的会话，将备份改回原文件名。

更新需要安装目录的写权限。按上面的 Linux 安装方式，检查可用普通用户运行，安装使用 `sudo /usr/local/bin/vps update`。Windows 安装在用户目录时通常无需管理员权限。

### 构建签名发行版

无参数构建生成开发版，禁用自更新。若 `bin/` 中已有签名清单，开发版写入 `bin/dev/`。发行构建使用 OpenSSL 3 和独立的 Ed25519 PEM 签名私钥。将私钥保存在项目和下载目录之外，限制为签名用户可读，禁止复用 SSH CA。已安装的客户端只信任编译时内置的公钥，后续发版需沿用对应私钥。

版本号采用递增的 `v主版本.次版本.修订号`。以下版本和路径仅供示例，构建命令只写本地文件。

```bash
./deploy/build-cli.sh v1.0.0 /secure/vps-release-ed25519.pem
```

发布时将四个平台的程序和 `vps-release.json` 一同放到下载主机的项目 `bin/` 下。执行 `sudo ./deploy/publish-cli.sh` 会替换正式下载目录的程序，最后替换清单，无需重启管理服务。也可以传入单独的临时目录进行预演。`deploy/install.sh` 部署管理服务时同样会调用此脚本。

## 目录和恢复

```text
data/manager/manager.db       普通业务数据
data/ca/ssh_user_ca            SSH CA 私钥（最高敏感度）
data/ca/ssh_user_ca.pub        SSH CA 公钥
.env                           应用密钥和初始化令牌
```

请把 `data/ca/ssh_user_ca` 做独立的离线加密备份，不要提交 Git。远端 VPS 始终保留原有应急登录方式；删除平台记录也不会自动删除远端 CA 配置。
