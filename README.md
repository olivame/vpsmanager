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

命令会先显示扫描到的 Host Key 指纹，输入大写 `YES` 后，使用当前电脑已有的 SSH 凭据把 CA 公钥写入远端。未指定 `--region` 时，Control Plane 会解析主机名对应的公网 IP 并自动探测地区；探测服务不可用时不会阻止纳管。它不会删除或改写 `authorized_keys`。非 root 账号需要可用的 `sudo`；推荐先确保 `sudo -n true` 成功。

Web 添加服务器时，主机名或 IP 失去焦点后会自动预览地区；Region 仍可手动修改。默认使用 `https://ipwho.is/{ip}`，可通过 `.env` 中的 `VPSMANAGER_GEOIP_URL` 替换为自己的 HTTPS GeoIP 服务。

## 目录和恢复

```text
data/manager/manager.db       普通业务数据
data/ca/ssh_user_ca            SSH CA 私钥（最高敏感度）
data/ca/ssh_user_ca.pub        SSH CA 公钥
.env                           应用密钥和初始化令牌
```

请把 `data/ca/ssh_user_ca` 做独立的离线加密备份，不要提交 Git。远端 VPS 始终保留原有应急登录方式；删除平台记录也不会自动删除远端 CA 配置。
