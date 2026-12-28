# vgbox 部署

前提：Linux x86_64、python3、curl；sing-box 官方构建须含 `with_gvisor,with_openvpn`
（验证版 v1.14.10）。全程普通用户、只绑 loopback，不动 TUN/iptables/路由，
可与现有 xray 同机。观察池收集器需常开机器，部署后先观察几天再正式用。

```bash
# 1. 建专用用户与目录
sudo useradd --system --home /var/lib/vgbox --shell /usr/sbin/nologin vgbox
sudo install -d -o root -g root -m 755 /opt/vgbox
sudo install -d -o vgbox -g vgbox -m 700 /var/lib/vgbox

# 2. 放文件（prepare.py、vgcore 与 sing-box 二进制从本地拷入后）
sudo install -o root -g root -m 644 prepare.py /opt/vgbox/
sudo cp -r vgcore app /opt/vgbox/
sudo python3 -m venv /opt/vgbox/venv
sudo /opt/vgbox/venv/bin/pip install -r /opt/vgbox/app/requirements.txt
sudo install -o root -g root -m 755 sing-box /opt/vgbox/
sudo /opt/vgbox/sing-box version   # 确认 tags 含 with_gvisor,with_openvpn

# 3. 随机 token（600，只 root 可读；记下它，dashboard/API 都用它）
sudo sh -c 'umask 077; printf "PREPARE_TOKEN=%s\n" "$(openssl rand -hex 24)" > /etc/vgbox.env'
sudo grep PREPARE_TOKEN /etc/vgbox.env
# 面板安全路径+账号、入口默认账号也写进同一 EnvironmentFile（600）：
# PANEL_PATH=<随机路径> PANEL_USER=admin PANEL_PASSWORD=<随机>
# ENTRY_USER=proxy ENTRY_PASSWORD=<随机>
# 面板经 nginx 反代或 CF Tunnel 暴露时只转发 127.0.0.1:18080，应用仍绑 loopback

# 4. systemd unit
sudo install -o root -g root -m 755 vgbox.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vgbox
systemctl status vgbox --no-pager

# 5. 验证（本机；BASE 带上第 3 步设的安全路径，没设 PANEL_PATH 就去掉尾段）
TOKEN=$(sudo sed -n 's/^PREPARE_TOKEN=//p' /etc/vgbox.env)
BASE=http://127.0.0.1:18080/<PANEL_PATH>
curl -s -H "Authorization: Bearer $TOKEN" $BASE/api/lines
curl -s -H "Authorization: Bearer $TOKEN" -X POST $BASE/api/lines/jp/prepare
# 上一条约 30 秒起，返回 ready 后验入口（账号密码换成第 3 步的 ENTRY_*）
curl -s --proxy socks5h://proxy:<ENTRY_PASSWORD>@127.0.0.1:11080 \
  https://www.cloudflare.com/cdn-cgi/trace
curl -s --proxy socks5h://127.0.0.1:11080 \
  https://www.cloudflare.com/cdn-cgi/trace   # 无认证应被拒绝（curl rc=97）
```

首启须知：

- `PANEL_USER` / `PANEL_PASSWORD` / `ENTRY_USER` / `ENTRY_PASSWORD` 只在首次
  启动（settings.json 不存在时）写入，之后以面板保存值为准，改 env 不生效；
  `PANEL_PATH` 与 `PREPARE_TOKEN` 则每次启动以 env 为准。
- 入口账号必须成对设置（全局或每线覆盖），全空时挑 IP 直接报错，不会起无认证入口。
- 默认 JP/KR 两线是手动模式、租约 3600 秒，到期自动停；要常开在线路页改自动
  模式（开机自启、掉线自恢复）。服务重启同样停线，手动线需重新挑 IP。
- 升级重拷 `prepare.py`、`vgcore/` 与 `app/` 后 `sudo systemctl restart vgbox`。

dashboard 不对外开：本地 `ssh -L 18080:127.0.0.1:18080 <机器>` 后开
http://127.0.0.1:18080/<PANEL_PATH>/ （没设安全路径则开根路径）。

回滚：`sudo systemctl disable --now vgbox`，再删
`/etc/systemd/system/vgbox.service`、`/etc/vgbox.env`、
`/opt/vgbox`、`/var/lib/vgbox` 与专用用户即可，无系统网络改动需还原。
