# Cudy TR3000 (OpenWrt) 超轻量字节级 & 域名/软件流向探针

针对 **Cudy TR3000 小闪存版** 定制：
- **总占用 < 20 KB**，不安装任何 Python / Node / 大型软件包。
- **运行期零闪存写入**，所有统计计数保存在 Linux 内核内存（`nftables` `inet cpe_acct` 表 + `nf_conntrack_acct` 连接跟踪字节计数）与 RAM `/tmp` DNS 映射表中，保护路由器 Flash 寿命。
- **精确到每个字节的按 MAC 上传/下载统计**，并同步上报 **Top 80 活跃外网流向（`域名 / 目标IP:端口 / 协议 / 上传 / 下载`）**，方便定位具体是哪款软件或代理节点跑掉了流量。

## 推荐接线方式
```
5G 基站 ──> LG6151M (拨号/Wi-Fi可关或留管理) ──网线──> Cudy TR3000 (WAN口, 负责拨号/DHCP/Wi-Fi)
                                                          ├──> 你的手机/电脑/平板（全部走 TR3000 统计）
                                                          └──> 常驻采集手机（固定静态 IP，收探针 + 管 LG6151M）
```
> 在 TR3000 OpenWrt 后台给常驻采集手机绑定一个固定静态 DHCP IP（如 `192.168.10.20`），保证手机重启/来电后探针上报地址不变。

## 重要前提：关闭 OpenWrt 硬件/软件流量卸载（Flow Offloading）
在 Cudy TR3000 OpenWrt 后台进入 **网络 → 防火墙 → 路由/NAT 卸载（Flow Offloading）**，将其设为 **禁用**；否则被 Fast-Path 卸载转发的流量会绕过内核 `forward` 钩子与 `conntrack` 计费，导致统计偏少。

## 关于 iPhone 代理/VPN（梯子）流量说明
- **未走代理的直连流量**（如 Apple iCloud / 系统更新 OTA / 国内视频网盘等）：OpenWrt 会通过内存 `dnsmasq` CNAME 追踪日志自动还原出原始域名，并在 App 中自动归类到对应软件/服务。
- **走了代理隧道的流量**：路由器层面只能看到目标代理节点 `IP:端口` 与总字节数（App 会自动标出「代理/VPN 嫌疑」并统计隧道占比）；如需进一步拆解代理内部的 App，可配合手机代理客户端日志或 iPhone「设置 → 隐私与安全性 → App 隐私报告」对照查看。

## 一键安装
1. 将本目录 `openwrt-probe/` 上传到 Cudy TR3000 的 `/tmp/openwrt-probe`（例如用 `scp`）：
   ```sh
   scp -O -r openwrt-probe root@<TR3000_IP>:/tmp/
   ```
2. 在 App / Web 平台的 **设置 & 探针** 页面复制安装命令并执行：
   ```sh
   cd /tmp/openwrt-probe
   sh install.sh "http://<手机IP>:8686/api/openwrt/ingest" "<探针Token>" 10
   ```
   *(安装脚本会自动开启内存级 `nf_conntrack_acct=1` 及 `dnsmasq` 查询日志，并将 RAM 环形日志缓冲设为 128 KB，全程不写业务数据到闪存。)*
3. 回到平台设置页，把**流量数据源模式**切换到 **OpenWrt 精确字节模式** 或 **混合模式（OpenWrt流量 + CPE管理）**。

## 查看运行状态 / 卸载
```sh
logread -e cpe-probe -l 20
nft list table inet cpe_acct
head -n 20 /tmp/.cpe_dns_map
# 卸载：
sh /tmp/openwrt-probe/uninstall.sh
```
