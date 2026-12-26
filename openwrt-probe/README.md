# Cudy TR3000 (OpenWrt) 超轻量字节级流量探针

针对 **Cudy TR3000 小闪存版** 定制：
- **总占用 < 15 KB**，不安装任何 Python / Node / 大型软件包。
- **运行期零闪存写入**，所有统计计数保存在 Linux 内核内存（`nftables` `inet cpe_acct` 表，旧版自动回退 `iptables`）中，保护路由器 Flash 寿命。
- **精确到每个字节的按 MAC 上传/下载统计**，不受 LG6151M 轮询间隔和突发流量误差影响。

## 推荐接线方式
```
5G 基站 ──> LG6151M (拨号/Wi-Fi可关或留管理) ──网线──> Cudy TR3000 (WAN口, 负责拨号/DHCP/Wi-Fi)
                                                          ├──> 你的手机/电脑/平板（全部走 TR3000 统计）
                                                          └──> 华为 Nova 7 Pro 5G（固定静态 IP，收探针 + 管 LG6151M）
```
> 在 TR3000 OpenWrt 后台给华为 Nova 7 Pro 5G 绑定一个固定静态 DHCP IP（如 `192.168.10.20`），保证手机重启/来电后探针上报地址不变。

## 重要前提：关闭 OpenWrt 硬件/软件流量卸载（Flow Offloading）
在 Cudy TR3000 OpenWrt 后台进入 **网络 → 防火墙 → 路由/NAT 卸载（Flow Offloading）**，将其设为 **禁用**；否则被 Fast-Path 卸载转发的流量会绕过内核 `forward` 钩子导致统计偏少。

## 一键安装
1. 将本目录 `openwrt-probe/` 上传到 Cudy TR3000 的 `/tmp/openwrt-probe`（例如用 `scp`）：
   ```sh
   scp -O -r openwrt-probe root@<TR3000_IP>:/tmp/
   ```
2. 在 App / Web 平台的 **设置 & 探针** 页面复制安装命令并执行：
   ```sh
   cd /tmp/openwrt-probe
   sh install.sh "http://<华为手机IP>:8686/api/openwrt/ingest" "<探针Token>" 10
   ```
3. 回到平台设置页，把**流量数据源模式**切换到 **OpenWrt 精确字节模式** 或 **混合模式（OpenWrt流量 + CPE管理）**。

## 查看运行状态 / 卸载
```sh
logread -e cpe-probe -l 20
nft list table inet cpe_acct
# 卸载：
sh /tmp/openwrt-probe/uninstall.sh
```
