# 烽火 CPE 流量中心 · FiberHome CPE Center

![Platform](https://img.shields.io/badge/Platform-Android%20%7C%20HarmonyOS%204.2%20%7C%20PC%20%7C%20OpenWrt-38bdf8)
![Device](https://img.shields.io/badge/Device-FiberHome%20LG6151M%20(RP0103)-6366f1)
![License](https://img.shields.io/badge/License-MIT-22c55e)

专为 **烽火 LG6151M（5G CPE Pro 2，固件 `RP0103`）** 打造的**单设备上传/下载/总流量统计 + 断电自动续采 + 全功能管理平台**。  
支持直接作为 **Android 原生常驻 APK** 运行在闲置 Android / HarmonyOS 手机（实测兼容 HarmonyOS 4.2.0）上，也可在 **Windows / Linux / macOS** 上零依赖运行，并可选接入 **Cudy TR3000（OpenWrt）** 超轻量内核字节级探针。

---

## 核心功能

| 模块 | 功能亮点 |
| :--- | :--- |
| **📊 总览监控** | 今日/本账单月上传/下载/总流量、实时 WAN 速率曲线、本月 Top 设备环形图、5G 信号与芯片温度、断电/来电与深度休眠唤醒事件日志 |
| **📈 设备流量审计** | 按 **MAC 地址**精准追踪（区分同名设备）、自定义中文备注、上传/下载/总流量/占比明细、未归属短突发桶与官方总账对齐、**自定义秒级时间段查询**（24 小时制 `HH:MM:SS` 滚轮选择器，近 72 小时 1–2 秒精度，`v1.0.3`）、**近 7 天按小时分设备流量分布**（24 小时交互式柱状图 + 单设备按小时/按天双视图，`v1.0.2`）、账单日与 CSV 导出 |
| **🔋 省电与断电续采** | 针对定时断电环境（`v1.0.1`）：断电后自动释放 CPU/Wi-Fi 唤醒锁进入深度休眠，无 Wi-Fi 时低频静默等待，监听**充电恢复 / Wi-Fi 重连**广播秒级自动唤醒续采 |
| **📱 终端管理** | 在线/离线列表、改名备注、单设备上下行限速、拉黑断网、静态 DHCP 幂等绑定/解绑、批量清理离线记录 |
| **📡 5G 信号 & SIM** | SA/NSA 射频参数（RSRP/RSRQ/SINR/RSSI/PCI/Cell ID/TAC/AMBR）历史趋势、载波聚合（PCC/SCC）、SIM 与 IPv4/IPv6 WAN 信息 |
| **💬 短信中心** | 会话视图、未读角标、自动已读、收发短信（自动识别 `GSM_UCS2` / `GSM_8BIT` 并校验返回码）、删除会话/单条 |
| **🛠️ CPE 深度管理** | 5G/4G 制式与 SA/NSA 模式、APN 增删/恢复默认、锁频段/锁小区、Wi-Fi 2.4G/5G/双频合一/访客隔离/Wi-Fi 7 MLO、LED/风扇模式、定时重启（含重复周期）、Ping/Traceroute 诊断 |
| **⚙️ OpenWrt 探针 & 流向分析** | `< 20 KB` 超轻量 POSIX `/bin/sh` 探针，运行期零闪存写入；`nftables` 双栈精准计费 + **`nf_conntrack_acct` 与内存 `dnsmasq` CNAME 反查**，追踪每台设备的 **Top 域名 / 目标 IP:端口 / 协议 / 软件归属与代理隧道占比**（`v1.0.4`）；混合模式断线 60 秒自动回退 CPE 采集 |

---

## 架构简图

```text
                       ┌─────────────────────────────┐
                       │   烽火 LG6151M (5G CPE)      │
                       │   /fh_api/tmp/FHAPIS (AES)  │
                       └──────────────┬──────────────┘
                                      │ 轮询流量/信号/短信 & 下发控制
┌──────────────────┐   推送精确字节    ┌▼────────────────────────────┐
│ Cudy TR3000      ├─────────────────►│  常驻采集手机 / PC          │
│ (OpenWrt, 可选)  │  /api/openwrt/   │  SQLite WAL / JSON 持久化   │
│ nftables 探针    │     ingest       │  内置 Web/PWA 服务 (:8686)   │
└──────────────────┘                  └──────────────┬──────────────┘
                                                     │ 局域网浏览 / 添加到主屏幕
                                          ┌──────────▼──────────┐
                                          │ iPhone / 电脑 / 平板 │
                                          └─────────────────────┘
```

---

## 目录结构

```text
fiberhome-cpe-center/
├── android/              # 原生 Android Kotlin 工程（前台常驻服务 + SQLite + NanoHTTPD + WebView）
├── shared-web/           # 零 CDN 响应式 Web/PWA 前端（同步至 android/app/src/main/assets/web/）
├── openwrt-probe/        # Cudy TR3000 OpenWrt 超轻量字节级流量探针（< 15 KB，零闪存写入）
├── tools/
│   ├── pc-server.mjs     # 零依赖 Node.js 伴随端（无需 npm install）
│   ├── verify-cpe-api.mjs
│   ├── test-crypto-and-collector.mjs
│   └── install-apk-adb.ps1
├── docs/                 # LG6151M 694 个 XML 节点参考表
└── .github/workflows/    # GitHub Actions 自动编译与 Release 发布流水线
```

---

## 快速开始

### 方式一：直接下载 Android APK（推荐）
1. 在本仓库右侧 **Releases** 下载最新版本的 `FiberHome-CPE-Center-v*.apk` 并安装到手机。
2. 首次打开点顶部 **「立即去配置」**，填入 CPE 地址（默认 `http://192.168.8.1`）、用户名与管理密码并保存。
3. **HarmonyOS 4.2.0 / Android 后台保活 3 步**：
   - 点 App 顶部 **「保活」** → 允许忽略电池优化；
   - 系统设置 → 应用和服务 → 应用启动管理 → 找到「烽火CPE中心」→ 关闭「自动管理」，手动开启 **允许自启动 / 允许关联启动 / 允许后台活动**；
   - 多任务界面下滑锁定卡片，并在路由器里给手机绑定**静态 IP**。

*(也可以使用 `.\tools\install-apk-adb.ps1 -ApkPath "<APK路径>"` 通过 USB 调试一键安装并加入电池白名单。)*

### 方式二：在电脑上零依赖运行
需要 Node.js 18+（无需 `npm install`）：
```powershell
$env:CPE_HOST="http://192.168.8.1"
$env:CPE_USER="admin"
$env:CPE_PASS="你的管理密码"
node tools/pc-server.mjs
```
浏览器打开 `http://127.0.0.1:8686` 即可使用，按 `Ctrl + C` 优雅保存并退出。

### 方式三（可选）：接入 Cudy TR3000（OpenWrt）精确探针
下载 Release 中的 `openwrt-probe-v*.tar.gz`，详细安装步骤见 [`openwrt-probe/README.md`](openwrt-probe/README.md)。  
**重要前提**：在 OpenWrt 后台 **网络 → 防火墙** 中禁用 **路由/NAT 卸载（Flow Offloading）**。

---

## 如何发布新版本（自动生成 GitHub Release）

推送带 `v` 开头的版本标签，GitHub Actions 会自动跑单元测试、编译 APK、打包 OpenWrt 探针并永久发布到 **Releases** 页面：

```powershell
git tag v1.0.0
git push origin v1.0.0
```

---

## 固定签名构建 Release APK（可选）

为避免每次 GitHub Actions 云端构建生成不同的临时 Debug 证书（导致覆盖升级时提示「签名不一致」而丢失本地 SQLite 历史流量），推荐在仓库 **Settings → Secrets and variables → Actions** 中配置以下 4 个 Secrets：

| Secret 名称 | 说明 |
| :--- | :--- |
| `SIGNING_KEYSTORE_B64` | `.jks` 签名证书文件的 Base64 编码字符串 |
| `SIGNING_STORE_PASSWORD` | Keystore 密码 |
| `SIGNING_KEY_ALIAS` | 密钥别名（alias） |
| `SIGNING_KEY_PASSWORD` | 密钥密码 |

- 配置齐全后，CI 会自动构建固定签名的 **Release APK**，后续版本可直接无损覆盖升级、保留历史流量与配置。
- **未配置 Secrets 时（例如他人 Fork 本仓库）**，CI 会自动回退为构建 **Debug APK**，不影响正常编译与使用。

---

## 安全提示

- **仅限可信局域网内使用**：内置 Web/REST 服务（默认 `:8686`）面向家庭或宿舍等可信局域网设计，**不包含独立登录鉴权**。任何能访问 `http://<设备IP>:8686` 的同网段终端均可查看流量统计并下发 CPE 管理指令，**切勿通过端口映射或公网 IP 将 `8686` 端口暴露到公网**。
- **妥善保管隐私与密钥文件**：运行期产生的 `data/`、`*.db*`（含管理密码与设备流量记录）以及签名证书 `*.jks` / `*.keystore` 均已加入 `.gitignore`，切勿手动提交到 Git 仓库。

---

## LG6151M (`RP0103`) 协议备忘
- `POST /fh_api/sign/DO_WEB_LOGIN` 校验 `User-Agent`、`Origin`、`Referer` 请求头（缺少 `User-Agent` 会返回 `result: 9`）。
- 通信采用 `is_encrypt`（RSA PKCS#1 v1.5 解出 5 字符 salt）+ 每请求 `get_refresh_sessionid` 动态派生 AES-128-CBC 密钥（IV: `opqrstuvwxyz{|}~`）。
- `POST /fh_api/tmp/FHNCAPIS`（`get_xmlnode_js_file`）可动态解析全部 **694 个 `x_*` XML 节点路径**（详见 [`docs/lg6151m-xmlnodes-reference.json`](docs/lg6151m-xmlnodes-reference.json)）。
- 采集引擎使用跨周期累加器 + 梯形积分 + 官方总账校准，并在首轮零值/异常大跳变时自动重置基线避免假尖峰。

---

## 免责声明

- 本项目为个人独立开发的开源局域网管理工具，与 **烽火通信（FiberHome）** 无任何隶属、合作或官方背书关系。
- 代码中的 RSA 公私钥常量来自 LG6151M 路由器固件自带本地 Web 页面的通用通信协议实现，用于完成局域网 API 加密交互，**不包含任何个人账号、密码、设备序列号或 SIM 卡信息**。
- 锁频段、锁小区、APN 修改及定时重启等高级操作存在断网或配置异常风险，请仅在自有设备上按需使用并自行承担操作风险。

---

## 开源协议
本项目基于 [MIT License](LICENSE) 开源。
