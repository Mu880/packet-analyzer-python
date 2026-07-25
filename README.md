# Python DPI Packet Analyzer

基于 Python + FastAPI 的轻量级深度包检测（DPI）引擎，支持 PCAP 文件分析、应用流量识别与规则拦截。

## 项目简介

这是一个纯 Python 实现的网络流量深度包检测工具，灵感来源于企业级 DPI 防火墙（如 Palo Alto、Fortinet）。通过解析 PCAP 抓包文件，能够识别流量的应用类型（YouTube、Google、TikTok、Netflix 等 16+ 种应用），并支持基于 IP、应用、域名的灵活拦截规则配置。

### 核心功能

- **PCAP 文件解析**：支持经典 PCAP 和 PCAP-NG 格式，自动解析 Ethernet → IP/IPv6 → TCP/UDP 协议栈
- **TLS SNI 提取**：从 TLS ClientHello 握手包中提取服务器名称指示（SNI），用于 HTTPS 流量识别
- **HTTP Host 解析**：从 HTTP 请求头中提取 Host 字段
- **应用分类引擎**：基于 SNI/Host 域名关键字匹配，自动识别 16+ 种常见应用
- **五元组流追踪**：按 (源IP, 源端口, 目的IP, 目的端口, 协议) 聚合数据包，统计每一条流的包数和字节数
- **规则拦截系统**：支持 IP 黑名单、应用黑名单、域名关键字黑名单，三种规则可组合使用
- **RESTful API**：基于 FastAPI 提供 HTTP 接口，支持文件上传分析、规则增删查改

### 识别的应用类型

| 类别 | 应用 |
|------|------|
| 社交媒体 | YouTube、Facebook、Instagram、Twitter/X、TikTok |
| 流媒体 | Netflix、Twitch |
| 通讯 | WhatsApp、Telegram、Discord、Zoom |
| 科技 | Google、GitHub、Amazon |
| 职场 | LinkedIn、Reddit |
| 基础协议 | HTTP(80)、HTTPS(443)、DNS(53) |

### 技术亮点

- **零依赖入侵检测**：纯 Python 解析，不依赖 tshark/libpcap 等外部工具
- **Dataclass 数据模型**：使用 `@dataclass` 定义清晰的 FiveTuple、Flow、DpiReport，类型安全、可序列化
- **枚举驱动的应用分类**：`AppType(str, Enum)` 保证识别结果的类型安全与 JSON 序列化友好
- **双向流追踪**：按五元组分组统计，准确还原网络会话
- **SNI 裸解析**：不依赖 SSL 库，直接从 TLS ClientHello 二进制数据中解析 SNI 扩展字段

## 项目结构

```
packet_analyzer_python/
├── main.py           # FastAPI Web 服务入口，定义所有 REST API 接口
├── analyzer.py        # 核心 DPI 分析引擎：流聚合、应用识别、规则匹配
├── parser.py          # 数据包解析层：PCAP → Ethernet → IP → TCP/UDP → SNI/HTTP Host
├── rules.py           # 规则管理器：IP/应用/域名的增删查与拦截判定
├── models.py          # 数据模型：FiveTuple、Flow、BlockedFlowInfo、DpiReport、AppType 枚举
├── run.py             # 一键启动脚本（uvicorn）
├── requirements.txt   # Python 依赖清单
└── README.md
```

### 架构说明

```
┌─────────────────────────────────────────┐
│            FastAPI REST API             │  ← main.py
│  POST /analyze  GET/POST/DELETE /rules  │
├─────────────────────────────────────────┤
│          DPI Analysis Engine            │  ← analyzer.py
│     流聚合 · 应用分类 · 规则匹配        │
├──────────────────┬──────────────────────┤
│   Packet Parser  │   Rule Manager       │
│    parser.py     │   rules.py           │
│  PCAP/Eth/IP/TCP │   IP/App/Domain      │
│  TLS SNI/HTTP    │   黑白名单            │
├──────────────────┴──────────────────────┤
│           Data Models (models.py)        │
│  FiveTuple · Flow · DpiReport · AppType │
└─────────────────────────────────────────┘
```

## 快速开始

### 环境要求

- Python 3.10+
- Windows / Linux / macOS

### 安装

```bash
# 克隆仓库
git clone <your-repo-url>
cd packet_analyzer_python

# 创建虚拟环境
python -m venv .venv

# 激活虚拟环境
# Windows:
.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate

# 安装依赖
pip install -r requirements.txt
```

### 启动服务

```bash
python run.py
```

服务启动后访问 http://127.0.0.1:8000/docs 查看 Swagger API 文档。

## API 接口

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/dpi/health` | 健康检查 |
| POST | `/api/dpi/analyze` | 上传 PCAP 文件并执行 DPI 分析 |
| GET | `/api/dpi/rules` | 查看当前所有拦截规则 |
| POST | `/api/dpi/rules/ip` | 添加 IP 黑名单 |
| POST | `/api/dpi/rules/app` | 添加应用黑名单 |
| POST | `/api/dpi/rules/domain` | 添加域名关键字黑名单 |
| DELETE | `/api/dpi/rules` | 清空所有规则 |
| DELETE | `/api/dpi/rules/domain/{name}` | 移除指定域名规则 |

### 使用示例

```bash
# 健康检查
curl http://127.0.0.1:8000/api/dpi/health

# 分析 PCAP 文件
curl -X POST http://127.0.0.1:8000/api/dpi/analyze \
  -F "file=@capture.pcap"

# 分析并拦截特定应用和域名
curl -X POST http://127.0.0.1:8000/api/dpi/analyze \
  -F "file=@capture.pcap" \
  -F "blockApps=YOUTUBE" \
  -F "blockApps=TIKTOK" \
  -F "blockDomains=facebook"

# 添加 IP 黑名单
curl -X POST http://127.0.0.1:8000/api/dpi/rules/ip \
  -H "Content-Type: application/json" \
  -d '{"ip": "192.168.1.100"}'

# 查看当前规则
curl http://127.0.0.1:8000/api/dpi/rules
```

### 分析报告示例

```json
{
  "totalPackets": 1523,
  "tcpPackets": 1401,
  "udpPackets": 122,
  "totalBytes": 1048576,
  "forwarded": 1450,
  "dropped": 73,
  "appBreakdown": {
    "GOOGLE": 512,
    "YOUTUBE": 320,
    "HTTPS": 280,
    "DNS": 45,
    "UNKNOWN": 39
  },
  "detectedSnis": [
    "www.google.com",
    "i.ytimg.com",
    "github.com"
  ],
  "blockedFlows": [
    {
      "flow": "192.168.1.10:52341 -> 142.250.80.4:443 [TCP]",
      "reason": "APP_BLOCKED(YOUTUBE)",
      "packets": 73
    }
  ],
  "warnings": []
}
```

## 依赖说明

| 依赖 | 用途 |
|------|------|
| `fastapi` | Web 框架，提供 REST API |
| `uvicorn` | ASGI 服务器 |
| `python-multipart` | 文件上传支持 |
| `dpkt` | 数据包解析库（PCAP/Ethernet/IP/TCP/UDP 等） |

## 注意事项

- 仅支持上传 PCAP/PCAPNG 格式抓包文件进行分析
- SNI 识别依赖 TLS ClientHello 中包含 SNI 扩展（不带 SNI 或使用 ECH 加密的流量可能显示为 UNKNOWN）
- 分析报告中的 `dropped` 为规则命中数量，不会修改主机防火墙
- 域名拦截采用子串匹配（例如拦截 `facebook` 会同时命中 `facebook.com` 和 `fbcdn.net`）

## License

MIT
