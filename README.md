# ipset-admin

基于 Go 单文件运行的系统级 IP 白名单管理工具，使用 `iptables` 对指定 TCP 端口/端口范围实施白名单控制，其他端口保持开放，并提供一个简单的 Web 管理页面。

## 功能特性

- 仅允许白名单中的 `IP` 或 `CIDR` 访问受白名单保护的 TCP 端口
- 通过 Web 页面增删白名单、获取当前访问 IP、编辑备注
- 认证信息、监听地址、受保护端口统一从单个配置文件读取
- 每次变更白名单或端口配置时，同步更新：
  - `iptables` 规则
  - 本地存储文件
- 启动前自动执行预检并备份现有 `iptables`
- 启动后若未确认，或在确认窗口内长时间无受保护端口/API 活跃连接，则自动恢复原防火墙
- 兼容旧版 `data/ip_store.json` 中的 `ip` 字段，并自动迁移为 `target`
- Docker 容器端口自动识别与保护（通过 `DOCKER-USER` 链）
- 支持 CDN 真实 IP 透传（`X-Forwarded-For` / `X-Real-Ip`）
- 防止误删当前访问 IP（操作前二次确认）

## 运行要求

- Linux
- root 权限
- 已安装以下命令：
  - `iptables`
  - `iptables-save`
  - `iptables-restore`
  - `ss`
- Go 1.22+

## 项目结构

```
ipset-admin/
├── main.go                  # 主程序（单文件）
├── go.mod                   # Go 模块定义
├── README.md                # 本文档
├── templates/
│   └── index.html           # Web 管理页面模板
├── data/
│   ├── config.example.json  # 配置示例
│   ├── config.json          # 运行时配置文件（自动生成，Git 忽略）
│   ├── ip_store.json        # 白名单数据（自动生成，Git 忽略）
│   └── backups/             # iptables 备份目录（Git 忽略）
└── .gitignore               # Git 忽略规则
```

## 配置文件

项目运行时会使用以下文件：

- `data/config.json`：管理页面 Basic Auth 用户名/密码、监听地址、受白名单保护的 TCP 端口或端口范围
- `data/ip_store.json`：白名单数据与备注
- `data/backups/`：`iptables` 备份目录

仓库内提供了示例配置，可通过 `cp` 初始化：

```bash
cp data/config.example.json data/config.json
```

### `data/config.example.json`

```json
{
  "listenAddr": ":8080",
  "username": "admin",
  "password": "admin123",
  "protectedPortRules": ["8080", "9000-9010"]
}
```

说明：

- `listenAddr` 必须使用 `:port` 格式，例如 `:8080`
- `protectedPortRules` 支持单端口，例如 `8080`
- 也支持端口范围，例如 `9000-9010`
- `22` 不再被强制自动加入；如你希望 SSH 也受白名单保护，请显式加入 `22`
- 管理页面监听端口**不强制**包含在 `protectedPortRules` 中，可按需增删

## 启动方式

开发直接运行：

```bash
cd /home/v/data/lab/ipset
sudo go run .
```

或先构建再运行：

```bash
cd /home/v/data/lab/ipset
go build -o ipset-admin .
sudo ./ipset-admin
```

启动后默认监听：

- 管理页面：`http://<服务器IP>:8080`（可在 `data/config.json` 中修改）

## 使用说明

1. 先准备配置文件 `data/config.json`
2. 使用 root 启动程序
3. 浏览器访问管理页面并输入 Basic Auth 账号密码
4. 先确认"受白名单保护的端口"配置是否正确
5. 添加允许访问的 `IP` 或 `CIDR`
6. 刷新页面或手动访问其他受保护服务验证连接正常
7. 点击页面中的"我已手动验证，确认当前配置生效"关闭待确认自动回滚

## API 接口

所有 API 接口均需要 Basic Auth 认证。

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/healthz` | 健康检查（无需认证） |
| GET | `/` | Web 管理页面 |
| GET | `/api/entries` | 获取白名单列表 |
| POST | `/api/entries` | 添加白名单条目 |
| GET | `/api/current-ip` | 获取当前访问者 IP |
| POST | `/api/add-current` | 将当前 IP 加入白名单 |
| POST | `/api/delete` | 删除白名单条目 |
| POST | `/api/remark` | 更新备注 |
| POST | `/api/confirm` | 手动确认配置生效 |
| GET | `/api/status` | 获取确认状态 |
| POST | `/api/ports` | 更新受保护端口 |

### 请求示例

**添加白名单：**
```bash
curl -u admin:admin123 -X POST http://localhost:8080/api/entries \
  -H "Content-Type: application/json" \
  -d '{"target": "192.168.1.0/24", "remark": "办公网段"}'
```

**删除白名单：**
```bash
curl -u admin:admin123 -X POST http://localhost:8080/api/delete \
  -H "Content-Type: application/json" \
  -d '{"target": "192.168.1.0/24"}'
```

**更新备注：**
```bash
curl -u admin:admin123 -X POST http://localhost:8080/api/remark \
  -H "Content-Type: application/json" \
  -d '{"target": "192.168.1.0/24", "remark": "新备注"}'
```

**更新受保护端口：**
```bash
curl -u admin:admin123 -X POST http://localhost:8080/api/ports \
  -H "Content-Type: application/json" \
  -d '{"ports": "8080,9000-9010"}'
```

## 安全行为说明

程序启动后会：

1. 检查依赖命令是否可用
2. 检查受保护端口列表是否非空
3. 备份当前 `iptables` 规则到 `data/backups/`
4. 重建自定义链并将其挂到 `INPUT`
5. 对白名单来源仅放行受白名单保护的 TCP 端口
6. 对其他来源访问这些端口执行 `DROP`
7. 对未匹配受保护端口的流量执行 `RETURN`，使其回到 `INPUT` 链继续处理

这意味着：

- **受保护端口**：仅白名单中的 `IP/CIDR` 可以访问，其他来源会被 `DROP`
- **其他端口**：不受本工具控制，保持系统原有访问策略（默认开放）

请务必在可控环境下操作。

## 自动回滚机制

程序会在启动后进入待确认状态。

若发生以下任一情况，会自动恢复启动前备份的防火墙规则：

- 超过确认窗口仍未手动确认
- 确认窗口内既没有管理页面/API 活动，也没有任何受保护端口的活跃 TCP 连接

默认确认窗口为 10 分钟。

> 注意：如果进程被强制终止、系统异常重启，或机器在程序恢复前失联，则自动回滚机制无法执行。

## Git 管理建议

项目已提供 `.gitignore`，默认忽略以下运行期/敏感文件：

- `data/config.json`
- `data/ip_store.json`
- `data/backups/`
- `ipset`、`ipset-admin` 等构建产物
- `.snow/`、`logs/`、`.env`、IDE 配置等

因此建议仅提交：

- 源码
- 模板
- `README.md`
- `data/config.example.json`

## 常用开发命令

格式化并构建：

```bash
gofmt -w main.go
go build ./...
```

## 风险提示

- 删除你当前来源 IP/CIDR 后，相关受保护服务访问可能立即中断
- 若未将 SSH 端口加入 `data/config.json` 的 `protectedPortRules`，则 SSH 不受该白名单策略控制（保持开放）
- 若将 SSH 端口加入白名单保护，请务必先把当前出口 IP 加入白名单，再进行验证
