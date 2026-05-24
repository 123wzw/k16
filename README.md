# eBPF System Monitor

基于 eBPF 技术的系统监控工具，实时监控文件打开和网络连接行为，并通过 Prometheus + Grafana 展示 Top 10 活跃进程。

## 架构概述

```
┌─────────────┐     Ring Buffer     ┌─────────────┐
│  eBPF       │ ─────────────────> │  Go 程序     │
│  (内核态)   │                     │  (用户态)    │
└─────────────┘                     └──────┬──────┘
                                           │
                                           ▼
                                      /metrics
                                           │
                                           ▼
┌─────────────┐                     ┌─────────────┐
│  Grafana    │ <────────────────── │  Prometheus │
│  可视化     │   拉取指标          │  时序数据库  │
└─────────────┘                     └─────────────┘
```

## 功能特性

- **文件打开监控**: 挂载 `sys_enter_openat` tracepoint，监控所有文件打开操作
- **网络连接监控**: 挂载 `sys_enter_connect` tracepoint，监控 TCP 连接建立
- **安全告警**: 检测非 root 进程写入敏感文件（如 /etc/passwd）并发送告警
- **Webhook 支持**: 支持钉钉和 Slack Webhook 告警通知
- **高性能**: 使用 eBPF ring buffer 进行内核-用户空间数据传输
- **指标暴露**: 通过 Prometheus 客户端暴露 `/metrics` 接口
- **可视化**: Grafana Dashboard 展示 Top 10 活跃进程
- **BTF 兼容性**: 自动检测并处理 BTF (BPF Type Format) 可用性问题
- **系统诊断**: 内置系统兼容性检查，帮助快速定位问题

## 系统要求

- Linux Kernel >= 5.8 (支持 BPF CO-RE)
- Go >= 1.21
- Docker & Docker Compose
- Clang/LLVM >= 14
- libbpf-dev
- **Kernel BTF 支持**: CONFIG_DEBUG_INFO_BTF=y

## 安装依赖

### Ubuntu/Debian

```bash
sudo apt-get update
sudo apt-get install -y clang-14 llvm-14 libbpf-dev linux-headers-$(uname -r)
sudo apt-get install -y linux-tools-$(uname -r) linux-cloud-tools-$(uname -r)
```

### BTF (BPF Type Format) 安装

BTF 是 BPF CO-RE 运行的必要条件：

```bash
# Ubuntu 20.04+ / Debian 11+
sudo apt-get install -y dwarves

# 验证 BTF 是否可用
ls -la /sys/kernel/btf/vmlinux
```

如果 `/sys/kernel/btf/vmlinux` 不存在，需要：
1. 升级内核到 5.8+
2. 确保内核编译时开启了 `CONFIG_DEBUG_INFO_BTF=y`
3. 或安装 `linux-tools-$(uname -r)` 包

## 快速开始

### 1. 运行系统兼容性检查

```bash
chmod +x check-system.sh
sudo ./check-system.sh
```

### 2. 构建 eBPF 监控程序

```bash
make build
```

### 3. 启动 Prometheus 和 Grafana

```bash
make docker-up
```

### 4. 运行 eBPF 监控程序

```bash
make run
```

或者手动运行：

```bash
sudo ./ebpf-monitor
```

程序启动时会显示系统诊断信息：

```
=== System Diagnostics ===
OS: linux/amd64
Kernel Version: 5.15.0
Root Privileges: true
BTF Available: true
BPF FS Mounted: true
Tracepoint sys_enter_openat: true
Tracepoint sys_enter_connect: true
==========================
```

### 5. 访问 Grafana

打开浏览器访问 `http://localhost:3000`

- 用户名: `admin`
- 密码: `admin`

Dashboard 会自动加载，名为 "eBPF System Monitor"

## Prometheus 指标

| 指标名称 | 类型 | 描述 |
|---------|------|------|
| `ebpf_file_open_total` | Counter | 文件打开操作总数 |
| `ebpf_network_connect_total` | Counter | 网络连接操作总数 |
| `ebpf_process_activity_score` | Gauge | 进程活跃度评分 |

## 项目结构

```
.
├── bpf/
│   ├── compat.h                 # BPF CO-RE 兼容性头文件
│   └── monitor.bpf.c            # eBPF C 程序
├── grafana/
│   ├── dashboards/
│   │   └── ebpf-top-processes.json  # Grafana Dashboard
│   └── provisioning/
│       ├── datasources/
│       │   └── prometheus.yml       # Prometheus 数据源配置
│       └── dashboards/
│           └── dashboard.yml        # Dashboard 配置
├── check-system.sh              # 系统兼容性检查脚本
├── docker-compose.yml           # Docker Compose 配置
├── prometheus.yml               # Prometheus 配置
├── go.mod                       # Go 模块依赖
├── main.go                      # Go 主程序
├── Makefile                     # 构建脚本
└── README.md                    # 说明文档
```

## BTF 兼容性处理

### 什么是 BTF？

BTF (BPF Type Format) 是一种存储内核调试信息的格式，使得 BPF 程序可以在不同内核版本之间移植（CO-RE: Compile Once - Run Everywhere）。

### 本项目的 BTF 兼容性处理

1. **自动检测**: 程序启动时自动检测系统 BTF 可用性
2. **多路径搜索**: 从多个位置尝试加载 BTF：
   - `/sys/kernel/btf/vmlinux`
   - `/boot/vmlinux-$(uname -r)`
   - `/usr/lib/debug/boot/vmlinux-$(uname -r)`
3. **降级模式**: 如果 BTF 不可用，程序会尝试无 CO-RE 模式运行
4. **详细错误信息**: 提供 BTF 相关错误的诊断和修复建议

### 解决 BTF 相关问题

**问题 1: permission denied 错误**

原因：
- 没有 root 权限
- BPF 文件系统未挂载
- 内核 LSM (Linux Security Modules) 限制

解决：
```bash
# 1. 使用 sudo 运行
sudo ./ebpf-monitor

# 2. 挂载 BPF 文件系统
sudo mount -t bpf bpf /sys/fs/bpf

# 3. 检查 LSM 配置
sudo cat /sys/kernel/security/lsm
```

**问题 2: BTF 未找到**

解决：
```bash
# Ubuntu/Debian
sudo apt-get install -y linux-tools-$(uname -r) linux-cloud-tools-$(uname -r)

# 或者重新编译内核开启 CONFIG_DEBUG_INFO_BTF=y
```

**问题 3: verifier error**

原因：eBPF 验证器拒绝了程序

解决：
- 检查程序中是否有不安全的内存访问
- 确保所有指针访问都经过边界检查
- 查看详细的验证器日志

## eBPF 程序说明

### 挂载点

1. **sys_enter_openat**: 捕获文件打开系统调用
   - 采集: PID、进程名、文件名

2. **sys_enter_connect**: 捕获网络连接系统调用
   - 采集: PID、进程名、目标 IP、目标端口

### 数据结构

```c
struct event {
    __u32 pid;           // 线程 ID
    __u32 tgid;          // 进程 ID
    char comm[16];       // 进程名
    __u64 timestamp;     // 时间戳
    __u8 type;           // 事件类型 (0: open, 1: connect)
    // 事件数据
};
```

### 兼容性设计

- 使用通用的 `tracepoint_sys_enter_args` 结构替代内核特定结构
- 避免直接依赖内核内部数据结构
- 使用 CO-RE 宏进行安全的字段访问

## Grafana Dashboard 面板

1. **File Open Rate by Process**: 各进程文件打开速率趋势图
2. **Network Connect Rate by Process**: 各进程网络连接速率趋势图
3. **Top 10 Active Processes**: Top 10 活跃进程表格
4. **Total File Opens**: 文件打开总数统计
5. **Total Network Connections**: 网络连接总数统计

## 常用命令

```bash
# 系统兼容性检查
sudo ./check-system.sh

# 检查依赖
make check-deps

# 构建程序
make build

# 生成 eBPF 绑定代码
make generate

# 运行监控程序
make run

# 诊断命令
make diag

# 启动 Prometheus + Grafana
make docker-up

# 停止 Prometheus + Grafana
make docker-down

# 清理构建产物和 BPF maps
make clean
```

## 排查问题

### 1. permission denied

```
ERROR: Failed to load BPF objects: permission denied
```

**检查清单**：
- ✅ 使用 `sudo` 运行程序
- ✅ 内核版本 >= 5.8
- ✅ `/sys/fs/bpf` 已挂载
- ✅ 内核开启了 `CONFIG_BPF_SYSCALL=y`
- ✅ 没有 LSM (如 AppArmor/SELinux) 阻止 BPF 操作

**诊断命令**：
```bash
# 检查内核配置
zcat /proc/config.gz | grep -E 'CONFIG_BPF|CONFIG_DEBUG_INFO_BTF'

# 检查 BPF 挂载
mount | grep bpf

# 检查 unprivileged_bpf_disabled
cat /proc/sys/kernel/unprivileged_bpf_disabled
```

### 2. BTF 相关错误

```
BTF error: BTF not found. Please ensure kernel has BTF enabled
```

**解决**：
```bash
# 安装 BTF 支持包
sudo apt-get install -y linux-tools-$(uname -r)

# 或者使用 pahole 生成
sudo apt-get install -y dwarves
```

### 3. verifier error

查看详细的验证器日志来定位问题：
```bash
sudo dmesg | grep -i bpf
```

### 4. 无法连接到监控指标

检查 9090 端口是否被占用：
```bash
netstat -tlnp | grep 9090
```

### 5. Prometheus 无法拉取指标

确保监控程序正在运行，并且 Docker 容器可以访问宿主机的 9090 端口。

## 许可证

Dual BSD/GPL
