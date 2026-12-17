# Changelog

本项目所有重要变更均记录于此文件。
格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [0.2.1] - 2026-12-17

### 🐛 Bug Fixes
- **修复确认弹窗目标标签竖排坍缩异常**：移除 `render_confirm_modal` 水平 `flex()` 容器内 `max_w_full().min_w_0().overflow_hidden()` 触发的 GPUI/Taffy `min-content` 坍缩问题，将标题、目标条与说明框统一改为整行 `w_full().whitespace_normal()` 布局，确保长标题、全局 MCP 复制确认弹窗及批量操作目标标签均正常横向展示并自然换行

## [0.2.0] - 2026-12-17

### 🚀 Features
- **零监听端口原生 `stdio` MCP Server (`agent-gate mcp` / `--mcp`)**：通过 `stdin`/`stdout` JSON-RPC 2.0 暴露 `list_hosts`、`ssh_exec`、`ssh_upload`、`ssh_download`，零本机端口监听、内置短空闲连接池、瞬断自动退避重试与脱敏审计日志 (`mcp_audit.log`)，桌面端「MCP 接入」页提供全客户端接入指引与托管机器代号速查
- **Termius 原生 Rust 本地离线全量同步与层级分组管理**：免运行 Termius，原生只读解析 IndexedDB (LevelDB + Snappy + V8 Structured Clone) 与系统凭据库 `localKey` (XSalsa20-Poly1305)，支持嵌套分组树、`known_hosts` 规范化导入、以 Termius 为准去重同步与桌面端分组折叠/筛选/批量分组管理
- **全工作台机器代号一键复制**：在左侧主机卡片、右侧详情顶栏、「本地隔离凭证 → Agent 登录用户」、新建/编辑弹窗、批量管理工作台（支持批量按行复制）及「MCP 接入」代号速查卡片全面支持一键复制纯代号，并新增 `Cmd/Ctrl+Shift+C` 全局快捷键
- **Termius 风格工作台、设置页、关于页与内置版本更新检查**：重构左侧固定导航栏与分组树，新增 4 大分类设置页（通用/安全/网络重试/MCP 与导入）、独立「关于软件」页与应用内 GitHub Release 自动检查更新（含平台安装包精准匹配与域名白名单校验）
- **批量管理工作台与开机自启动模式**：新增主机批量启停、并发测试、批量分组、批量认证策略变更与二次确认清理；新增跨平台开机自启动开关并支持选择「默认最小化到菜单栏/托盘」或「启动时打开主窗口」
- **OpenSSH `ssh_config` 批量导入**：新增 `import-ssh-config` CLI 与桌面端导入入口，自动规范化去重代号并安全导入 `IdentityFile` 私钥

### 🔒 Security & Bug Fixes
- **主密钥钥匙串托管与 Fail-closed 保护加固**：主密钥写入并回读验证系统凭据库成功后自动覆写删除磁盘 `master.key`；`load_or_create_master_key` 全量改用 `fs::symlink_metadata` 区分 `NotFound` 与权限/悬空软链异常，绝不在异常状态下生成新密钥覆盖系统钥匙串
- **MCP 本地文件路径白名单沙箱与同句柄有界读取**：`ssh_upload` / `ssh_download` 限制在工作区 / 临时目录 / `AGENTGATE_MCP_ALLOWED_DIRS` 白名单内，逐级拦截符号链接、悬空软链、`$HOME` 隐藏配置及工作区高危文件；MCP 上传与 `ssh_config` `IdentityFile` 统一复用带 `(dev, ino)` 校验的有界单句柄读取器与跨平台大小写感知路径比对
- **SFTP 只读上传顺序与敏感载荷缓冲区零化**：原子临时文件与直接覆写回退路径统一先以 `0o600` 写入全部数据分块后再 `FSETSTAT` 落盘最终权限（修复向 Windows OpenSSH / NFSv3 上传 `0400`/`0444` 文件失败问题）；消费 SFTP 接收帧前擦除底层已用容量区，并将 MCP `stdio` 请求/响应行缓冲接入 `ZeroizingString` / `ZeroizingBytes`
- **TOFU 主机公钥算法协商与 Termius 按层就近认证决策**：连上游前按已绑定公钥算法置顶协商（兼容 ECDSA/RSA）并规范化比对；修复 Termius 父分组默认私钥跨层抢占主机自身显式密码的问题，保留同层 `fallback_password` 支持公钥被拒自动回退密码
- **跨进程 `vault.lock` 事务、SSH 通道回执透传与易失自启动路径拦截**：桌面端全量写操作接入跨进程排他锁事务，避免覆盖后台 `agent-gate mcp` 新绑定 TOFU 指纹；本地 SSH 中转 `env_request` 按 RFC 4254 同步透传上游回执；拦截 macOS `/Volumes`/`AppTranslocation`、Linux `/tmp`/全局可写目录及 Windows `%TEMP%` 易失路径注册开机自启动
- **界面交互、托盘与构建链路修复**：优化主机卡片与详情顶栏布局彻底解决长代号被挤压遮挡及冗余重复备注截断残字问题；修复跨平台托盘状态同步与审计日志同句柄增量读取；声明 `rust-version = "1.91"` 并锁定 CI/Release 工具链版本与校验门禁

## [0.1.12] - 2026-11-25

### 🚀 Features
- **顶部状态提示升级为悬浮通知（Toast）**：移除原先占据文档流高度的常驻状态条，改为工作区顶层绝对定位悬浮通知，避免提示弹出时导致主界面整体下移；启动默认不常驻展示，常规提示 `3.2s` / 错误提示 `6.0s` 自动消失，支持手动点击 `×` 关闭并通过递增序号防止旧定时器误清后续新通知
- **机器代号列表支持拖拽更改排序并持久化**：左侧主机卡片新增拖拽手柄、浮动拖拽预览卡片与上/下半区 `2px` 插入位置指示线（含相邻项防空操作吸附与拖拽期间行内按钮命中放行），松手即更新列表顺序并写回 `vault.enc`，重启后保持自定义排序

### 🐛 Bug Fixes
- **修复粘贴单行无换行或格式受损的 OpenSSH / PEM 私钥解析失败问题**：`TextField` 为私钥输入框启用 `allow_newlines` 与 PEM 粘贴换行保留（渲染层将换行映射为空格保持单字节光标对齐）；`ssh_relay` 新增 `normalize_private_key_pem` 与 `decode_upstream_private_key`，支持自动规整单行拼接 PEM、字面 `\n`、首尾缺损横线并按 70/64 列重建标准 PEM，同时对加密私钥口令、误贴公钥、误填本地路径及 PuTTY `.ppk` 给出明确中文排错提示

## [0.1.11] - 2026-11-17

### 🚀 Features
- **工作台外边距与卡片化布局优化**：为主工作台画布与顶栏建立统一外边距留白与最小窗口尺寸保护（`1040×680`），将状态条、左侧机器代号列表、右侧主机概览、本地凭证/Agent 配置双栏与底部审计日志重构为对齐的独立圆角卡片，并为编辑弹窗与确认弹窗增加视口安全外边距
- **单行输入框双击选词与三击全选**：`TextField` 补齐鼠标单击定位、双击按词选中及拖拽扩选、左键三击全选（含掩码密码框双击/三击全选）与多击手部微抖动保护

### 🐛 Bug Fixes
- **修复固定端口中转「停止 -> 立即启动」后新监听被误杀的问题**：为中转运行实例与事件引入唯一 `instance_id` 生命周期隔离，防止旧协程延迟发出的 `Stopped` 事件按相同固定端口误关停新监听，并为固定端口快速重绑增加 `AddrInUse` 短时退避重试
- **修复 `keyboard-interactive` 认证被拒问题**：在本地 SSH 服务端 `MethodSet` 中正式宣告 `KeyboardInteractive`，确保系统 `ssh`、PAM 及 MobaXterm 等客户端使用交互式挑战应答认证时正常通过
- **修复远端未启用子系统（如 `sftp`）时客户端死等挂起的问题**：`subsystem_request` 改为同步等待并真实透传上游 `CHANNEL_SUCCESS` / `CHANNEL_FAILURE`；同时为远端端口转发（`-R`）与 Unix Socket 转发补齐显式拒绝与安全审计日志
- **修复窗口快捷键焦点断链与弹窗异步状态串台**：维护全局视图焦点链使未点击输入框或关闭编辑弹窗后 `Esc` / `Enter` / `Tab` / `Cmd+W` 均可靠生效；统一收敛弹窗关闭状态清理，通过会话序号隔离慢速「测试连接」跨弹窗回调，并在新建主机测试通过后自动保留已验证的 TOFU 主机指纹
- **修复首次演示种子启动重复绑定与退出持久化顺序问题**：避免 `AGENTGATE_DEMO_SEED` 与 `running_host_ids` 自动恢复重复并发启动，并在退出前先保存运行态列表再释放监听句柄

## [0.1.10] - 2026-11-16

### 🐛 Bug Fixes
- **修复本地密码重启后失效、必须重新复制的问题**：`agent_password` 反序列化不再在字段缺失时当场生成一次性随机密码；空密码只在加载时补一次并立即写回加密仓库，之后除非手动修改或点击重置，否则保持不变
- **本地固定密码与专用密钥同时有效**：本地 SSH 服务端不再因界面上的「密码 / 密钥」切换而拒绝另一种认证；空的 keyboard-interactive 探测会退回 `password` 与 `publickey`，避免客户端卡在错误认证方式
- **测试失败信息不再遮挡按钮**：顶栏状态改为独立换行条，最多两行，搜索、新建、全停不再被长错误盖住；新建/编辑弹窗里的测试结果单独换行并限制高度，可滚动、可复制，测试连接、取消、创建固定在弹窗底部

### 🚀 Features
- **一级列表可直接测试上游**：每条机器代号右侧增加「测试」按钮，不必先打开编辑弹窗
- **文案去掉「临时密码」**：界面、确认框、日志与复制模板统一改为「本地密码 / 重置」

## [0.1.9] - 2026-11-12

### 🚀 Features
- **新增「上游测试」功能**：在主工作台右侧详情顶栏新增「测试」按钮，并在新建/编辑主机弹窗底部新增「测试连接」按钮，支持一键异步实测真实上游主机的 TCP/代理连通性、SSH 协议握手、真实密码/私钥认证与 TOFU 主机指纹绑定，实时显示毫秒耗时与分阶段故障详情
- **自动恢复中转运行态**：在 `ui_state.json` 中持久化 `running_host_ids`，应用启动或重启时自动按原固定端口与固定密码恢复此前运行中的中转监听

### 🐛 Bug Fixes
- **修复非交互式 AI Agent / `sshpass` 连接误报「临时密码已过期」的问题**：将 Agent 提示词卡片中的 `AuthMode` 规范为 `Password`（本地固定密码），将本地 SSH 服务端认证方式收敛为 `Password` + `PublicKey`（避免非交互式工具卡在 `keyboard-interactive` 阶段），并在密码比对时自动裁剪首尾空白与换行符

## [0.1.8] - 2026-11-12

### 🚀 Features
- **增强左侧主机列表选中态视觉辨识度**：选中条目启用 4px 亮青色左边框、全周强调色描边、高对比度青绿着色底色（悬停保持高亮）、代号文字亮色突出及「当前」实心胶囊徽标，深浅色主题下一眼可辨

### 🐛 Bug Fixes
- **修复 MobaXterm 连接本地中转后终端命令行卡死的问题**：在 `LocalSshHandler` 中显式实现 `x11_request`（立即返回 `CHANNEL_FAILURE`）与 `channel_open_x11`，防止 MobaXterm 默认发送的 `x11-req` 因无响应而错配吞掉后续 `shell` 的 `CHANNEL_SUCCESS`；同时将本地通道升级为带独立窗口流控的 `ChannelWriteHalf<ServerMsg>`，并补齐本地服务端 `keyboard-interactive` 认证支持
- **修复 Windows 下无法拖动窗口调整位置的问题**：将 `.track_focus` 从包裹顶栏的外层根容器下移至工作区主体容器，消除点击顶栏拖拽区时触发 `window.prevent_default()` 吞掉 `WM_NCLBUTTONDOWN (HTCAPTION)` 的问题，并为整条顶栏空白区开启原生拖拽与双击最大化/还原

## [0.1.7] - 2026-11-12

### 🛡️ Security
- **主密钥信封加密与系统钥匙串托管**：将本地 `master.key` 升级为 `PBKDF2-HMAC-SHA256`（100,000 次迭代 + 16B 随机盐）结合 `AES-256-GCM` 的信封加密格式（`AGTMK01\0` 头），并在 macOS 默认数据目录下优先托管至系统钥匙串（Keychain `io.agentgate.desktop.vault`），同时自动兼容并无损升级旧版 32 字节密钥文件
- **强制本地回环绑定校验**：新增 `RelayHost::validate_loopback_bind_host`，在 UI 表单提交、本地配置加载与 `start_host_relay` 启动层强制校验监听地址必须为回环地址（`127.0.0.0/8`、`::1` 或 `localhost`），彻底阻断 `0.0.0.0` 或局域网/公网 IP 绑定
- **默认阻断 `direct-tcpip` 横向端口转发**：在本地 SSH 服务端默认拦截 AI Agent 发起的 `direct-tcpip`（`ssh -L` / `-W` / `-D`）端口转发请求并记录审计告警，防止利用跳板横向探测远端内网或云元数据服务
- **代理握手 CRLF 与控制字符注入拦截**：在 `connect_via_proxy` 入口严格校验目标主机名、代理地址及代理账号密码，拒绝任何空白符或控制字符（`\r`、`\n`、`\0` 等）
- **加密仓库并发互斥与 `0600` 原子写入**：为 `save_hosts` 增加进程级互斥锁与随机 UUID 临时文件，并在 Unix 下通过 `OpenOptionsExt::mode(0o600)` 原子创建 `0600` 权限文件；临时密码轮换/销毁改用 `std::ptr::write_volatile` 防死代码消除擦除

### 🐛 Bug Fixes
- 移除 GPUI 主线程中同步阻塞的 `global_tokio_runtime().block_on(start_host_relay(...))`，改为异步后台调度与 `oneshot` 回调更新 UI 状态
- 专用密钥文件名拼入 `host_id` 短标识（`<codename>_<short_uuid>_id_ed25519`），防止在大小写不敏感文件系统上发生密钥覆盖或误删
- 基于主机条目 `id` 确定性派生本地 SSH 服务端 Ed25519 HostKey，避免重启中转服务后本地指纹频繁变更
- 加固 Windows 窗口句柄回退查找与 `icacls` 状态日志告警，并在 CI 流程中新增 `Cargo.toml` 与 `assets/Info.plist` 版本一致性校验

## [0.1.6] - 2026-11-12

### 🐛 Bug Fixes
- 修复连接 MikroTik RouterOS (`ROSSSH`) 等通告 `cipher = none` 的设备时返回 `MethodSet([])` 拒绝认证的问题：彻底移除上游 `Preferred` 中的 `russh::cipher::NONE` 与 `CLEAR`，按现代 AEAD/CTR 优先、传统 CBC 兜底顺序排列算法，并补齐 `ext-info-c` 与 `kex-strict-c-v00@openssh.com` 扩展协商

## [0.1.5] - 2026-11-12

### 🚀 Features
- 重绘密码显隐矢量小眼睛图标：采用标准 Lucide `24x24` 饱满杏仁眼比例（眼宽 `20`、眼高 `14.4`、空心圆瞳孔半径 `3.3`），闭眼态自动按斜线走廊裁切分段缺口并绘制左上至右下贯穿斜杠

### 🐛 Bug Fixes
- 修复交互式 SSH 终端连接后卡死的问题：在 `pty_request`、`env_request`、`shell_request`、`exec_request`、`subsystem_request`、`window_change_request` 中向远端转发后立即同步调用 `session.channel_success(channel)`，并将通道写半部升级为无跨 `.await` 锁持有的 `Arc<ChannelWriteHalf>`，解决客户端连续发送 `pty-req + env + shell` 时 `CHANNEL_SUCCESS` 被覆盖丢失的问题
- 修复 macOS 与 Windows 端窗口最大化与还原问题：macOS 端为绿色缩放按钮挂载 `NSClickGestureRecognizer` 绕过 `Accessory` 模式下失效的私有 handoff 追踪；Windows 端改用主线程隐藏 Owner 窗口移除任务栏图标并全量使用 `ShowWindowAsync` 异步投递，避免在 `on_input` 持有 GPUI `Window` 借用期间同步重入 `WM_SIZE` 导致布局不刷新或最大化遮挡任务栏
- 修复菜单栏右键「显示 / 隐藏工作台」失效及窗口过度置顶问题：右键菜单按 `is_window_currently_shown()` 确定性切换显隐，拉起时脉冲置顶并在同一事件帧末尾立即恢复 `NSNormalWindowLevel (0)`，确保其他窗口获得焦点时正常覆盖在本程序上方

## [0.1.4] - 2026-11-11

### 🐛 Bug Fixes
- 修复 Windows 端出现内外两套窗口控制按钮的问题：开启 `TitlebarOptions::appears_transparent` 隐藏 Windows 外层原生标题栏，仅保留内部工作台顶栏控制按钮，并为顶栏空白区域绑定 `WindowControlArea::Drag` 原生拖拽与双击最大化/还原
- 修复 Windows 端内部顶栏关闭（`×`）、最小化（`—`）、最大化/还原（`□`）及系统托盘「显示 / 隐藏工作台」点击无效的问题：按 `Zed::Window` 类名 + `AgentGate` 标题 + 当前进程 PID 精确查找主窗口（彻底排除系统 `Default IME` 隐藏窗口干扰），并使用 `IsZoomed` 支持最大化与还原双向切换
- 修复 macOS 与 Windows 端菜单栏 / 托盘「显示 / 隐藏工作台」在多显示器或窗口被同屏其他应用遮挡时切换失效的问题：基于 `CGWindowListCopyWindowInfo` 计算同屏上层窗口实际遮挡面积，并在模态右键菜单关闭前后同步执行窗口显隐与激活
- 增强上游 `root` 账号密码被拒时的诊断提示，明确提示排查远端 `/etc/ssh/sshd_config` 的 `PermitRootLogin yes` 配置

## [0.1.3] - 2026-11-11

### 🚀 Features
- 全界面按钮名称精简（`+ 新建`、`全停`、`启动`/`停止`、`编辑`、`删除`、`密码`/`密钥`、`复制`、`轮换`/`重置`、`复制卡片`、`复制命令`、`当前`/`全部`）
- 为主工作台「本地隔离凭证」与新建/编辑弹窗内的密码项新增纯几何小眼睛显隐切换图标按钮及一键「复制」按钮
- 将底部面板精简更名为「日志」，完整输出故障阶段（TCP直连/代理握手/SSH协商/身份认证）、毫秒耗时与远端允许认证方式，并支持单条日志一键复制与顶部「复制全部」
- 为上游 SSH 客户端开启全量 KEX、HostKey（含 `Ed25519`、`ECDSA P256/P384/P521`、`RSA SHA512/SHA256/SHA1`）、Cipher 与 MAC 算法兼容，并在 `password` 认证未通过时自动回退尝试 PAM `keyboard-interactive` 交互式认证

### 🐛 Bug Fixes
- 修复 Windows 与 Linux 平台缺失最小化、最大化、关闭窗口控制按钮的问题：全平台统一采用 `WindowKind::Normal`，Windows 端补齐 `WS_OVERLAPPEDWINDOW` 样式并通过隐藏托盘宿主窗口 `GWLP_HWNDPARENT` 隐藏任务栏图标（同时在非 macOS 顶栏右侧提供最小化/最大化/关闭图标按钮）
- 修复 macOS `Accessory` 模式下绿色最大化按钮点击无响应的问题（配置 `NSWindowCollectionBehaviorFullScreenNone` 并绑定 `zoom:`）
- 修复 macOS 多显示器下右键点击菜单栏图标时菜单跳回主窗口所在屏幕的问题（改为按鼠标全局坐标 `[NSEvent mouseLocation]` 在当前屏幕弹出），并修复右键菜单「显示 / 隐藏工作台」因菜单自身焦点导致无法隐藏窗口的问题
- 修复单行输入框粘贴文本时可能带入隐藏换行符（`\r` / `\n`）导致上游密码认证失败的问题

## [0.1.2] - 2026-11-11

### 🚀 Features
- 重构主工作台界面为左侧紧凑代号导航栏 + 右侧连续三段式详情工作台（主机状态顶栏、本地隔离凭证与 AI Agent 配置双栏并排、底部常驻实时审计流），新建与编辑主机改为独立居中模态弹窗
- 新增本机监听地址（`local_bind_host`）、固定本机端口（`local_port`）与固定 Agent 连接密码（`agent_password`）持久化及弹窗内自定义编辑能力；新建后除手动修改或点击轮换外，端口与密码始终保持固定不变
- 为 macOS 菜单栏图标与 Windows 系统托盘图标新增右键上下文菜单（支持「显示 / 隐藏工作台」与「退出 AgentGate」安全退出）
- 顶部工具栏移除「收起到菜单栏」文字按钮，并将深浅色主题切换升级为纯几何太阳/弯月图标按钮

### 🐛 Bug Fixes
- 修复 macOS 下点击菜单栏图标有概率无法拉起窗口的问题：基于 `CGWindowListCopyWindowInfo` 实时窗口 Z 序检测遮挡状态、过滤 GPUI 内部 `500x500` 空窗口、在点击事件主线程同步执行 `orderFrontRegardless` 拉起置顶，并支持跨显示器与跨桌面空间（Spaces）自动跟随

## [0.1.1] - 2026-11-11

### 🛡️ Security
- 新增上游真实 SSH 主机公钥 TOFU（首次连接绑定）与恒定时间指纹校验，公钥变更时自动阻断连接并记录安全审计日志，防范中间人攻击
- 强化代号与真实身份隔离：仅允许唯一 `codename` 登录本地中转端口，禁止使用保留名 `agent` 或与真实远端用户名同名
- 扩展错误与断开消息脱敏：全量过滤真实主机地址、真实用户名、真实密码、私钥口令及代理服务器地址与账号密码，向 Agent 返回固定断开提示
- 新增主密钥、加解密缓冲区与轮换后临时密码的内存安全擦除（`write_volatile` + 编译器屏障），并加固 Windows `icacls` 权限设置的参数校验与生产环境演示种子隔离

### 🐛 Bug Fixes
- 修复编辑运行中主机配置时新代号/新地址/新代理未实时同步至监听实例的问题，并在修改代号时自动清理旧代号遗留私钥文件
- 修复快速重启单条中转时旧监听协程异步退出事件覆盖新实例运行状态的竞争问题
- 为 SOCKS5 / HTTP CONNECT 代理握手与上游 SSH 协议握手补充全阶段整体超时控制，并在远端通道关闭时主动清理本地通道写句柄
- 修复掩码密码输入框在包含多字节 UTF-8 字符时鼠标定位与切片边界未对齐的问题，修正 IME 预编辑选区偏移计算
- 修复 Windows 系统托盘通过 `GetForegroundWindow` 可能误绑定其它窗口的问题（改为按当前进程 PID 精确枚举主窗口），并补齐 Linux 状态栏窗口显隐控制

### 📝 Documentation
- 全面重构 `README.md`，补充隔离架构图、核心安全机制、三端安装包说明、快速使用流程、Agent 配置卡片示例与加密存储目录文档

### 🧰 Maintenance
- 将 GitHub Actions 发布流水线中的第三方 Action 全部固定至完整 Commit SHA，并使用单调递增序号保证跨午夜与同秒审计日志严格按发生顺序排列

## [0.1.0] - 2026-11-10

### 🚀 Features
- 基于 Rust + GPUI + russh 实现本地 SSH 安全隔离中转工作台，对外仅暴露机器代号、`127.0.0.1:<随机未占用端口>` 与临时密码或专用 Ed25519 密钥
- 支持真实主机地址、端口、账号与密钥经 `AES-256-GCM` (`vault.enc` + `0600` 权限) 本机加密持久化，永不进入 AI Agent 配置或剪贴板
- 支持上游直连、SOCKS5 代理与 HTTP CONNECT 隧道代理转发，完整透传 `exec`、`shell`、`pty`、`env`、`sftp` 通道
- 支持 macOS / Windows / Linux 三端菜单栏或系统托盘常驻运行，隐藏 Dock 与任务栏图标，全操作强制内置模态框二次确认

### 🧰 Maintenance
- 接入符合工程规范的多架构桌面安装包构建与 GitHub Release 自动化发布流水线（产出 macOS `.dmg` / `AgentGate.app`、Windows `-setup.exe` / `.zip`、Linux `.deb` / `.tar.gz`，含 SemVer Tag、Cargo.toml 版本与 CHANGELOG 强一致校验）
