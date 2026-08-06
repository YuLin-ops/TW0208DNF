# DFTWChannel

DFTWChannel 是一个用于调试台服 DNF 频道服和游戏服握手流程的 C# 项目。当前重点是让客户端能连上频道服，取得频道信息和脚本版本，并在进入游戏服后走到最小登录处理。

## 当前状态

- 频道服监听默认端口 `7001`，处理频道列表、频道脚本和 PVF 辅助读取。
- 游戏服监听默认端口 `10011`，可额外监听 `10056`。
- 游戏服连接后会发送 `NOTI_CHANNELINFO`。
- 收到 `CMD_LOGIN` 后会进入 SQLite，自动创建或更新账号，读取角色列表，并发送一个按原版 `Rijndael` 路径加密的最小 `CMD_LOGIN_RESULT`。
- `CMD_SELECT_CHARACTER` 已补出站 `CMD_OK(4)` 回包，但选角后的数据加载和进入赛利亚房间流程尚未实现（详见下文）。
- 头部字节已修复：服务器出站包头按 15 字节构建（`HeaderSize=15`），`FinalizeEncryptAndSeal` 已补齐 CRC32 + NOTI hash + PI hash；客户端入站仍按 13 字节包头读取。
- `CMD_CREATE_CHARACTER` / `5` 已加入诊断处理：如果确认创建后包到达服务端，会尝试原版 Twofish 入站解密并记录解析结果。
- `CMD_DELETE_CHARACTER` / `6` 尚未实现：原版使用 KASUMI (cryptoType=6) 解密 body 取 slot，当前虽有 `KasumiEngine` 和调试用的 `TryDecryptKasumiWithKeyScan`，但 `HandleDeleteCharacterAsync` 的解密流程未经客户端验证，尚未跑通。
- `CMD_RETURN_TO_SELECT_CHARACTER` / `7` 已实现：回 `CMD_OK(7)` + `NOTI_USERINFO`。

## 为什么之前停在 CMD_LOGIN

之前日志停在：

```text
[GAME] RX ... CMD_LOGIN ...
[GAME] CMD_LOGIN reached ... DB login response is the next stage.
```

原因是 `GameServer` 只识别到了 `CMD_LOGIN`，但没有连接 `SqliteStore`，也没有调用账号库、角色列表和回包逻辑。也就是说，这不是 SQLite 连接失败，而是游戏服登录的下一阶段没有实现。

参考原版 `D:\BaiduNetdiskDownload\neople\game\game.c` 后可以看到，原版 `df_game_r` 会把登录请求转换成内部 `SIG_LOGIN_DATA`，交给 DB 线程处理，再把结果派发回客户端。当前项目没有完整内部消息队列和全部原版结构，所以本仓库实现的是最小可继续调试的登录结果：

- `SIG_LOGIN_DATA` 长度按原版线索使用 `0x4358`。
- 登录结果码写入 `0xb8`，成功为 `0`。
- 角色数量写入 `0xdc`。
- 角色记录从 `0xe0` 开始，每条记录长度按 `0x94` 预留。

这一步能验证服务端已经从“只打日志”推进到“账号库 + 登录回包”。当前 `CMD_LOGIN_RESULT` 已按 `packetId % 14 == 1` 对齐到原版 `CNCryptoRijndael`，body 会补零到 16 字节边界，发送长度应为 `17263`。如果客户端仍不接受，下一步需要继续补齐原版 `SIG_LOGIN_DATA` 字段布局和客户端入包解密。

## 构建和运行

需要 Windows 和 .NET SDK。项目目标框架是 `net481`，平台目标是 `x86`。

在项目根目录运行：

```bat
build_dnf.bat
```

等价于：

```bat
dotnet build --nologo -v minimal -p:Platform=x86 .\src\DFTWChannel\DFTWChannel.csproj
.\src\DFTWChannel\bin\x86\Debug\net481\DFTWChannel.exe --game-host 127.0.0.1 --game-port 10011 --extra-game-port 10056 --channel siroco
```

常用参数：

```text
--host <ip>                 频道服监听 IP，默认 127.0.0.1
--port <port>               频道服端口，默认 7001
--game-host <ip>            游戏服监听 IP，默认 127.0.0.1
--game-port <port>          游戏服端口，默认 10011
--extra-game-port <port>    额外游戏服端口，可重复传入
--group <name>              服务器组名称
--channel <name>            频道名称
--data <path>               数据目录
--pvf <path>                Script.pvf 路径
--script <path>             channel_info.etc 路径
--max-users <number>        频道最大人数
--script-version <number>   脚本版本号
--cmd-packet-count <number> 游戏服 CMD 包数量，默认 0x25C
--noti-packet-count <number> 游戏服 NOTI 包数量，默认 0x22F
--blowfish-key-offset <number> 游戏服 BlowFish key 偏移，默认 0x18
```

当前客户端 `DNF.exe+319D70` 会检查游戏服在 `NOTI_CHANNELINFO` 里下发的两个包数量：

- CMD 包数量必须是 `0x25C` / `604`。
- NOTI 包数量必须是 `0x22F` / `559`。

原版 `D:\BaiduNetdiskDownload\neople\game\game.c` 中对应位置写的是 `0x25E` 和 `0x232`，和当前客户端不一致。项目默认值已经按当前 `DNF.exe` 调整；如果换另一套客户端，可以用上面的两个参数覆盖。

## 仍然弹包数量错误时

先看游戏服日志里的第一条 `[GAME] TX ... NOTI_CHANNELINFO`：

```text
[GAME] TX ... NOTI_CHANNELINFO size=1076 cmdPacketCount=0x25C notiPacketCount=0x22F
```

如果这里不是 `0x25C/0x22F`，说明运行的不是新编译产物，或者启动参数覆盖错了。

如果这里已经是 `0x25C/0x22F`，客户端还弹 `different from servers cmd and noti packet count`，当前问题就不是这两个数值没有写入，而是后续登录阶段仍未完全对齐。继续看 `CMD_LOGIN_RESULT`：

```text
[GAME] TX ... CMD_LOGIN_RESULT size=17263 ...
```

如果仍然看到旧的 `size=17255`，说明运行的还是旧产物；新的登录回包会按原版 `CNCryptoRijndael` 做 16 字节补齐，并使用 `NOTI_CHANNELINFO` 下发的 0x400 cipher key 中 `[8..23]` 作为 AES-128 key。现在日志也会把原服确认过的统计/安全包识别出来：

- `CMD_FRAME_LAG_STATISTICS` / `197`
- `CMD_LOADING_TIME_REPORT` / `254`
- `CMD_LAG_STATISTICS` / `282`
- `CMD_SECURITY_PROCESS_SCAN` / `283`
- `CMD_EXIT` / `3`

这些统计包在原服里只转发到统计或安全服务，不需要给客户端回包。若 `CMD_LOGIN_RESULT size=17263` 后马上出现 `CMD_EXIT`，说明包数量和登录回包加密/对齐已经不是第一疑点，下一步应继续补齐 `SIG_LOGIN_DATA` 的字段布局或入站包解密。

## 角色选择页后的包

客户端进入选择角色页后通常会继续发送以下游戏服命令：

- `CMD_SECURITY_CARD_AUTH_CANCEL` / `175`
- `CMD_INFORM_NOTICE` / `478`
- `CMD_USERINFO_REQ` / `8`
- `CMD_MERCENARY_INFO` / `442`，这个包可能只有 13 字节头、没有 body

这些包之前会被固定 15 字节包头读取逻辑读偏，典型日志是：

```text
invalid game header ... 01BA010D00000074F9BB990300015D
```

其中 `01 BA 01 0D 00 00 00 ...` 实际是 `CMD_MERCENARY_INFO(442)`、总长度 `13` 的空包。现在游戏服会先读 13 字节客户端包头，再按 `TotalSize - 13` 读取 body，避免把下一个包的前两个字节吞掉。

`CMD_INFORM_NOTICE(478)` 原服成功处理后会发送 `CMD_OK(478)`，包体为单字节 `01`。当前项目已补出站 BlowFish 加密路径，收到 `478` 后会写回：

```text
TX CMD_OK(478) size=23 cryptoType=2 blowfishKeyOffset=0x18
```

如果客户端仍停在创建角色前，可以临时用 `--blowfish-key-offset 0x20` 做对照；当前默认值 `0x18` 是按 Stage 客户端已能接受的 Rijndael key 偏移推断出的相邻 BlowFish key。

创建角色对应 `CMD_CREATE_CHARACTER` / `5`。如果点击“创建/确认创建”后日志只出现 `CMD_EXIT` / `3`，说明客户端没有把创建请求发到游戏服；如果日志出现 `CMD_CREATE_CHARACTER stored ... decode=twofish@0x..`，说明服务端已经从原版 Twofish 路径解出了 job、角色名和 eventFlag，并写入 SQLite。成功后当前会回 `CMD_OK(5)`：

```text
TX CMD_OK(5) size=31 cryptoType=5 twofishKeyOffset=0x..
```

原服随后还会发 `NOTI_USERINFO(2)` 并刷新角色基础信息；这部分 `make_basic_info` 布局仍在继续对齐。若仍提示 `body parse failed`，把该条 `CMD_CREATE_CHARACTER` 的 body 日志保留下来继续对齐 key graph 或包体布局。

## 数据和日志

- SQLite 数据库默认在输出目录的 `data\dftw_channel.sqlite`。
- 频道服日志默认写到输出目录的 `logs\channel.log`。
- 游戏服日志默认写到输出目录的 `logs\game.log`，控制台仍带 `[GAME]` 前缀显示。
- `Script.pvf` 默认从项目根目录 `data\Script.pvf` 查找。
- `schema.sql` 会复制到输出目录，用于初始化账号、角色、物品和频道会话表。

## PVF 辅助命令

```bat
DFTWChannel.exe --inspect-pvf
DFTWChannel.exe --list-pvf <filter>
DFTWChannel.exe --dump-pvf <path-in-pvf>
```

## 选角 → 进入赛利亚房间流程差距分析

> 参考文档：`选择角色进入赛利亚房间流程.md`（基于 `df_game_r.i64` 逆向）
> 参考抓包：`port10011_选角进城镇分析.md`（188 个包，真实台服 `.129:10011` 流量）

### 各阶段实现状态总览

| 阶段 | 状态 | 说明 |
|---|---|---|
| 登录 (CMD_LOGIN → CMD_LOGIN_RESULT) | ✅ 已通 | 账号自动创建/更新 + 角色列表 + Rijndael 加密回包 |
| 拉角色列表 (CMD_USERINFO_REQ → NOTI_USERINFO) | ✅ 已通 | 从 SQLite 读取角色列表回包 |
| 创建角色 (CMD_CREATE_CHARACTER) | ✅ 基本可用 | Twofish/XTEA 解密 body + 写入 SQLite + CMD_OK + NOTI_USERINFO |
| 删除角色 (CMD_DELETE_CHARACTER) | ❌ 未实现 | KASUMI 解密未经客户端验证，尚未跑通 |
| 返回选角 (CMD_RETURN_TO_SELECT_CHARACTER) | ✅ 已实现 | CMD_OK(7) + NOTI_USERINFO |
| **选角后数据加载** | ❌ 完全缺失 | 10 项 DB 请求全部未实现 |
| **选角后 NOTI 响应链** | 🟡 占位实现 | NOTI_403/452/561 + CMD_587 占位包已构造，精确格式待逆向对齐 |
| **开始游戏 (START_GAME)** | ❌ 完全缺失 | 无 handler、无世界地图逻辑 |
| **进入赛利亚房间** | ❌ 完全缺失 | goto_dungeon → 位置通知包未实现 |

### 缺失一：选角后数据加载（`DisPatcher_SelectCharac::process`）

原版服务器在 `CMD_SELECT_CHARACTER` 选角成功后，立即发起 10 项异步 DB 数据请求。当前 `HandleSelectCharacterAsync` 只回了 `CMD_OK(4)` 就结束，以下全部缺失：

| 序号 | 原版函数 | 地址 | 用途 | 当前状态 |
|---|---|---|---|---|
| 1 | `RequestDBCharac` | 0x81c6ca0 | 角色基础数据（charac_info） | ❌ 缺失 |
| 2 | `RequestDBInventory` | 0x81c6ee6 | 背包物品数据 | ❌ 缺失（表存在但无加载函数） |
| 3 | `RequestDBQuest` | 0x81c70c2 | 任务进度 | ❌ 缺失（无表无函数） |
| 4 | `RequestDBDungeonClear` | 0x81c7436 | 地牢通关记录 | ❌ 缺失 |
| 5 | `RequestLoadActionPointFromDBAndES` | 0x8121608 | 行动点 AP | ❌ 缺失 |
| 6 | `RequestDBKillMonsterInfo` | 0x81c7836 | 怪物击杀统计 | ❌ 缺失 |
| 7 | `requestLoadFromDBAndES` | 0x8133784 | 祭坛数据 | ❌ 缺失 |
| 8 | `RequestDBETC` | 0x81c7602 | ETC 扩展数据 | ❌ 缺失 |
| 9 | `RequestDBTicket` | 0x81c727c | 票据/券数据 | ❌ 缺失 |
| 10 | `RequestBlackCount` | 0x81c79f2 | 黑名单计数 | ❌ 缺失 |

另有 `DB_GetDeathTowerBestRecord`（死亡之塔最佳记录）、`CheckDailyScheduleTime`（每日定时）、`DB_GetUserRegdate`（注册日期）、`LimitNpcBuyItemInfoAll`（NPC 购买限制）等辅助请求也全部缺失。

### 缺失二：选角后的 NOTI/CMD 响应包

根据抓包分析，真实服务器在 `CMD_SELECT_CHARACTER(#36)` 之后立刻发出一串响应包。当前一个都没构造：

| 包 | opcode | 大小 | 用途 | 优先级 | 当前状态 |
|---|---|---|---|---|---|
| `NOTI_403` | 403 | 1B | 选角成功响应 | P0 核心 | ✅ 占位 |
| `NOTI_452` | 452 | 223B | 角色加载数据 | P0 核心 | ✅ 占位 |
| `NOTI_561` | 561 | ×7 | 地图/角色加载 | P0 核心 | ✅ 占位 |
| `CMD_587` | 587 | 108B | 进入游戏通知 | P0 核心 | ✅ 占位 |
| `NOTI_440` | 440 | - | 选角后通知 | P1 | ❌ |
| `NOTI_173` | 173 | 512B | 登录后大包 | P1 | ❌ |
| `NOTI_183` | 183 | ×3 | 登录后通知 | P1 | ❌ |
| `NOTI_416` | 416 | - | 登录后通知 | P1 | ❌ |
| `NOTI_272` | 272 | - | 登录后通知 | P1 | ❌ |
| `NOTI_53` | 53 | - | 选角后通知 | P1 | ❌ |

客户端选角后只收到 `CMD_OK(4)`，收不到后续加载包 → 卡在选角界面或加载超时。

### 缺失三：开始游戏处理（`DisPatcher_StartGame::process` @ 0x81ca2fe）

客户端在数据加载完成后发送 `MSG_START_GAME`，原版服务器有完整处理链。当前 `GameServer.cs` 包路由中没有 `START_GAME` 的 opcode 分支，以下全部缺失：

| 原版步骤 | 地址 | 用途 | 当前状态 |
|---|---|---|---|
| `check_error` | 0x81c9f6c | 校验状态(3或11)、PVP、传送、禁止移动等 | ❌ |
| `GetWorldMapIndex` | 0x86cebe0 | 获取世界地图 ID | ❌ |
| `find_world_map` | 0x83647a2 | 查找地图对象 | ❌ |
| `hasDeathTower` | 0x822b520 | 死亡之塔检查 | ❌ |
| `CheckInParty` | 0x80da314 | 组队检查 | ❌ |
| `CParty::game_start` | 0x859d718 | 开始游戏主流程 | ❌ |

### 缺失四：进入赛利亚房间（`CParty::game_start` → `goto_dungeon`）

这是"进城镇"的最后一步，当前完全缺失：

| 原版步骤 | 地址 | 用途 | 当前状态 |
|---|---|---|---|
| `make_basic_info` | 0x865a44e | 构建队伍成员信息包 | ❌ |
| `set_host` / `send_host_info` | 0x859dcc7 | 设置/通知主机 | ❌ |
| `isDungeonDifficultyInfromNotice` | 0x85be8a0 | 地牢难度通知 | ❌ |
| `make_blood_dungeon_info` | 0x859e0d2 | 血之地牢信息 | ❌ |
| `CheckClearQuestHellParty` | 0x859de2f | 地狱派对检查 | ❌ |
| `setWorldMapTowerArea` | 0x85bf300 | 塔区域设置 | ❌ |
| `send_to_party` | 0x859d14e | 通知队伍游戏开始 | ❌ |
| `getCurCharacVill` | 0x8645564 | 获取目标村庄 ID | ❌ |
| `Area::erase_user` | 0x86c2be4 | 从旧区域移除用户 | ❌ |
| 位置通知包 | - | unique_id + 村庄ID + 坐标 + 方向 + 可见性 | ❌ |
| `set_state(5)` | 0x867edb2 | 进入游戏状态 | ❌ |

村庄 ID 逻辑（`CUserCharacInfo::getCurCharacVill`）：PVP 村庄地图频道返回 10，PVP 频道返回 `charac_info[35]`，普通频道返回 `charac_info[34]`。赛利亚房间通常是新手起始村庄（村庄 ID 为 0）。

### 缺失五：数据库表结构

`schema.sql` 当前只有 4 张表（accounts、characters、character_items、channel_sessions），原版需要的以下表全部缺失：

| 数据类型 | 需要的表 | 当前状态 |
|---|---|---|
| 任务进度 | quests | ❌ 无表 |
| 地牢通关 | dungeon_clear | ❌ 无表 |
| 行动点 AP | action_points | ❌ 无表 |
| 击杀统计 | kill_monster | ❌ 无表 |
| ETC 扩展数据 | charac_etc | ❌ 无表 |
| 票据/券 | tickets | ❌ 无表 |
| 黑名单 | blacklist | ❌ 无表 |

`character_items` 表存在但 `SqliteStore` 没有按 character_id 加载背包的函数。

### 缺失六：选角错误检查（`DisPatcher_SelectCharac::check_error` @ 0x81c686e）

原版有完整的 10 项错误检查链，当前只有 slot 范围校验，缺少其余 9 项：

| 检查项 | 条件 | 错误码 | 当前状态 |
|---|---|---|---|
| 用户状态 | `get_state() != 2` | 0x7FFFFFFF | ❌ |
| 锁定创建 | `isLockedCreateCharac()` | 19 | ❌ |
| 实名认证 | `isHumanCertified() != 1` | 0x7FFFFFFF | ❌ |
| 预备角色 | PVP 频道角色号 0xFF | -1 | ❌ |
| 角色索引越界 | 索引 >= 0x24(36) | 4 | ✅ 有 slot 范围校验 |
| 角色名过滤 | 含敏感词 | 159 | ❌ |
| 角色名前缀 | 禁用前缀 | 8 | ❌ |
| 选择角色检查 | `checkSelectCharac() != 1` | -3 | ❌ |
| 删除锁定 | `isLockedDeleteCharac()` | 0x7FFFFFFF | ❌ |
| 数据加载锁 | `lock4DataLoad() != 1` | -4 | ❌ |

### 下一步建议优先级

1. ~~**P0-1**：实现 `CMD_SELECT_CHARACTER` 响应链骨架（先回固定占位的 NOTI_403/452/561 + CMD_587），打通「选角 → 进城镇」主路径~~ ✅ 已完成（占位实现）
2. **P0-2**：从 `df_game_r` 逆向提取 NOTI_403/452/561/CMD_587 的 body 字段格式，逐步对齐
3. **P0-3**：实现 `START_GAME` handler 和 `goto_dungeon` 位置通知包（NOTI_23 + NOTI_3）
4. **P1**：补齐登录后大包（NOTI_173/183/416/272）的 body 构造
5. **P1**：新建缺失的 DB 表 + `SqliteStore` 加载函数（背包、任务、ETC 等）
6. **P2**：补齐选角错误检查链

## 已知限制

- 当前 `CMD_LOGIN_RESULT` 已修正原版 Rijndael 加密和 16 字节补齐，但 `SIG_LOGIN_DATA` 仍是实验性最小实现，不保证客户端已经完全认可。
- 入站游戏包的完整解密和账号字段解析还没有完全还原，无法解析时会优先使用 `guest_<remote-ip>` 作为稳定账号名，最后才退回 `guest_<CRC32>`。
- 选角后的数据加载（10 项 DB 请求）尚未实现，NOTI 响应链（NOTI_403/452/561/CMD_587）已用占位包体实现，可等待客户端发送 START_GAME。
- 原版 DB 线程、内部消息队列和全部 `SIG_LOGIN_DATA` 字段还需要继续从 `df_game_r`/`game.c` 对齐。

## 临时屏蔽项（调试阶段）

以下日志/功能在调试阶段被暂时屏蔽，待相关流程跑通后需恢复：

| 屏蔽项 | 位置 | 说明 | 恢复条件 |
|---|---|---|---|
| `CMD_GAME_TICK(221)` RX 日志 | `GameServer.cs` 主循环 | 心跳包每秒一次，刷屏严重 | 无需恢复，心跳包日志无分析价值 |
| `CMD_GAME_TICK(221)` GENERIC 日志 | `HandleGenericCmdOkAsync` | 首次回复 + 重复跳过的日志 | 同上 |
| `CMD_CHECK_CONN(0)` RX 日志 | `GameServer.cs` 主循环 | 高频连接检查包 | 同上 |
| `CMD_66（旧方案）` RX 日志 + 回复 | `GameServer.cs` 主循环 + `IsAcceptedNoResponseCommand` | ~~选角后数据轮询请求~~（已改为分步响应） | ✅ 已移除屏蔽 |
