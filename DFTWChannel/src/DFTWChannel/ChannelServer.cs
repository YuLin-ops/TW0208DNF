using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DFTWChannel
{
    /// <summary>
    /// 台服 DNF 频道服务器模拟端
    /// 
    /// 对应 df_channel_r 二进制中 ChannelServiceApp::ChannelService 的核心功能
    /// 
    /// 台服 Channel 协议与 2008 国服完全不同：
    /// - 入口握手：CS_CONNECT (id=11) 使用 Rijndael(AES) 加密验证 "dnf_game"
    /// - 频道列表：CS_ASK_CHANNEL_INFO (id=1) → SC_ASK_CHANNEL_INFO
    /// - 脚本检查：CS_CHECK_SCRIPT_VERSION (id=5) → SC_CHECK_SCRIPT_VERSION
    /// - 脚本下载：CS_GET_SCRIPT (id=9) → SC_GET_SCRIPT
    /// 
    /// 数据流：包体构建 → wrapEncrypt 加密 → compress2 压缩 → 发送
    /// </summary>
    internal sealed class ChannelServer : IDisposable
    {
        private readonly ServerOptions _options;
        private readonly SqliteStore _store;
        private readonly TcpListener _listener;
        private readonly ChannelCipher _cipher;
        private readonly ManualResetEventSlim _stopped = new ManualResetEventSlim(false);

        /// <summary>服务器组列表（最多 128 组，对应 binary 中 Servers[128]）</summary>
        private ServerGroup[] _serverGroups;

        /// <summary>频道脚本数据</summary>
        private ChannelScript _channelScript;

        private volatile bool _running;

        /// <summary>当前在线用户数</summary>
        private int _currentUserCount;

        public ChannelServer(ServerOptions options, SqliteStore store)
        {
            _options = options;
            _store = store;
            var address = IPAddress.Parse(options.Host);
            _listener = new TcpListener(address, options.Port);

            // 初始化加密密钥
            var encKey = ChannelCipher.CreateEncryptionKey();
            _cipher = new ChannelCipher(encKey);

            // 初始化服务器组
            _serverGroups = BuildServerGroups();
            LogChannelRoute();

            // 尝试加载频道脚本
            LoadChannelScript();
        }

        /// <summary>
        /// 构建服务器组列表
        /// 优先从固定 channel_info/channel_info.etc 的 [server] 段构建。
        /// </summary>
        private ServerGroup[] BuildServerGroups()
        {
            var scriptGroups = TryBuildServerGroupsFromScript();
            if (scriptGroups.Length > 0)
                return scriptGroups;

            var group = new ServerGroup { GroupName = "siroco" };
            group.Channels.Add(CreateChannelRecord("#ch.11", 60000, _options.GamePort));
            group.Channels.Add(CreateChannelRecord("#ch.56", 600, _options.GetExtraGamePortOrDefault(0, 10056)));
            return new[] { group };
        }

        private ServerGroup[] TryBuildServerGroupsFromScript()
        {
            var scriptPath = _options.ChannelScriptPath;
            if (string.IsNullOrEmpty(scriptPath) || !File.Exists(scriptPath))
                return new ServerGroup[0];

            try
            {
                var groups = new List<ServerGroup>();
                ServerGroup currentGroup = null;
                var inServerBlock = false;
                var waitingForGroupId = false;

                foreach (var rawLine in File.ReadAllLines(scriptPath, Encoding.ASCII))
                {
                    var line = rawLine.Trim();
                    if (line.Length == 0)
                        continue;

                    if (string.Equals(line, "[server]", StringComparison.OrdinalIgnoreCase))
                    {
                        inServerBlock = true;
                        waitingForGroupId = true;
                        currentGroup = null;
                        continue;
                    }

                    if (string.Equals(line, "[/server]", StringComparison.OrdinalIgnoreCase))
                    {
                        if (currentGroup != null && currentGroup.Channels.Count > 0)
                            groups.Add(currentGroup);
                        inServerBlock = false;
                        waitingForGroupId = false;
                        currentGroup = null;
                        continue;
                    }

                    if (!inServerBlock)
                        continue;

                    if (waitingForGroupId)
                    {
                        var groupName = string.IsNullOrEmpty(_options.ChannelName) ? line : _options.ChannelName;
                        currentGroup = new ServerGroup { GroupName = groupName };
                        waitingForGroupId = false;
                        continue;
                    }

                    var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length == 0 || !int.TryParse(parts[0], out var channelId))
                        continue;

                    var port = channelId == 56
                        ? _options.GetExtraGamePortOrDefault(0, _options.GamePort)
                        : _options.GamePort;
                    currentGroup.Channels.Add(CreateChannelRecord("#ch." + channelId, _options.MaxUsers, port));
                }

                if (groups.Count == 0)
                    return new ServerGroup[0];

                Log("INFO", "从 channel_info.etc 解析频道表: 选用 {0}/{1}，{2} 频道",
                    groups[0].GroupName, groups.Count, groups[0].Channels.Count);

                return new[] { groups[0] };
            }
            catch (Exception ex)
            {
                Log("WARN", "解析 channel_info.etc 频道表失败: {0}", ex.Message);
                return new ServerGroup[0];
            }
        }

        private static int CountChannels(List<ServerGroup> groups)
        {
            var count = 0;
            for (var index = 0; index < groups.Count; index++)
                count += groups[index].Channels.Count;
            return count;
        }

        private ChannelRecord CreateChannelRecord(string channelName, int maxUsers, int port)
        {
            return new ChannelRecord
            {
                ChannelName = channelName,
                MaxUserCount = maxUsers,
                CurrentUserCount = _currentUserCount,
                ServerIp = _options.GameHost,
                Port = port
            };
        }

        private void LogChannelRoute()
        {
            if (_serverGroups.Length == 0 || _serverGroups[0].Channels.Count == 0)
                return;

            var first = _serverGroups[0].Channels[0];
            Log("INFO", "频道表: {0} 组, 示例 {1}/{2} -> {3}:{4}, max={5}",
                _serverGroups.Length,
                _serverGroups[0].GroupName,
                first.ChannelName,
                first.ServerIp,
                first.Port,
                first.MaxUserCount);
        }

        /// <summary>
        /// 从固定的 channel_info/channel_info.etc 文件加载频道脚本。
        /// 对应 binary 中 ChannelScript::ReloadScript() 读取的纯文本文件。
        /// </summary>
        private void LoadChannelScript()
        {
            Log("INFO", "加载频道脚本...");
            LoadChannelScriptFromFile();
        }

        /// <summary>
        /// 从 channel_info/version 读取脚本版本字符串
        /// 对应 C++ 项目加载 channel_info/version 的逻辑
        /// </summary>
        private void LoadScriptVersion()
        {
            var scriptDir = Path.GetDirectoryName(_options.ChannelScriptPath);
            var versionPath = Path.Combine(scriptDir ?? "", "version");
            try
            {
                if (File.Exists(versionPath))
                {
                    var text = File.ReadAllText(versionPath, System.Text.Encoding.ASCII).Trim();
                    if (string.IsNullOrEmpty(text) || text == "0")
                    {
                        UseScriptCrcVersion("版本文件为 0 或空");
                    }
                    else
                    {
                        _channelScript.VersionStr = TrimVersionString(text);
                        // 同时尝试解析为整数
                        if (int.TryParse(_channelScript.VersionStr, out var intVer))
                            _channelScript.ScriptVersion = intVer;
                    }
                    Log("INFO", "脚本版本加载: '{0}' (int={1})", _channelScript.VersionStr, _channelScript.ScriptVersion);
                }
                else
                {
                    UseScriptCrcVersion("版本文件不存在");
                    Log("WARN", "版本文件不存在: {0}，使用脚本 CRC 版本 '{1}'", versionPath, _channelScript.VersionStr);
                }
            }
            catch (Exception ex)
            {
                UseScriptCrcVersion("读取版本文件失败");
                Log("WARN", "读取版本文件失败: {0}", ex.Message);
            }
        }

        private void UseScriptCrcVersion(string reason)
        {
            if (_channelScript == null || _channelScript.RawData == null || _channelScript.RawData.Length == 0)
            {
                _channelScript.VersionStr = _options.ScriptVersion.ToString();
                return;
            }

            var crc = Crc32.Compute(_channelScript.RawData);
            _channelScript.VersionStr = crc.ToString();
            _channelScript.ScriptVersion = unchecked((int)crc);
            Log("INFO", "{0}，使用 channel_info.etc CRC 作为版本: {1}", reason, _channelScript.VersionStr);
        }

        private static string TrimVersionString(string value)
        {
            if (string.IsNullOrEmpty(value))
                return "0";
            return value.Length <= 16 ? value : value.Substring(0, 16);
        }

        /// <summary>
        /// 从固定目录的文件系统加载频道脚本。
        /// </summary>
        private void LoadChannelScriptFromFile()
        {
            var scriptPath = _options.ChannelScriptPath;
            Log("INFO", "从文件系统加载: {0}", scriptPath);
            try
            {
                var scriptDir = Path.GetDirectoryName(scriptPath);
                if (!string.IsNullOrEmpty(scriptDir) && !Directory.Exists(scriptDir))
                    Directory.CreateDirectory(scriptDir);

                if (File.Exists(scriptPath))
                {
                    var rawData = File.ReadAllBytes(scriptPath);
                    if (rawData.Length >= 2 && rawData[rawData.Length - 1] == (byte)'\n')
                    {
                        var trimLen = rawData.Length >= 3 && rawData[rawData.Length - 2] == (byte)'\r' ? 2 : 1;
                        var trimmed = new byte[rawData.Length - trimLen];
                        Buffer.BlockCopy(rawData, 0, trimmed, 0, trimmed.Length);
                        rawData = trimmed;
                    }

                    _channelScript = new ChannelScript
                    {
                        RawData = rawData,
                        ScriptVersion = _options.ScriptVersion
                    };
                    LoadScriptVersion(); // 从 channel_info/version 读版本
                    Log("INFO", "频道脚本加载成功: {0} bytes", _channelScript.RawData.Length);
                }
                else
                {
                    _channelScript = new ChannelScript { RawData = new byte[0], ScriptVersion = _options.ScriptVersion };
                    Log("WARN", "频道脚本文件不存在: {0}", scriptPath);
                    CreateDefaultScript(scriptPath);
                }
            }
            catch (Exception ex)
            {
                _channelScript = new ChannelScript { RawData = new byte[0], ScriptVersion = _options.ScriptVersion };
                Log("ERROR", "加载频道脚本失败: " + ex.Message);
            }
        }

        /// <summary>
        /// 创建默认的 channel_info.etc 脚本文件
        /// </summary>
        private static void CreateDefaultScript(string scriptPath)
        {
            try
            {
                var defaultContent = "# DNF Taiwan Channel Script\n"
                    + "# 每行格式: key value\n"
                    + "# 由 Script::parse 逐行解析，发送给客户端\n"
                    + "server_group cain\n"
                    + "channel_name 1\n"
                    + "channel_type normal\n"
                    + "pvp_channel 0\n"
                    + "auction 0\n";
                File.WriteAllText(scriptPath, defaultContent, Encoding.ASCII);
                Console.WriteLine("{0:O} [INFO] 已创建默认脚本: {1}",
                    DateTimeOffset.Now, scriptPath);
            }
            catch (Exception exception)
            {
                Console.WriteLine("{0:O} [WARN] 无法创建默认脚本: {0}",
                    DateTimeOffset.Now, exception.Message);
            }
        }

        public void Run()
        {
            _running = true;
            _listener.Start();
            Log("INFO", "台服 DNF Channel 模拟端已启动，监听 {0}:{1}", _options.Host, _options.Port);
            Log("INFO", "数据库: {0}", _options.DatabasePath);
            Log("INFO", "服务器组: {0}, 频道: {1}", _options.ServerGroupName, _options.ChannelName);
            Log("INFO", "频道脚本: {0} bytes (version={1})",
                _channelScript.RawData.Length, _channelScript.ScriptVersion);
            Log("INFO", "加密密钥: {0}", BitConverter.ToString(_cipher.GetEncryptionKey()).Replace("-", ""));

            // 启动 TCP 接受循环
            Task.Run((Func<Task>)AcceptLoopAsync);

            // 等待停止信号
            _stopped.Wait();
        }

        public void Stop()
        {
            if (!_running) return;
            _running = false;
            try { _listener.Stop(); } catch { }
            _stopped.Set();
            Log("INFO", "服务端已停止");
        }

        /// <summary>
        /// TCP 连接接受循环
        /// </summary>
        private async Task AcceptLoopAsync()
        {
            while (_running)
            {
                try
                {
                    var client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    _ = Task.Run(() => HandleClientAsync(client));
                }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { if (!_running) break; throw; }
            }
        }

        /// <summary>
        /// 处理单个客户端连接
        /// 实现台服 Channel 协议交互流程
        /// </summary>
        private async Task HandleClientAsync(TcpClient client)
        {
            var remote = client.Client.RemoteEndPoint == null ? "unknown" : client.Client.RemoteEndPoint.ToString();
            Log("INFO", "客户端连接: {0}", remote);

            // 连接状态
            var authenticated = false;
            var connectionKey = Guid.NewGuid().ToString();

            try
            {
                using (client)
                using (var stream = client.GetStream())
                {
                    while (_running)
                    {
                        // 读取包头（11 字节）
                        var headerBytes = await ReadExactAsync(stream, PacketHeader.HeaderSize);
                        if (headerBytes == null) break;

                        var header = PacketHeader.Parse(headerBytes);
                        var bodySize = (int)header.TotalSize - PacketHeader.HeaderSize;

                        if (bodySize < 0 || bodySize > 4 * 1024 * 1024)
                        {
                            Log("WARN", "无效包长度: totalSize={0}", header.TotalSize);
                            break;
                        }

                        byte[] body = null;
                        if (bodySize > 0)
                        {
                            body = await ReadExactAsync(stream, bodySize);
                            if (body == null) break;
                        }

                        LogPacket("RX", remote, header, body);

                        // 根据协议 ID 分发处理
                        var response = DispatchProtocol(header, body, remote, ref authenticated, connectionKey);
                        if (response != null)
                        {
                            await SendPacketAsync(stream, response, remote);
                        }
                    }
                }
            }
            catch (Exception exception)
            {
                Log("ERROR", "连接 {0} 异常: {1}", remote, exception.Message);
            }
            finally
            {
                if (authenticated)
                {
                    Interlocked.Decrement(ref _currentUserCount);
                }
                Log("INFO", "客户端断开: {0}", remote);
            }
        }

        /// <summary>
        /// 协议分发处理
        /// 对应 binary 中 TCPHandlerRelay::dispatch → ChannelService::GetMessageHandler
        /// </summary>
        private ChannelResponse DispatchProtocol(
            PacketHeader header,
            byte[] body,
            string remote,
            ref bool authenticated,
            string connectionKey)
        {
            var protocolId = header.ProtocolId;

            switch (protocolId)
            {
                case ChannelProtocols.CS_CONNECT:
                    return HandleCsConnect(header, body, remote, ref authenticated);

                case ChannelProtocols.CS_ASK_CHANNEL_INFO:
                    return HandleCsAskChannelInfo(header, body, remote);

                case ChannelProtocols.CS_CHECK_SCRIPT_VERSION:
                    return HandleCsCheckScriptVersion(header, body, remote);

                case ChannelProtocols.CS_GET_SCRIPT:
                    return HandleCsGetScript(header, body, remote);

                // SC 方向的协议（服务端→服务端，当前最小实现直接 ACK）
                case ChannelProtocols.SC_ASK_CHANNEL_INFO:
                case ChannelProtocols.SC_GET_GC_INFO:
                    Log("INFO", "收到 SC 方向协议 id={0}，返回 ACK", protocolId);
                    return CreateAckResponse(protocolId, true);

                default:
                    Log("WARN", "未处理的协议 id={0}", protocolId);
                    return CreateAckResponse(protocolId, true);
            }
        }

        /// <summary>
        /// 处理 CS_CONNECT (id=11)
        /// 对应二进制 onCS_CONNECT (0x8050a5e):
        ///   1. GetEncInc() → CRijndael
        ///   2. Decrypt(pPCK->encrypt_data, decryptresult, size)
        ///   3. strncmp("dnf_game", decryptresult, 8) → is_valid_key
        ///   4. 验证失败时 strncpy(pck.key, getEncKey(), 32)
        ///   5. setAckOk() → onWrite2Buffer
        /// </summary>
        private ChannelResponse HandleCsConnect(
            PacketHeader header,
            byte[] body,
            string remote,
            ref bool authenticated)
        {
            Log("INFO", "处理 CS_CONNECT (id=11)");

            var connectRequest = new PckScConnect
            {
                IsValidKey = 0,
                Key = new byte[32]
            };

            if (body != null && body.Length > 0)
            {
                // 二进制: Decrypt(EncInc, pPCK->encrypt_data, decryptresult, size-11)
                if (_cipher.VerifyConnection(body))
                {
                    connectRequest.IsValidKey = 1;
                    Log("INFO", "连接验证通过 (dnf_game 匹配): {0}", remote);
                }
                else
                {
                    connectRequest.IsValidKey = 0;
                    var currentKey = _cipher.GetEncryptionKey();
                    Buffer.BlockCopy(currentKey, 0, connectRequest.Key, 0, 32);
                    Log("WARN", "连接验证失败，返回密钥: {0}", remote);
                }
            }
            else
            {
                connectRequest.IsValidKey = 0;
                var currentKey = _cipher.GetEncryptionKey();
                Buffer.BlockCopy(currentKey, 0, connectRequest.Key, 0, 32);
                Log("WARN", "空 body CS_CONNECT，返回密钥: {0}", remote);
            }

            authenticated = true;
            Interlocked.Increment(ref _currentUserCount);

            return new ChannelResponse
            {
                ProtocolId = ChannelProtocols.SC_CONNECT,
                AckFlag = 1,
                Body = connectRequest.Serialize()
            };
        }

        /// <summary>
        /// 处理 CS_ASK_CHANNEL_INFO (id=1)
        /// 对应 binary 中 onCS_ASK_CHANNEL_INFO:
        ///   1. 构建 SC_ASK_CHANNEL_INFO 头包
        ///   2. 遍历 128 个服务器组，序列化每组及组内频道
        ///   3. PAD → wrapEncrypt 加密 body → compress2 压缩 → 发送
        /// </summary>
        private ChannelResponse HandleCsAskChannelInfo(
            PacketHeader header,
            byte[] body,
            string remote)
        {
            _serverGroups = BuildServerGroups();
            Log("INFO", "处理 CS_ASK_CHANNEL_INFO (id=1)，{0} 组", _serverGroups.Length);

            UpdateCurrentUserCounts();

            // 二进制格式: server_group_count + 每组 name[20]+count[4]+channels[]
            var serializedPayload = ChannelSerializer.SerializeAllGroups(_serverGroups);

            var encryptedPayload = _cipher.Encrypt(serializedPayload);
            var compressedPayload = Compress(encryptedPayload);

            Log("INFO", "频道信息响应: 原始={0}B, 加密={1}B, 压缩={2}B",
                serializedPayload.Length, encryptedPayload.Length, compressedPayload.Length);

            return new ChannelResponse
            {
                ProtocolId = ChannelProtocols.SC_ASK_CHANNEL_INFO,
                AckFlag = 1,
                Body = compressedPayload,
                AlreadyEncrypted = true
            };
        }

        /// <summary>
        /// 处理 CS_CHECK_SCRIPT_VERSION (id=5)
        /// 对应 binary 中 onCS_CHECK_SCRIPT_VERSION (0x805029c):
        ///   1. 用 EncInc 解密客户端 body → 得到 tagCS_CHECK_SCRIPT_VERSION
        ///   2. strcmp(server_version, client_version)
        ///   3. 构造响应 (is_valid_version + channel_script_version)
        ///   4. PAD → wrapEncrypt 加密 body → 发送
        ///
        /// 参考实现 ChannelProtocols.HandleCheckScriptVersion:
        ///   响应 body 格式: [4 bytes zero] + [version ASCII] + [16-byte pad] → 加密
        /// </summary>
        private ChannelResponse HandleCsCheckScriptVersion(
            PacketHeader header,
            byte[] body,
            string remote)
        {
            Log("INFO", "处理 CS_CHECK_SCRIPT_VERSION (id=5)");
            LoadChannelScriptFromFile();

            // 1. 解密客户端发来的加密 body（与 CS_CONNECT 用同一个 EncInc）
            string clientVersionStr = "";
            if (body != null && body.Length > 0)
            {
                try
                {
                    var decrypted = _cipher.Decrypt(body);
                    // 提取版本字符串（null 结尾的 ASCII）
                    var nullIdx = Array.IndexOf(decrypted, (byte)0);
                    if (nullIdx >= 0)
                        clientVersionStr = System.Text.Encoding.ASCII.GetString(decrypted, 0, nullIdx);
                    else
                        clientVersionStr = System.Text.Encoding.ASCII.GetString(decrypted).TrimEnd('\0');
                }
                catch
                {
                    clientVersionStr = "";
                }
            }

            // 2. 对比版本（字符串比较，与 C++ 项目一致）
            string serverVersionStr = _channelScript.VersionStr ?? _channelScript.ScriptVersion.ToString();
            byte needUpdate;

            if (_channelScript == null || _channelScript.RawData == null || _channelScript.RawData.Length == 0)
            {
                needUpdate = 0;
            }
            else if (clientVersionStr != serverVersionStr)
            {
                needUpdate = 1;
            }
            else
            {
                needUpdate = 0;
            }

            Log("INFO", "脚本版本检查: clientVersion='{0}', serverVersion='{1}', needUpdate={2}",
                clientVersionStr, serverVersionStr, needUpdate);

            // 3. 构建响应 body（二进制格式）
            // is_valid_version(u32) + channel_script_version(ASCII, 16 bytes) = 20 bytes
            var responseBody = new System.Collections.Generic.List<byte>();
            // is_valid_version: 版本一致→1, 版本不一致→0
            var isValidVersion = (uint)(needUpdate == 0 ? 1 : 0);
            responseBody.AddRange(BitConverter.GetBytes(isValidVersion));  // 4 bytes LE
            var versionBytes = System.Text.Encoding.ASCII.GetBytes(serverVersionStr ?? "");
            var versionField = new byte[16];
            Buffer.BlockCopy(versionBytes, 0, versionField, 0, Math.Min(versionBytes.Length, versionField.Length));
            responseBody.AddRange(versionField);

            // 4. 加密 body
            var encryptedBody = _cipher.Encrypt(responseBody.ToArray());

            return new ChannelResponse
            {
                ProtocolId = ChannelProtocols.SC_CHECK_SCRIPT_VERSION,
                AckFlag = 1,
                Body = encryptedBody,
                AlreadyEncrypted = true
            };
        }

        /// <summary>
        /// 处理 CS_GET_SCRIPT (id=9)
        /// 对应 binary 中 onCS_GET_SCRIPT:
        ///   返回加密+压缩后的频道脚本
        /// </summary>
        private ChannelResponse HandleCsGetScript(
            PacketHeader header,
            byte[] body,
            string remote)
        {
            Log("INFO", "处理 CS_GET_SCRIPT (id=9)");
            LoadChannelScriptFromFile();

            if (_channelScript == null || _channelScript.RawData == null || _channelScript.RawData.Length == 0)
            {
                Log("WARN", "频道脚本为空，返回空响应");
                return new ChannelResponse
                {
                    ProtocolId = ChannelProtocols.SC_GET_SCRIPT,
                    AckFlag = 1,
                    Body = new byte[0]
                };
            }

            // 加密 → 压缩（与 onCS_ASK_CHANNEL_INFO 相同的流程）
            var encrypted = _cipher.Encrypt(_channelScript.RawData);
            var compressed = Compress(encrypted);

            Log("INFO", "频道脚本响应: 原始={0}B, 加密={1}B, 压缩={2}B",
                _channelScript.RawData.Length, encrypted.Length, compressed.Length);

            return new ChannelResponse
            {
                ProtocolId = ChannelProtocols.SC_GET_SCRIPT,
                AckFlag = 1,
                Body = compressed,
                AlreadyEncrypted = true
            };
        }

        /// <summary>
        /// 更新所有频道中的当前在线用户数
        /// </summary>
        private void UpdateCurrentUserCounts()
        {
            for (var index = 0; index < _serverGroups.Length; index++)
            {
                var group = _serverGroups[index];
                for (var channelIndex = 0; channelIndex < group.Channels.Count; channelIndex++)
                {
                    group.Channels[channelIndex].CurrentUserCount = _currentUserCount;
                }
            }
        }

        /// <summary>
        /// Dummy 压缩（STORE 模式，不实际压缩，仅打包为 zlib 格式）
        /// 对应 binary 中 compress2 + C++ 参考项目的 STORE 模式
        /// 
        /// zlib 格式: header(78 01) + deflate_stored_blocks + adler32
        /// STORE 块: BFINAL=1, BTYPE=00 → align → LEN(LE16) + NLEN(LE16) + raw_data
        /// </summary>
        private static byte[] Compress(byte[] input)
        {
            var inputLen = input.Length;
            // zlib header(2) + block_flags(5) + data + adler32(4)
            var output = new byte[2 + 5 + inputLen + 4];

            // zlib header: CMF=0x78 (deflate, window=32K), FLG=0x01 (no dict, level=0)
            output[0] = 0x78;
            output[1] = 0x01;

            // Deflate stored block: BFINAL=1, BTYPE=00, align to byte
            // Since BFINAL=1 (1 bit) + BTYPE=00 (2 bits) = 3 bits, we can write as a byte
            output[2] = 0x01; // BFINAL=1, BTYPE=00 (bits: 1 00 00000 → 0x01)

            // Block length (LE16) + complement
            output[3] = (byte)(inputLen & 0xFF);
            output[4] = (byte)((inputLen >> 8) & 0xFF);
            output[5] = (byte)((~inputLen) & 0xFF);
            output[6] = (byte)(((~inputLen) >> 8) & 0xFF);

            // Raw data
            Buffer.BlockCopy(input, 0, output, 7, inputLen);

            // Adler32 checksum (big-endian in zlib)
            uint a = 1, b = 0;
            for (var i = 0; i < inputLen; i++)
            {
                a = (a + input[i]) % 65521;
                b = (b + a) % 65521;
            }
            var adler = (b << 16) | a;
            var adlerOffset = 7 + inputLen;
            output[adlerOffset] = (byte)(adler >> 24);
            output[adlerOffset + 1] = (byte)(adler >> 16);
            output[adlerOffset + 2] = (byte)(adler >> 8);
            output[adlerOffset + 3] = (byte)adler;

            return output;
        }

        /// <summary>
        /// 创建 ACK 响应
        /// </summary>
        private ChannelResponse CreateAckResponse(byte protocolId, bool success)
        {
            return new ChannelResponse
            {
                ProtocolId = protocolId,
                AckFlag = success ? (byte)1 : (byte)0,
                Body = new byte[] { success ? (byte)1 : (byte)0 }
            };
        }

        /// <summary>
        /// 发送包到客户端
        /// 构建完整包（头 + 体），然后发送
        /// </summary>
        private async Task SendPacketAsync(Stream stream, ChannelResponse response, string remote)
        {
            byte[] totalBody;

            if (response.Body == null || response.Body.Length == 0)
            {
                totalBody = new byte[0];
            }
            else
            {
                totalBody = response.Body;
            }

            // 构建全包：HeaderSize + body
            var header = new PacketHeader
            {
                Type = response.Type,
                ProtocolId = response.ProtocolId,
                TotalSize = (uint)(PacketHeader.HeaderSize + totalBody.Length),
                AckFlag = response.AckFlag
            };

            var headerBytes = header.ToBytes();
            var fullPacket = new byte[PacketHeader.HeaderSize + totalBody.Length];
            Buffer.BlockCopy(headerBytes, 0, fullPacket, 0, PacketHeader.HeaderSize);
            if (totalBody.Length > 0)
                Buffer.BlockCopy(totalBody, 0, fullPacket, PacketHeader.HeaderSize, totalBody.Length);

            await stream.WriteAsync(fullPacket, 0, fullPacket.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            LogPacket("TX", remote, header, totalBody);
        }

        /// <summary>
        /// 精确读取指定字节数
        /// </summary>
        private static async Task<byte[]> ReadExactAsync(Stream stream, int count)
        {
            var buffer = new byte[count];
            var offset = 0;
            while (offset < count)
            {
                var read = await stream.ReadAsync(buffer, offset, count - offset).ConfigureAwait(false);
                if (read == 0) return null;
                offset += read;
            }
            return buffer;
        }

        /// <summary>
        /// 日志：包级别
        /// </summary>
        private void LogPacket(string direction, string remote, PacketHeader header, byte[] body)
        {
            Log(direction, "{0} type={1} id={2} size={3} ack={4} body={5}",
                remote, header.Type, header.ProtocolId, header.TotalSize, header.AckFlag, Hex(body));
        }

        /// <summary>
        /// 日志：信息级别
        /// </summary>
        private void Log(string level, string format, params object[] args)
        {
            var line = string.Format("{0:O} [{1}] {2}",
                DateTimeOffset.Now, level, string.Format(format, args));
            Console.WriteLine(line);

            lock (_options.LogDirectory)
            {
                try
                {
                    var logPath = Path.Combine(_options.LogDirectory, "channel.log");
                    File.AppendAllText(logPath, line + Environment.NewLine, Encoding.UTF8);
                }
                catch { }
            }
        }

        /// <summary>
        /// 字节数组转十六进制字符串（最多显示 256 字节）
        /// </summary>
        private static string Hex(byte[] value)
        {
            if (value == null) return string.Empty;
            var length = Math.Min(value.Length, 256);
            var builder = new StringBuilder(length * 2);
            for (var index = 0; index < length; index++)
                builder.Append(value[index].ToString("X2"));
            if (value.Length > length)
                builder.Append("...");
            return builder.ToString();
        }

        public void Dispose()
        {
            Stop();
            _stopped.Dispose();
        }
    }

    /// <summary>
    /// 频道服务端响应
    /// </summary>
    internal sealed class ChannelResponse
    {
        public byte Type = 0x7C;
        public byte ProtocolId;
        public byte AckFlag = 1;
        public byte[] Body;
        public bool AlreadyEncrypted;
    }
}
