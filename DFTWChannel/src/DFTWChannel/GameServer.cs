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
    internal sealed class GameServer : IDisposable
    {
        private readonly ServerOptions _options;
        private readonly SqliteStore _store;
        private readonly List<TcpListener> _listeners = new List<TcpListener>();
        private readonly ManualResetEventSlim _stopped = new ManualResetEventSlim(false);
        private readonly object _logGate = new object();
        private volatile bool _running;

        public GameServer(ServerOptions options, SqliteStore store)
        {
            _options = options;
            _store = store;
            var ports = new List<int> { options.GamePort };
            foreach (var port in options.ExtraGamePorts)
            {
                if (!ports.Contains(port))
                    ports.Add(port);
            }

            var address = IPAddress.Parse(options.GameHost);
            foreach (var port in ports)
                _listeners.Add(new TcpListener(address, port));
        }

        public void Run()
        {
            _running = true;
            foreach (var listener in _listeners)
            {
                listener.Start();
                var endpoint = (IPEndPoint)listener.LocalEndpoint;
                Log("INFO", "listening on {0}:{1}", endpoint.Address, endpoint.Port);

                var activeListener = listener;
                Task.Run(() => AcceptLoopAsync(activeListener));
            }

            _stopped.Wait();
        }

        public void Stop()
        {
            if (!_running)
                return;

            _running = false;
            foreach (var listener in _listeners)
            {
                try { listener.Stop(); } catch { }
            }
            _stopped.Set();
            Log("INFO", "stopped");
        }

        private async Task AcceptLoopAsync(TcpListener listener)
        {
            while (_running)
            {
                try
                {
                    var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    _ = Task.Run(() => HandleGameClientAsync(client));
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException ex)
                {
                    if (!_running)
                        break;
                    Log("WARN", "accept failed: {0}", ex.Message);
                }
            }
        }

        private async Task HandleGameClientAsync(TcpClient client)
        {
            var remote = client.Client.RemoteEndPoint?.ToString() ?? "unknown";
            var session = new GamePacketSession(_options.GameBlowfishKeyOffset);
            Log("INFO", "client connected: {0}", remote);

            try
            {
                using (client)
                using (var stream = client.GetStream())
                {
                    client.NoDelay = true;

                    // 发送 NOTI_CHANNEL_INFO（包含密钥 + SHA-256 校验）
                    var channelInfo = GameProtocol.BuildChannelInfo(session, _options);
                    await stream.WriteAsync(channelInfo, 0, channelInfo.Length).ConfigureAwait(false);
                    await stream.FlushAsync().ConfigureAwait(false);
                    Log("INFO", "TX {0} NOTI_CHANNELINFO size={1}", remote, channelInfo.Length);

                    while (_running)
                    {
                        var headerBytes = await ReadExactAsync(stream, GamePacketHeader.ClientHeaderSize).ConfigureAwait(false);
                        if (headerBytes == null)
                            break;

                        GamePacketHeader header;
                        if (!GamePacketHeader.TryParseClient(headerBytes, out header))
                        {
                            Log("WARN", "invalid game header from {0}: {1}", remote, ToHex(headerBytes, 64));
                            break;
                        }

                        var bodySize = (int)header.TotalSize - header.HeaderLength;
                        var body = bodySize > 0
                            ? await ReadExactAsync(stream, bodySize).ConfigureAwait(false)
                            : new byte[0];
                        if (body == null)
                            break;

                        // CMD_GAME_TICK(221)/CMD_CHECK_CONN(0) 高频/未实现包不记录 RX 日志
                        if (header.PacketId != 221 && header.PacketId != 0)
                            Log("INFO", "RX {0} {1} class={2} id={3} size={4} seq={5} crcA=0x{6:X8} body={7}",
                                remote,
                                GameProtocol.Describe(header.PacketClass, header.PacketId),
                                header.PacketClass,
                                header.PacketId,
                                header.TotalSize,
                                header.Sequence,
                                header.CrcA,
                                ToHex(body, 256));

                        if (header.PacketClass == 1 && header.PacketId == 1)
                            await HandleLoginAsync(stream, session, remote, body).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 0)
                        {
                            // CMD_CHECK_CONN 过于频繁，不记录日志
                        }
                        else if (header.PacketClass == 1 && header.PacketId == 3)
                        {
                            Log("INFO", "CMD_EXIT received from {0}; closing.", remote);
                            break;
                        }
                        else if (header.PacketClass == 1 && header.PacketId == 4)
                            await HandleSelectCharacterAsync(stream, session, remote, body).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 5)
                            await HandleCreateCharacterAsync(stream, session, remote, body).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 6)
                            await HandleDeleteCharacterAsync(stream, session, remote, body).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 7)
                            await HandleReturnToSelectCharacterAsync(stream, session, remote).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 8)
                            await HandleUserInfoReqAsync(stream, session, remote).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 15)
                            await HandleStartGameAsync(stream, session, remote).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 478)
                            await HandleInformNoticeAsync(stream, session, remote).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 484)
                            await HandleTutorialLevelUpAsync(stream, session, remote).ConfigureAwait(false);
                        else if (header.PacketClass == 1 && header.PacketId == 66)
                            await HandleCmd66Async(stream, session, remote).ConfigureAwait(false);
                        else if (IsAcceptedNoResponseCommand(header.PacketClass, header.PacketId))
                            Log("INFO", "{0} from {1}; no response.",
                                GameProtocol.Describe(header.PacketClass, header.PacketId), remote);
                        else if (header.PacketClass == 1)
                            await HandleGenericCmdOkAsync(stream, session, remote, header.PacketId).ConfigureAwait(false);
                        else
                            Log("WARN", "unhandled packet from {0}: {1}", remote,
                                GameProtocol.Describe(header.PacketClass, header.PacketId));
                    }
                }
            }
            catch (Exception ex)
            {
                if (_running)
                    Log("WARN", "connection {0} failed: {1}", remote, ex.Message);
            }
            finally
            {
                Log("INFO", "client disconnected: {0}", remote);
            }
        }

        private static bool IsAcceptedNoResponseCommand(byte packetClass, ushort packetId)
        {
            if (packetClass != 1)
                return false;

            switch (packetId)
            {
                case 174: case 175: case 197: case 198:
                case 254: case 255: case 282: case 283:
                case 416: case 440: case 441: case 442:
                case 443: case 489: case 490:
                    return true;
                default:
                    return false;
            }
        }

        private async Task HandleLoginAsync(NetworkStream stream, GamePacketSession session, string remote, byte[] requestBody)
        {
            var accountName = GameProtocol.TryExtractLoginAccountName(requestBody);
            if (string.IsNullOrEmpty(accountName))
                accountName = CreateFallbackAccountName(remote, requestBody);

            var accountId = _store.EnsureAccount(accountName, string.Empty);
            var characters = _store.ListCharacters(accountId);
            session.CurrentAccountId = accountId;
            session.CurrentAccountName = accountName;
            var response = GameProtocol.BuildLoginResult(session, accountId, accountName, characters);

            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "TX {0} CMD_LOGIN_RESULT size={1} account={2} accountId={3} characters={4}",
                remote, response.Length, accountName, accountId, characters.Count);
        }

        private async Task HandleInformNoticeAsync(NetworkStream stream, GamePacketSession session, string remote)
        {
            var response = GameProtocol.BuildCommandOk(session, 478);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_INFORM_NOTICE from {0}; TX CMD_OK(478) size={1}", remote, response.Length);
        }

        private async Task HandleUserInfoReqAsync(NetworkStream stream, GamePacketSession session, string remote)
        {
            if (session.CurrentAccountId <= 0)
            {
                Log("WARN", "CMD_USERINFO_REQ from {0}: no logged-in account.", remote);
                return;
            }

            var characters = _store.ListCharacters(session.CurrentAccountId);
            var response = GameProtocol.BuildUserInfoNotify(session, characters);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_USERINFO_REQ from {0}; TX NOTI_USERINFO size={1} characters={2}",
                remote, response.Length, characters.Count);
        }

        private async Task HandleCreateCharacterAsync(NetworkStream stream, GamePacketSession session, string remote, byte[] requestBody)
        {
            if (session.CurrentAccountId <= 0)
            {
                Log("WARN", "CMD_CREATE_CHARACTER from {0}: no logged-in account.", remote);
                return;
            }

            byte job;
            string name;
            byte eventFlag;
            string decodeMode;
            if (!GameProtocol.TryParseCreateCharacterRequest(session, requestBody, out job, out name, out eventFlag, out decodeMode))
            {
                Log("WARN", "CMD_CREATE_CHARACTER from {0}: body parse failed. bodySize={1}",
                    remote, requestBody == null ? 0 : requestBody.Length);
                return;
            }

            var result = _store.CreateCharacter(session.CurrentAccountId, name, job);
            if (!result.Success)
            {
                Log("WARN", "CMD_CREATE_CHARACTER rejected for {0}: name={1} job={2} error={3}",
                    remote, name, job, result.Error);
                return;
            }

            var response = GameProtocol.BuildCommandOk(session, 5);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            var characters = _store.ListCharacters(session.CurrentAccountId);
            var userInfo = GameProtocol.BuildUserInfoNotify(session, characters);
            await stream.WriteAsync(userInfo, 0, userInfo.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_CREATE_CHARACTER stored for {0}: characterId={1} slot={2} name={3} job={4}; TX CMD_OK(5) + NOTI_USERINFO chars={5}",
                remote, result.Character.Id, result.Character.Slot, result.Character.Name, result.Character.Job, characters.Count);
        }

        private async Task HandleSelectCharacterAsync(NetworkStream stream, GamePacketSession session, string remote, byte[] requestBody)
        {
            if (session.CurrentAccountId <= 0)
            {
                Log("WARN", "CMD_SELECT_CHARACTER from {0}: no logged-in account.", remote);
                return;
            }

            var characters = _store.ListCharacters(session.CurrentAccountId);
            if (characters.Count == 0)
            {
                Log("WARN", "CMD_SELECT_CHARACTER from {0}: no characters on account.", remote);
                return;
            }

            byte slot = 0;
            if (requestBody != null && requestBody.Length >= 1)
            {
                var decrypted = GameProtocol.DecryptInboundBody(session, requestBody, 1, 4);
                if (decrypted != null && decrypted.Length > 0)
                {
                    slot = decrypted[0];
                    if (slot >= 1)
                        slot = (byte)(slot - 1);
                }
            }

            if (slot >= characters.Count)
            {
                Log("WARN", "CMD_SELECT_CHARACTER from {0}: slot={1} out of range (max={2}).", remote, slot, characters.Count - 1);
                return;
            }

            var character = characters[slot];
            session.CurrentCharacterSlot = character.Slot;
            session.CurrentCharacterId = character.Id;
            session.CurrentCharacterName = character.Name;
            session.CurrentCharacterJob = character.Job;
            session.CurrentCharacterLevel = character.Level;
            session.CurrentCharacterUniqueId = (ushort)(character.Id % 65536 + 1);
            session.CurrentCharacterTownId = character.TownId;
            session.CurrentCharacterPosX = character.X;
            session.CurrentCharacterPosY = character.Y;

            var response = GameProtocol.BuildCommandOk(session, 4);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_SELECT_CHARACTER for {0}: slot={1} charId={2} name={3} job={4} lv={5} uniqueId={6} pos=({7},{8}); TX CMD_OK(4)",
                remote, character.Slot, character.Id, character.Name, character.Job,
                character.Level, session.CurrentCharacterUniqueId, character.X, character.Y);

            // 初始化 CMD_66 加载流程状态
            // 客户端会在收到 CMD_OK(4) 后发送 CMD_66 轮询数据
            // 每次 CMD_66 回应一块数据：NOTI_403 → NOTI_452 → NOTI_561×7 → CMD_587
            session.Cmd66LoadStep = 1;
            session.Cmd66LoadingCharacter = character;
        }

        /// <summary>
        /// 处理 CMD_66：选角后客户端数据轮询请求。
        /// 每次收到 CMD_66 时，按序回复一个加载通知：
        ///   step 1 → NOTI_403（选角成功响应）
        ///   step 2 → NOTI_452（角色加载数据 223B）
        ///   step 3-9 → NOTI_561（地图/角色加载分片 ×7）
        ///   step 10 → CMD_587（进入游戏通知）
        ///   step 11+ → 无响应（加载完成，等待客户端发送 START_GAME）
        /// </summary>
        private async Task HandleCmd66Async(NetworkStream stream, GamePacketSession session, string remote)
        {
            var step = session.Cmd66LoadStep;
            if (step < 1 || step > 10)
            {
                // 加载已完成或未初始化，忽略
                Log("INFO", "CMD_66 from {0}: load already done (step={1}), ignoring.", remote, step);
                return;
            }

            byte[] response;
            string desc;

            if (step == 1)
            {
                // NOTI_403 确认存在于二进制中，客户端能识别
                response = GameProtocol.BuildSelectCharResult(session, 0);
                desc = "NOTI_SELECT_CHAR_RESULT(403)";
            }
            else
            {
                // NOTI_452/561/587 在二进制中未找到匹配 ID，改用 CMD_OK 轮询确认
                // 客户端应在此阶段自行完成数据初始化后转为 START_GAME
                response = GameProtocol.BuildCommandOk(session, 66);
                desc = "CMD_OK(66)";
            }

            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_66 from {0}: step={1} → TX {2} size={3}", remote, step, desc, response.Length);

            session.Cmd66LoadStep = step + 1;
            if (step == 10)
                Log("INFO", "CMD_66 polling complete for {0} (charId={1}), waiting for CMD_START_GAME.",
                    remote, session.Cmd66LoadingCharacter.Id);
        }

        private async Task HandleDeleteCharacterAsync(NetworkStream stream, GamePacketSession session, string remote, byte[] requestBody)
        {
            if (session.CurrentAccountId <= 0)
            {
                Log("WARN", "CMD_DELETE_CHARACTER from {0}: no logged-in account.", remote);
                return;
            }

            byte slot = 0xFF;
            if (requestBody != null && requestBody.Length >= 1)
            {
                var decrypted = GameProtocol.DecryptInboundBody(session, requestBody, 1, 6);
                if (decrypted != null && decrypted.Length > 0)
                    slot = decrypted[0];
            }

            if (slot == 0xFF)
            {
                Log("WARN", "CMD_DELETE_CHARACTER from {0}: failed to decrypt slot.", remote);
                return;
            }

            var deleted = _store.DeleteCharacter(session.CurrentAccountId, slot);
            if (!deleted)
            {
                Log("WARN", "CMD_DELETE_CHARACTER from {0}: delete failed for slot={1}.", remote, slot);
                return;
            }

            var response = GameProtocol.BuildCommandOk(session, 6);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            var characters = _store.ListCharacters(session.CurrentAccountId);
            var userInfo = GameProtocol.BuildUserInfoNotify(session, characters);
            await stream.WriteAsync(userInfo, 0, userInfo.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_DELETE_CHARACTER from {0}: deleted slot={1}; TX CMD_OK(6) + NOTI_USERINFO chars={2}",
                remote, slot, characters.Count);
        }

        private async Task HandleReturnToSelectCharacterAsync(NetworkStream stream, GamePacketSession session, string remote)
        {
            session.CurrentCharacterSlot = 0;
            session.CurrentCharacterId = 0;

            var response = GameProtocol.BuildCommandOk(session, 7);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            var characters = _store.ListCharacters(session.CurrentAccountId);
            var userInfo = GameProtocol.BuildUserInfoNotify(session, characters);
            await stream.WriteAsync(userInfo, 0, userInfo.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_RETURN_TO_SELECT_CHARACTER from {0}: TX CMD_OK(7) + NOTI_USERINFO chars={1}",
                remote, characters.Count);
        }

        /// <summary>
        /// 处理 CMD_START_GAME(15)，将角色送入游戏世界（赛利亚房间）。
        /// 对应 DisPatcher_StartGame::process (0x81ca2fe) 和 CParty::game_start (0x859d718)。
        /// 发包顺序（按逆向分析）：
        ///   1. NOTI_MOVE_MAP(23) — 将角色放置到指定位置
        ///   2. NOTI_START_MAP(3) — 通知进入地图的角色列表
        ///   3. NOTI_USERINFO(2)  — 游戏内成员详细信息（暂跳过）
        ///   4. NOTI_HOST_INFO(26) — 队伍主机（暂跳过）
        ///   5. NOTI_DUNGEON_INFO(27) — 副本信息（暂跳过）
        /// </summary>
        private async Task HandleStartGameAsync(NetworkStream stream, GamePacketSession session, string remote)
        {
            if (session.CurrentAccountId <= 0)
            {
                Log("WARN", "CMD_START_GAME from {0}: no logged-in account.", remote);
                return;
            }

            if (session.CurrentCharacterId <= 0)
            {
                Log("WARN", "CMD_START_GAME from {0}: no character selected.", remote);
                return;
            }

            // 确定村庄和坐标（默认赛利亚房间：village=0, pos=(474,336), direction=5）
            var uniqueId = session.CurrentCharacterUniqueId;
            var villageId = session.CurrentCharacterTownId;
            if (villageId == 0)
                villageId = 0; // 默认赛利亚房间

            var posX = session.CurrentCharacterPosX;
            if (posX == 0)
                posX = 474; // 赛利亚房间默认 X

            var posY = session.CurrentCharacterPosY;
            if (posY == 0)
                posY = 336; // 赛利亚房间默认 Y

            const byte direction = 5;   // 默认朝向
            const byte visibleValues = 0; // 角色可见性标志

            // 1. NOTI_MOVE_MAP(23) — 放置角色到赛利亚房间
            var moveMap = GameProtocol.BuildMoveMapPacket(session, uniqueId, villageId,
                (ushort)posX, (ushort)posY, direction, visibleValues);
            await stream.WriteAsync(moveMap, 0, moveMap.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
            Log("INFO", "TX {0} NOTI_MOVE_MAP(23) uniqueId={1} vill={2} pos=({3},{4}) dir={5}",
                remote, uniqueId, villageId, posX, posY, direction);

            // 2. NOTI_START_MAP(3) — 通知角色进入地图
            var startMap = GameProtocol.BuildStartMapPacket(session, new[] { uniqueId });
            await stream.WriteAsync(startMap, 0, startMap.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
            Log("INFO", "TX {0} NOTI_START_MAP(3) enteredUsers=1 uniqueId={1}",
                remote, uniqueId);

            Log("INFO", "CMD_START_GAME for {0}: charId={1} name={2} uniqueId={3} → Seria room",
                remote, session.CurrentCharacterId, session.CurrentCharacterName, uniqueId);
        }

        private async Task HandleTutorialLevelUpAsync(NetworkStream stream, GamePacketSession session, string remote)
        {
            var response = GameProtocol.BuildCommandOk(session, 484);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            Log("INFO", "CMD_TUTORIAL_LEVEL_UP(484) from {0}: TX CMD_OK(484)", remote);
        }

        private async Task HandleGenericCmdOkAsync(NetworkStream stream, GamePacketSession session, string remote, ushort packetId)
        {
            if (!session.RespondedGenericPackets.Add(packetId))
            {
                // CMD_GAME_TICK(221) 等高频心跳包不记录重复日志
                if (packetId != 221)
                    Log("INFO", "GENERIC {0} from {1}: already responded, skipping.",
                        GameProtocol.Describe(1, packetId), remote);
                return;
            }

            var response = GameProtocol.BuildCommandOk(session, packetId);
            await stream.WriteAsync(response, 0, response.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);

            // CMD_GAME_TICK(221) 等高频心跳包不记录回复日志
            if (packetId != 221)
                Log("INFO", "GENERIC {0} from {1}: TX CMD_OK({2}) size={3}",
                    GameProtocol.Describe(1, packetId), remote, packetId, response.Length);
        }

        private static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count)
        {
            var buffer = new byte[count];
            var offset = 0;
            while (offset < count)
            {
                var read = await stream.ReadAsync(buffer, offset, count - offset).ConfigureAwait(false);
                if (read == 0)
                    return null;
                offset += read;
            }
            return buffer;
        }

        private static string ToHex(byte[] data, int maxBytes)
        {
            if (data == null || data.Length == 0)
                return "";

            var count = Math.Min(data.Length, maxBytes);
            var builder = new StringBuilder(count * 2 + 32);
            for (var index = 0; index < count; index++)
                builder.Append(data[index].ToString("X2"));
            if (data.Length > count)
                builder.AppendFormat("...(+{0} bytes)", data.Length - count);
            return builder.ToString();
        }

        private static string CreateFallbackAccountName(string remote, byte[] requestBody)
        {
            var remoteKey = NormalizeAccountKey(StripRemotePort(remote));
            if (!string.IsNullOrEmpty(remoteKey))
                return "guest_" + remoteKey;

            var seed = requestBody != null && requestBody.Length > 0
                ? requestBody
                : Encoding.ASCII.GetBytes("unknown");
            return "guest_" + Crc32.Compute(seed).ToString("X8");
        }

        private static string StripRemotePort(string remote)
        {
            if (string.IsNullOrWhiteSpace(remote))
                return string.Empty;

            var value = remote.Trim();
            if (value.StartsWith("[", StringComparison.Ordinal) && value.Contains("]"))
                return value.Substring(1, value.IndexOf(']') - 1);

            var separator = value.LastIndexOf(':');
            return separator > 0 ? value.Substring(0, separator) : value;
        }

        private static string NormalizeAccountKey(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            var builder = new StringBuilder(32);
            for (var index = 0; index < value.Length && builder.Length < 24; index++)
            {
                var ch = value[index];
                if (ch >= 'A' && ch <= 'Z')
                    builder.Append((char)(ch + 32));
                else if (ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9')
                    builder.Append(ch);
                else if (ch == '.' || ch == ':' || ch == '-')
                    builder.Append('_');
            }

            return builder.ToString().Trim('_');
        }

        private void Log(string level, string format, params object[] args)
        {
            var line = string.Format("{0:O} [{1}] [GAME] {2}",
                DateTimeOffset.Now, level, string.Format(format, args));
            Console.WriteLine(line);

            lock (_logGate)
            {
                try
                {
                    Directory.CreateDirectory(_options.LogDirectory);
                    File.AppendAllText(Path.Combine(_options.LogDirectory, "game.log"), line + Environment.NewLine, Encoding.UTF8);
                }
                catch
                {
                }
            }
        }

        public void Dispose()
        {
            foreach (var listener in _listeners)
            {
                try { listener.Stop(); } catch { }
            }
            _stopped.Dispose();
        }
    }
}
