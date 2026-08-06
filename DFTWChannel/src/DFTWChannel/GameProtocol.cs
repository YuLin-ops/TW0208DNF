using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace DFTWChannel
{
    internal sealed class GamePacketHeader
    {
        public const int ClientHeaderSize = 13;
        public const int HeaderSize = 15;

        public byte PacketClass;
        public ushort PacketId;
        public uint TotalSize;
        public uint CrcA;
        public uint CrcB;
        public ushort Sequence;
        public int HeaderLength;

        public static bool TryParseClient(byte[] bytes, out GamePacketHeader header)
        {
            header = null;
            if (bytes == null || bytes.Length != ClientHeaderSize)
                return false;

            var totalSize = LittleEndian.ReadUInt32(bytes, 3);
            if (totalSize < ClientHeaderSize || totalSize > 4 * 1024 * 1024)
                return false;

            var sequence = LittleEndian.ReadUInt16(bytes, 11);
            header = new GamePacketHeader
            {
                PacketClass = bytes[0],
                PacketId = LittleEndian.ReadUInt16(bytes, 1),
                TotalSize = totalSize,
                CrcA = LittleEndian.ReadUInt32(bytes, 7),
                CrcB = sequence,
                Sequence = sequence,
                HeaderLength = ClientHeaderSize
            };
            return true;
        }
    }

    internal sealed class GamePacketSession
    {
        private readonly Random _random;
        private readonly object _randomGate = new object();
        private readonly byte[] _originalCipherKey;
        private byte _piSendKey = 0x27;

        public int BlowfishKeyOffset { get; private set; }
        public int TwofishKeyOffset { get; set; }
        public int CurrentAccountId { get; set; }
        public string CurrentAccountName { get; set; }
        /// <summary>当前选中的角色 slot（0-based）</summary>
        public byte CurrentCharacterSlot { get; set; }
        /// <summary>当前选中的角色 ID</summary>
        public int CurrentCharacterId { get; set; }
        /// <summary>当前选中角色的 unique_id（用于 NOTI_MOVE_MAP 等游戏内标识）</summary>
        public ushort CurrentCharacterUniqueId { get; set; }
        /// <summary>当前选中角色的名称</summary>
        public string CurrentCharacterName { get; set; }
        /// <summary>当前选中角色的职业</summary>
        public byte CurrentCharacterJob { get; set; }
        /// <summary>当前选中角色的等级</summary>
        public byte CurrentCharacterLevel { get; set; }
        /// <summary>当前角色所在村庄ID（游戏内位置）</summary>
        public byte CurrentCharacterTownId { get; set; }
        /// <summary>当前角色的 X 坐标</summary>
        public short CurrentCharacterPosX { get; set; }
        /// <summary>当前角色的 Y 坐标</summary>
        public short CurrentCharacterPosY { get; set; }
        /// <summary>已通过泛用 CMD_OK 回复过的命令 ID（防刷屏）</summary>
        public readonly HashSet<ushort> RespondedGenericPackets = new HashSet<ushort>();
        /// <summary>CMD_66 加载流程进度：0=未开始, 1=NOTI_403, 2=NOTI_452, 3-9=NOTI_561, 10=CMD_587, 11=完成</summary>
        public int Cmd66LoadStep;
        /// <summary>CMD_66 加载流程中使用的角色记录</summary>
        public CharacterRecord Cmd66LoadingCharacter;

        public GamePacketSession(int blowfishKeyOffset)
        {
            _random = new Random(unchecked(Environment.TickCount * 397) ^ Guid.NewGuid().GetHashCode());
            _originalCipherKey = GameProtocol.CreateOriginalCipherKey();
            BlowfishKeyOffset = blowfishKeyOffset;
            TwofishKeyOffset = GameProtocol.TwofishKeyOffset;
        }

        public byte[] GetOriginalCipherKey()
        {
            var copy = new byte[_originalCipherKey.Length];
            Buffer.BlockCopy(_originalCipherKey, 0, copy, 0, copy.Length);
            return copy;
        }

        public byte NextByte()
        {
            lock (_randomGate)
                return (byte)_random.Next(0, 256);
        }

        public int NextInt32()
        {
            lock (_randomGate)
            {
                var bytes = new byte[4];
                _random.NextBytes(bytes);
                return unchecked((int)LittleEndian.ReadUInt32(bytes, 0));
            }
        }

        public uint MakeHashForSending(byte[] data, int offset, int count, bool initialPacket)
        {
            if (initialPacket)
                _piSendKey = 0x27;

            var oldKey = _piSendKey;
            var randomKey = NextByte();
            _piSendKey = randomKey;

            var hash = count == 0
                ? NextByte()
                : GameProtocol.MakeSuperFastHashByte(data, offset, count, oldKey);

            unchecked
            {
                uint ec =
                    (uint)((hash << 6) & 0xff) |
                    (uint)((hash & 0x0c) << 12) |
                    (uint)((hash & 0x30) >> 2) |
                    (uint)((hash & 0xc0) << 4) |
                    (uint)((randomKey & 0x03) << 12) |
                    (uint)((randomKey & 0x0c) << 2) |
                    (uint)((randomKey & 0x30) << 4) |
                    (uint)((randomKey >> 6) & 0x03);

                return (ec << 8) | NextByte();
            }
        }
    }

    internal static class GameProtocol
    {
        private const byte PacketClassNoti = 0;
        private const byte PacketClassCmd = 1;
        private const ushort NotiChannelInfo = 1;
        /// <summary>NOTI 2：角色列表（登录后）/ 游戏内成员基本信息（BASIC_INFO）</summary>
        private const ushort NotiUserInfo = 2;
        /// <summary>NOTI 3：开始地图（START_MAP），通知进入地图的角色列表</summary>
        private const ushort NotiStartMap = 3;
        /// <summary>NOTI 23：移动地图（MOVE_MAP），角色位置通知</summary>
        private const ushort NotiMoveMap = 23;
        /// <summary>CMD 15：开始游戏（START_GAME），客户端请求进入游戏世界</summary>
        private const ushort CmdStartGame = 15;
        /// <summary>NOTI 403：选角成功响应，通知客户端角色选择已完成</summary>
        private const ushort NotiSelectCharResult = 403;
        /// <summary>NOTI 452：角色数据加载，包含装备/技能/任务等完整角色数据（223B）</summary>
        private const ushort NotiCharacLoadData = 452;
        /// <summary>NOTI 561：地图/角色加载分片通知，按段发送角色数据（×7次）</summary>
        private const ushort NotiCharacMapLoad = 561;
        /// <summary>CMD 587：服务器主动发送的进入游戏通知（108B）</summary>
        private const ushort CmdEnterGameNoti = 587;
        /// <summary>NOTI_452 角色加载数据包体固定大小</summary>
        private const int NotiCharacLoadDataBodySize = 223;
        /// <summary>CMD_587 进入游戏通知包体固定大小</summary>
        private const int CmdEnterGameNotiBodySize = 108;
        private const ushort CmdLogin = 1;
        private const int SigLoginDataLength = 0x4358;
        private const int SigLoginResultOffset = 0x00b8;
        private const int SigLoginCharacterCountOffset = 0x00dc;
        private const int SigLoginCharacterBaseOffset = 0x00e0;
        private const int SigLoginCharacterRecordLength = 0x94;
        private const int SigLoginMaxCharacters = 36;
        private const int MaxNotiHashBodyLength = 0x190;
        private const int GameCipherKeyLength = 0x400;
        private const int CryptoGraphCount = 14;
        private const int CryptoTypeRijndael = 1;
        private const int CryptoTypeBlowfish = 2;
        private const int CryptoTypeTwofish = 4;
        private const int CryptoTypeTea = 5;
        private const int CryptoTypeKasumi = 6;
        private const int RijndaelKeyOffset = 8;
        private const int RijndaelKeyLength = 16;
        private const int RijndaelBlockSize = 16;
        internal const int TwofishKeyOffset = 0x8C; // Shift[8] + Rijndael[16] + Blowfish[56] + RC6[60] = 140
        private const int TwofishKeyLength = 0x20;
        private const int TwofishBlockSize = 16;
        internal const int TeaKeyOffset = 0xAC; // Shift[8] + Rijndael[16] + Blowfish[56] + RC6[60] + Twofish[32] = 172
        internal const int TeaKeyLength = 16;
        private const int TeaBlockSize = 16;
        internal const int KasumiKeyOffset = 0xBC; // Shift[8] + Rijndael[16] + Blowfish[56] + RC6[60] + Twofish[32] + Tea[16] = 188
        private const int KasumiKeyLength = 16;
        private const int KasumiBlockSize = 8;
        private static readonly int[] PreferredTwofishKeyOffsets = { TwofishKeyOffset, 0x60, 0x58, 0x50, 0x48, 0x40, 0x38, 0x30, 0x28, 0x20, 0x18, 0x10, 0x08, 0x00 };
        private const uint TeaDelta = 0x9E3779B9;
        private const int TeaRounds = 32;
        private static readonly uint[] CrcTable = CreateCrcTable();

        public static byte[] BuildChannelInfo(GamePacketSession session, ServerOptions options)
        {
            var packet = new List<byte>(GamePacketHeader.HeaderSize + GameCipherKeyLength + 64);
            for (var index = 0; index < GamePacketHeader.HeaderSize; index++)
                packet.Add(0);

            packet[0] = PacketClassNoti;
            WriteUInt16(packet, 1, NotiChannelInfo);

            PutBytes(packet, session.GetOriginalCipherKey());

            var channelName = string.IsNullOrEmpty(options.ChannelName) ? "Channel 1" : options.ChannelName;
            var channelNameBytes = Encoding.ASCII.GetBytes(channelName);
            PutInt(packet, channelNameBytes.Length);
            PutBytes(packet, channelNameBytes);

            PutInt(packet, GetDateSeed());
            PutInt(packet, session.NextInt32());

            PutByte(packet, 0);
            PutByte(packet, 0);
            PutByte(packet, 0);

            PutInt(packet, GetCurrentUnixSeconds());

            // The original server appends SK IP records only when configured.
            PutInt(packet, 0);

            PutInt(packet, options.GameCommandPacketCount);
            PutInt(packet, options.GameNotifyPacketCount);

            FinalizeEncryptAndSeal(packet, session);
            return packet.ToArray();
        }

        public static byte[] BuildCommandPacket(GamePacketSession session, ushort packetId, byte[] body)
        {
            var bodyLength = body == null ? 0 : body.Length;
            var packet = new List<byte>(GamePacketHeader.HeaderSize + bodyLength);
            for (var index = 0; index < GamePacketHeader.HeaderSize; index++)
                packet.Add(0);

            packet[0] = PacketClassCmd;
            WriteUInt16(packet, 1, packetId);

            if (bodyLength > 0)
                PutBytes(packet, body);

            FinalizeEncryptAndSeal(packet, session);
            return packet.ToArray();
        }

        public static byte[] BuildNotifyPacket(GamePacketSession session, ushort packetId, byte[] body)
        {
            var bodyLength = body == null ? 0 : body.Length;
            var packet = new List<byte>(GamePacketHeader.HeaderSize + bodyLength);
            for (var index = 0; index < GamePacketHeader.HeaderSize; index++)
                packet.Add(0);

            packet[0] = PacketClassNoti;
            WriteUInt16(packet, 1, packetId);

            if (bodyLength > 0)
                PutBytes(packet, body);

            FinalizeEncryptAndSeal(packet, session);
            return packet.ToArray();
        }

        public static byte[] BuildLoginResult(GamePacketSession session, int accountId, string accountName, IList<CharacterRecord> characters)
        {
            return BuildCommandPacket(session, CmdLogin, BuildLoginResultBody(accountId, accountName, characters));
        }

        public static byte[] BuildCommandOk(GamePacketSession session, ushort packetId)
        {
            return BuildCommandPacket(session, packetId, new byte[] { 1 });
        }

        /// <summary>
        /// 构建 NOTI_MOVE_MAP(23) 包，将角色放置到指定位置。
        /// 对应 GameWorld::goto_dungeon (0x86c67a0) 中的发包逻辑。
        /// 格式: put_header(0,23) + unique_id(2) + village_id(1) + 255(1) + posX(2) + posY(2) + direction(1) + visible_values(1)
        /// </summary>
        public static byte[] BuildMoveMapPacket(GamePacketSession session, ushort uniqueId, byte villageId,
            ushort posX, ushort posY, byte direction, byte visibleValues)
        {
            var body = new List<byte>(9);
            PutShort(body, uniqueId);
            PutByte(body, villageId);
            PutByte(body, 255);
            PutShort(body, posX);
            PutShort(body, posY);
            PutByte(body, direction);
            PutByte(body, visibleValues);
            return BuildNotifyPacket(session, NotiMoveMap, body.ToArray());
        }

        /// <summary>
        /// 构建 NOTI_START_MAP(3) 包，通知客户端进入地图的角色列表。
        /// 对应 CParty::game_start (0x859d718) 中构建 NOTI 3 的逻辑。
        /// 格式: put_header(0,3) + byte(count) + per_entered: short(unique_id) + byte(1)
        /// </summary>
        public static byte[] BuildStartMapPacket(GamePacketSession session, ushort[] enteredUserUniqueIds)
        {
            var body = new List<byte>(1 + enteredUserUniqueIds.Length * 3);
            PutByte(body, (byte)enteredUserUniqueIds.Length);
            foreach (var uid in enteredUserUniqueIds)
            {
                PutShort(body, uid);
                PutByte(body, 1);
            }
            return BuildNotifyPacket(session, NotiStartMap, body.ToArray());
        }

        /// <summary>
        /// 构建 NOTI_SELECT_CHAR_RESULT(403) 包，通知客户端角色选择结果。
        /// body 格式（占位）：result_code(1)
        /// </summary>
        public static byte[] BuildSelectCharResult(GamePacketSession session, byte resultCode = 0)
        {
            return BuildNotifyPacket(session, NotiSelectCharResult, new[] { resultCode });
        }

        /// <summary>
        /// 构建 NOTI_CHARAC_LOAD_DATA(452) 包，发送角色完整加载数据（223B）。
        /// body 格式（占位，精确字段待逆向对齐）：
        ///   当前填充全零，避免错误格式导致客户端卡死
        /// </summary>
        public static byte[] BuildCharacLoadData(GamePacketSession session, CharacterRecord character)
        {
            var body = new byte[NotiCharacLoadDataBodySize];
            return BuildNotifyPacket(session, NotiCharacLoadData, body);
        }

        /// <summary>
        /// 构建 NOTI_CHARAC_MAP_LOAD(561) 包，地图/角色加载分片通知。
        /// body 格式（占位）：index(1) + total(1) + padding(2)
        /// 需按顺序发送 7 次，index 从 0 到 6。
        /// </summary>
        public static byte[] BuildCharacMapLoad(GamePacketSession session, byte index, byte total = 7)
        {
            return BuildNotifyPacket(session, NotiCharacMapLoad, new[] { index, total, (byte)0, (byte)0 });
        }

        /// <summary>
        /// 构建 CMD_ENTER_GAME_NOTI(587) 包，服务器通知客户端角色加载完成可进入游戏（108B）。
        /// 此包为服务器主动发送的 CMD 包（非 NOTI），对应原版角色数据全部加载完毕后的通知。
        /// body 格式（占位）：char_id(4) + 其余 0x00 填充到 108B
        /// </summary>
        public static byte[] BuildEnterGameNoti(GamePacketSession session, int characterId)
        {
            var body = new byte[CmdEnterGameNotiBodySize];
            LittleEndian.WriteUInt32(body, 0, unchecked((uint)characterId));
            return BuildCommandPacket(session, CmdEnterGameNoti, body);
        }

        public static byte[] BuildUserInfoNotify(GamePacketSession session, IList<CharacterRecord> characters)
        {
            return BuildNotifyPacket(session, NotiUserInfo, BuildUserInfoBody(characters));
        }

        public static string TryExtractLoginAccountName(byte[] requestBody)
        {
            var decrypted = TryDecryptSeedZeroPayload(requestBody);
            var accountName = TryFindAsciiAccountToken(decrypted);
            if (!string.IsNullOrEmpty(accountName))
                return accountName;

            return TryFindAsciiAccountToken(requestBody);
        }

        public static string Describe(byte packetClass, ushort packetId)
        {
            if (packetClass == PacketClassNoti)
            {
                switch (packetId)
                {
                    case NotiChannelInfo: return "NOTI_CHANNELINFO";
                    case NotiUserInfo: return "NOTI_USERINFO";
                    case NotiStartMap: return "NOTI_START_MAP";
                    case NotiMoveMap: return "NOTI_MOVE_MAP";
                    case NotiSelectCharResult: return "NOTI_SELECT_CHAR_RESULT";
                    case NotiCharacLoadData: return "NOTI_CHARAC_LOAD_DATA";
                    case NotiCharacMapLoad: return "NOTI_CHARAC_MAP_LOAD";
                    case 587: return "CMD_ENTER_GAME_NOTI";
                    default: return "NOTI_" + packetId;
                }
            }

            if (packetClass == PacketClassCmd)
            {
                switch (packetId)
                {
                    case 0: return "CMD_CHECK_CONN";
                    case 1: return "CMD_LOGIN";
                    case 2: return "CMD_SET_IP";
                    case 3: return "CMD_EXIT";
                    case 4: return "CMD_SELECT_CHARACTER";
                    case 5: return "CMD_CREATE_CHARACTER";
                    case 6: return "CMD_DELETE_CHARACTER";
                    case 7: return "CMD_RETURN_TO_SELECT_CHARACTER";
                    case 8: return "CMD_USERINFO_REQ";
                    case 9: return "CMD_RECOVER_STAMINA";
                    case 15: return "CMD_START_GAME";
                    case 174: return "CMD_CLIENT_SPEC_STATISTIC";
                    case 175: return "CMD_SECURITY_CARD_AUTH_CANCEL";
                    case 197: return "CMD_FRAME_LAG_STATISTICS";
                    case 198: return "CMD_PVP_CHANNEL_INFO";
                    case 221: return "CMD_GAME_TICK";
                    case 254: return "CMD_LOADING_TIME_REPORT";
                    case 255: return "CMD_USE_SHARED_EFFECT_ITEM";
                    case 282: return "CMD_LAG_STATISTICS";
                    case 283: return "CMD_SECURITY_PROCESS_SCAN";
                    case 416: return "CMD_EXPERT_EXTRACTION";
                    case 440: return "CMD_ITEM_DICTIONARY";
                    case 441: return "CMD_MERCENARY_RETURN";
                    case 442: return "CMD_MERCENARY_INFO";
                    case 443: return "CMD_MERCENARY_COMPETITION";
                    case 478: return "CMD_INFORM_NOTICE";
                    case 484: return "CMD_TUTORIAL_LEVEL_UP";
                    case 489: return "CMD_REQUEST_INGAME_ADVERTISEMENT";
                    case 490: return "CMD_LOG_INGAME_ADVERTISEMENT";
                    default: return "CMD_" + packetId;
                }
            }

            return "CLASS_" + packetClass + "_ID_" + packetId;
        }

        public static bool TryParseCreateCharacterRequest(GamePacketSession session, byte[] requestBody, out byte job, out string name, out byte eventFlag, out string decodeMode)
        {
            decodeMode = null;

            // cryptoType = 5 % 14 = 5 → XTEA (原版 df_game_r 中 CreateCryptoGraph 映射: case 5 = CNCryptoTea)
            if (session != null && TryParseCreateCharacterXtea(session, requestBody, out job, out name, out eventFlag, out decodeMode))
                return true;

            if (TryParseCreateCharacterPlainVariant(requestBody, "plain", out job, out name, out eventFlag, out decodeMode))
                return true;

            var decrypted = TryDecryptSeedZeroPayload(requestBody);
            if (TryParseCreateCharacterPlainVariant(decrypted, "seed-zero", out job, out name, out eventFlag, out decodeMode))
                return true;

            // cryptoType = 4 → TwoFish (保底尝试，如客户端偏移配置不一致)
            if (session != null && TryParseCreateCharacterTwofish(session, requestBody, out job, out name, out eventFlag, out decodeMode))
                return true;

            return false;
        }

        public static string DescribeCreateCharacterDecodeAttempts(GamePacketSession session, byte[] requestBody)
        {
            var attempts = new List<string>();
            AddCreateCharacterDecodeAttempt(attempts, "raw", requestBody, true);

            // XTEA (cryptoType=5, 优先尝试)
            if (session != null && requestBody != null && requestBody.Length >= 8 && requestBody.Length % 8 == 0)
            {
                var originalKey = session.GetOriginalCipherKey();
                var maxTeaOffset = originalKey.Length - TeaKeyLength;

                // 首选偏移 0xBC
                if (TeaKeyOffset <= maxTeaOffset)
                {
                    var xteaDecrypted = DecryptXteaEcb(requestBody, originalKey, TeaKeyOffset);
                    AddCreateCharacterDecodeAttempt(attempts, "xtea@0x" + TeaKeyOffset.ToString("X"), xteaDecrypted, true);
                }

                // 找第二块解密为全零的候选偏移
                var secondBlockStart = requestBody.Length - 8;
                var candidateOffsets = new List<int>();
                for (var offset = 0; offset <= maxTeaOffset; offset += 4)
                {
                    var secondPlain = DecryptXteaEcbBlock(requestBody, originalKey, offset, secondBlockStart);
                    if (IsAllZeroes(secondPlain, 0, 8))
                        candidateOffsets.Add(offset);
                }

                if (candidateOffsets.Count > 0)
                {
                    attempts.Add($"xtea-pad-hits={candidateOffsets.Count}@" + string.Join(",", candidateOffsets.Take(5).Select(o => "0x" + o.ToString("X"))));
                    // 打印第一个候选偏移的完整解密结果
                    var firstCandidate = DecryptXteaEcb(requestBody, originalKey, candidateOffsets[0]);
                    AddCreateCharacterDecodeAttempt(attempts, "xtea-pad@0x" + candidateOffsets[0].ToString("X"), firstCandidate, true);
                }
                else
                {
                    attempts.Add("xtea-pad-hits=0");
                }
            }

            AddCreateCharacterDecodeAttempt(attempts, "seed-zero", TryDecryptSeedZeroPayload(requestBody), true);

            if (session != null && requestBody != null && requestBody.Length > 0 && requestBody.Length % TwofishBlockSize == 0)
            {
                var originalKey2 = session.GetOriginalCipherKey();
                var maxOffset = originalKey2.Length - TwofishKeyLength;
                var emitted = 0;
                foreach (var keyOffset in EnumerateTwofishKeyOffsets(maxOffset))
                {
                    var decrypted = DecryptTwofishEcb(requestBody, originalKey2, keyOffset);
                    var important = keyOffset == TwofishKeyOffset || keyOffset == session.TwofishKeyOffset || LooksLikeCreateCharacterCandidate(decrypted);
                    if (!important && emitted >= 6)
                        continue;

                    AddCreateCharacterDecodeAttempt(attempts, "twofish@0x" + keyOffset.ToString("X"), decrypted, true);
                    emitted++;
                    if (emitted >= 12)
                        break;
                }
            }

            return attempts.Count == 0 ? "no decode candidates" : string.Join("; ", attempts.ToArray());
        }

        public static int GetOriginalCryptoType(ushort packetId)
        {
            return GetCryptoType(packetId);
        }

        private static byte[] BuildLoginResultBody(int accountId, string accountName, IList<CharacterRecord> characters)
        {
            var body = new byte[SigLoginDataLength];
            WriteFixedText(body, 0x00, 0x18, accountName);
            LittleEndian.WriteUInt32(body, 0x18, unchecked((uint)accountId));

            // Original df_game_r stores the DB login result code at SIG_LOGIN_DATA + 0xb8.
            LittleEndian.WriteUInt32(body, SigLoginResultOffset, 0);

            var count = characters == null ? 0 : Math.Min(characters.Count, SigLoginMaxCharacters);
            LittleEndian.WriteUInt32(body, SigLoginCharacterCountOffset, unchecked((uint)count));

            for (var index = 0; index < count; index++)
                WriteCharacterRecord(body, SigLoginCharacterBaseOffset + index * SigLoginCharacterRecordLength, characters[index]);

            return body;
        }

        private static byte[] BuildUserInfoBody(IList<CharacterRecord> characters)
        {
            var body = new List<byte>(128);

            // GameWorld::get_user_info(infoType=2) writes infoType first, then CUser::make_basic_info(..., 2).
            PutByte(body, 2);
            PutByte(body, SigLoginMaxCharacters);
            PutByte(body, 0);
            PutByte(body, 0);
            PutInt(body, 0);

            var count = characters == null ? 0 : Math.Min(characters.Count, SigLoginMaxCharacters);
            PutShort(body, (ushort)count);
            for (var index = 0; index < count; index++)
                WriteUserInfoCharacter(body, (ushort)index, characters[index]);

            return body.ToArray();
        }

        private static void WriteUserInfoCharacter(List<byte> body, ushort listIndex, CharacterRecord character)
        {
            if (character == null)
                return;

            var nameBytes = Encoding.GetEncoding(936).GetBytes(character.Name ?? string.Empty);
            var nameLength = Math.Min(nameBytes.Length, 18);

            PutShort(body, listIndex);
            PutInt(body, nameLength);
            for (var index = 0; index < nameLength; index++)
                body.Add(nameBytes[index]);

            PutByte(body, 0);
            PutByte(body, character.Job);
            PutByte(body, character.GrowType);
            PutByte(body, character.Level);
            PutByte(body, 0);
            PutByte(body, 0);

            // Empty MakeEquipList(..., false, infoType=2, equipSlot=0): count byte + upgrade-separate byte.
            PutByte(body, 0);
            PutByte(body, 0);

            PutByte(body, 0);
            PutInt(body, 0);
            PutByte(body, 0);
            PutByte(body, 0);
            PutInt(body, 0);
            PutByte(body, 0);
            PutByte(body, 0);
            PutByte(body, 0);
            PutInt(body, 0);
        }

        private static void WriteCharacterRecord(byte[] body, int offset, CharacterRecord character)
        {
            if (character == null)
                return;

            LittleEndian.WriteUInt32(body, offset + 0x00, unchecked((uint)character.Id));
            LittleEndian.WriteUInt32(body, offset + 0x04, unchecked((uint)character.AccountId));
            body[offset + 0x08] = character.Slot;
            body[offset + 0x09] = character.Job;
            body[offset + 0x0a] = character.GrowType;
            body[offset + 0x0b] = character.Level;
            LittleEndian.WriteUInt16(body, offset + 0x0c, character.TownId);
            LittleEndian.WriteUInt16(body, offset + 0x0e, character.AreaId);
            WriteFixedText(body, offset + 0x10, 0x18, character.Name);
            LittleEndian.WriteUInt16(body, offset + 0x28, unchecked((ushort)character.X));
            LittleEndian.WriteUInt16(body, offset + 0x2a, unchecked((ushort)character.Y));
            body[offset + 0x2c] = character.Direction;
        }

        private static bool TryParseCreateCharacterPlain(byte[] data, out byte job, out string name, out byte eventFlag)
        {
            job = 0;
            name = null;
            eventFlag = 0;

            if (data == null || data.Length < 6)
                return false;

            job = data[0];
            if (job > 9)
                return false;

            var nameLength = unchecked((int)LittleEndian.ReadUInt32(data, 1));
            if (nameLength < 1 || nameLength > 18 || 5 + nameLength >= data.Length)
                return false;

            var nameBytes = new byte[nameLength];
            Buffer.BlockCopy(data, 5, nameBytes, 0, nameBytes.Length);
            name = Encoding.GetEncoding(936).GetString(nameBytes).TrimEnd('\0').Trim();
            if (string.IsNullOrWhiteSpace(name))
                return false;

            eventFlag = data[5 + nameLength];
            return true;
        }

        private static bool TryParseCreateCharacterPlainVariant(byte[] data, string mode, out byte job, out string name, out byte eventFlag, out string decodeMode)
        {
            if (TryParseCreateCharacterPlain(data, out job, out name, out eventFlag))
            {
                decodeMode = mode;
                return true;
            }

            var skipped = SkipInboundBodyPrefix(data);
            if (TryParseCreateCharacterPlain(skipped, out job, out name, out eventFlag))
            {
                decodeMode = mode + "+skip2";
                return true;
            }

            decodeMode = null;
            return false;
        }

        private static bool TryParseCreateCharacterTwofish(GamePacketSession session, byte[] requestBody, out byte job, out string name, out byte eventFlag, out string decodeMode)
        {
            job = 0;
            name = null;
            eventFlag = 0;
            decodeMode = null;

            if (requestBody == null || requestBody.Length == 0 || requestBody.Length % TwofishBlockSize != 0)
                return false;

            var originalKey = session.GetOriginalCipherKey();
            var maxOffset = originalKey.Length - TwofishKeyLength;
            foreach (var keyOffset in EnumerateTwofishKeyOffsets(maxOffset))
            {
                var decrypted = DecryptTwofishEcb(requestBody, originalKey, keyOffset);
                if (!TryParseCreateCharacterPlainVariant(decrypted, "twofish@0x" + keyOffset.ToString("X"), out job, out name, out eventFlag, out decodeMode))
                    continue;

                session.TwofishKeyOffset = keyOffset;
                return true;
            }

            return false;
        }

        private static IEnumerable<int> EnumerateTwofishKeyOffsets(int maxOffset)
        {
            var emitted = new HashSet<int>();
            for (var index = 0; index < PreferredTwofishKeyOffsets.Length; index++)
            {
                var offset = PreferredTwofishKeyOffsets[index];
                if (offset >= 0 && offset <= maxOffset && emitted.Add(offset))
                    yield return offset;
            }

            for (var offset = 0; offset <= maxOffset; offset++)
            {
                if (emitted.Add(offset))
                    yield return offset;
            }
        }

        private static byte[] DecryptTwofishEcb(byte[] data, byte[] originalKey, int keyOffset)
        {
            var key = new byte[TwofishKeyLength];
            Buffer.BlockCopy(originalKey, keyOffset, key, 0, key.Length);

            var engine = new TwofishEngine();
            engine.Init(false, new KeyParameter(key));

            var output = new byte[data.Length];
            for (var offset = 0; offset < data.Length; offset += TwofishBlockSize)
                engine.ProcessBlock(data, offset, output, offset);

            return output;
        }

        /// <summary>
        /// 尝试用 XTEA 解密 CMD_CREATE_CHARACTER 包体
        /// 原版 df_game_r 中 cryptoType = 5 使用 CNCryptoTea (XTEA variant)
        /// 密钥: cipher key 中 16 bytes (4 x uint32)，尝试多个偏移
        /// 块大小: 8 bytes per block
        /// 策略：先找第二块（padding）解密为全零的偏移，再验证第一块
        /// </summary>
        private static bool TryParseCreateCharacterXtea(GamePacketSession session, byte[] requestBody, out byte job, out string name, out byte eventFlag, out string decodeMode)
        {
            job = 0;
            name = null;
            eventFlag = 0;
            decodeMode = null;

            if (requestBody == null || requestBody.Length < 8 || requestBody.Length % 8 != 0)
                return false;

            var originalKey = session.GetOriginalCipherKey();
            var maxOffset = originalKey.Length - TeaKeyLength;

            // 关键偏移：原始顺序 (Shift=8, Rijndael=16, Blowfish=56, RC6=60, Twofish=32, Tea=16)
            var sequentialOffsets = new[] { 0xAC, 0xBC };

            // 第一遍：找第二块解密为全零的偏移（padding 块）
            var candidates = new List<int>();
            for (var offset = 0; offset <= maxOffset; offset += 4)
            {
                var secondBlockStart = requestBody.Length - 8;
                if (secondBlockStart < 0 || secondBlockStart + 8 > requestBody.Length)
                    continue;

                var secondPlain = DecryptXteaEcbBlock(requestBody, originalKey, offset, secondBlockStart);
                if (IsAllZeroes(secondPlain, 0, 8))
                    candidates.Add(offset);
            }

            // 优先尝试 candidates
            foreach (var offset in candidates)
            {
                var decrypted = DecryptXteaEcb(requestBody, originalKey, offset);
                if (TryParseCreateCharacterPlainVariant(decrypted, "xtea@0x" + offset.ToString("X"), out job, out name, out eventFlag, out decodeMode))
                    return true;
            }

            // 保底：扫描所有偏移
            for (var offset = 0; offset <= maxOffset; offset += 4)
            {
                if (candidates.Contains(offset))
                    continue;

                var decrypted = DecryptXteaEcb(requestBody, originalKey, offset);
                if (TryParseCreateCharacterPlainVariant(decrypted, "xtea@0x" + offset.ToString("X"), out job, out name, out eventFlag, out decodeMode))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// 解密单个 XTEA 块（8 字节）
        /// </summary>
        private static byte[] DecryptXteaEcbBlock(byte[] data, byte[] originalKey, int keyOffset, int blockOffset)
        {
            var key = new uint[TeaKeyLength / 4];
            for (var index = 0; index < key.Length; index++)
                key[index] = BigEndian.ReadUInt32(originalKey, keyOffset + index * 4);

            var output = new byte[8];
            var y = BigEndian.ReadUInt32(data, blockOffset);
            var z = BigEndian.ReadUInt32(data, blockOffset + 4);

            uint sum = 0xC6EF3720;
            for (var round = 0; round < TeaRounds; round++)
            {
                z -= (((y << 4) ^ (y >> 5)) + y) ^ (sum + key[(sum >> 11) & 3]);
                sum -= TeaDelta;
                y -= (((z << 4) ^ (z >> 5)) + z) ^ (sum + key[sum & 3]);
            }

            BigEndian.WriteUInt32(output, 0, y);
            BigEndian.WriteUInt32(output, 4, z);
            return output;
        }

        /// <summary>
        /// 检查字节数组指定范围是否全为零
        /// </summary>
        private static bool IsAllZeroes(byte[] data, int offset, int length)
        {
            for (var i = offset; i < offset + length; i++)
                if (data[i] != 0)
                    return false;
            return true;
        }

        /// <summary>
        /// XTEA ECB 解密
        /// 对应原版 CTEA::DecryptBlock (0x80c3804)
        /// delta = 0x9E3779B9, 32 轮
        /// 每轮 sum 递增（非标准 XTEA），与原版二进制完全一致
        /// </summary>
        private static byte[] DecryptXteaEcb(byte[] data, byte[] originalKey, int keyOffset)
        {
            var key = new uint[TeaKeyLength / 4];
            for (var index = 0; index < key.Length; index++)
                key[index] = BigEndian.ReadUInt32(originalKey, keyOffset + index * 4);

            var output = new byte[data.Length];
            for (var offset = 0; offset < data.Length; offset += 8)
            {
                var y = BigEndian.ReadUInt32(data, offset);
                var z = BigEndian.ReadUInt32(data, offset + 4);

                uint sum = 0xC6EF3720; // TeaDelta * TeaRounds (wrapped)
                for (var round = 0; round < TeaRounds; round++)
                {
                    // 原版 ASM: sub edi, [var_30] → sum -= delta
                    z -= (((y << 4) ^ (y >> 5)) + y) ^ (sum + key[(sum >> 11) & 3]);
                    sum -= TeaDelta;
                    y -= (((z << 4) ^ (z >> 5)) + z) ^ (sum + key[sum & 3]);
                }

                BigEndian.WriteUInt32(output, offset, y);
                BigEndian.WriteUInt32(output, offset + 4, z);
            }

            return output;
        }

        /// <summary>
        /// XTEA ECB 加密
        /// 对应原版 CTEA::EncryptBlock (0x80c3724)
        /// </summary>
        private static void EncryptXteaPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % 8 != 0)
                throw new InvalidOperationException("XTEA payload must be 8-byte aligned.");
            if (keyOffset < 0 || keyOffset + TeaKeyLength > originalCipherKey.Length)
                throw new InvalidOperationException("XTEA key offset is outside original cipher key.");

            var key = new uint[TeaKeyLength / 4];
            for (var index = 0; index < key.Length; index++)
                key[index] = BigEndian.ReadUInt32(originalCipherKey, keyOffset + index * 4);

            for (var pos = offset; pos < offset + count; pos += 8)
            {
                var y = BigEndian.ReadUInt32(data, pos);
                var z = BigEndian.ReadUInt32(data, pos + 4);

                uint sum = 0;
                for (var round = 0; round < TeaRounds; round++)
                {
                    // 原版 ASM: add edi, [var_30] → sum += delta (标准 XTEA)
                    y += (((z << 4) ^ (z >> 5)) + z) ^ (sum + key[sum & 3]);
                    sum += TeaDelta;
                    z += (((y << 4) ^ (y >> 5)) + y) ^ (sum + key[(sum >> 11) & 3]);
                }

                BigEndian.WriteUInt32(data, pos, y);
                BigEndian.WriteUInt32(data, pos + 4, z);
            }
        }

        private static byte[] SkipInboundBodyPrefix(byte[] data)
        {
            if (data == null || data.Length <= 2)
                return null;

            var output = new byte[data.Length - 2];
            Buffer.BlockCopy(data, 2, output, 0, output.Length);
            return output;
        }

        private static void AddCreateCharacterDecodeAttempt(List<string> attempts, string mode, byte[] data, bool includeSkip2)
        {
            if (attempts == null || data == null)
                return;

            attempts.Add(mode + ":" + DescribeCreateCharacterCandidate(data));
            if (includeSkip2)
            {
                var skipped = SkipInboundBodyPrefix(data);
                if (LooksLikeCreateCharacterCandidate(skipped))
                    attempts.Add(mode + "+skip2:" + DescribeCreateCharacterCandidate(skipped));
            }
        }

        private static string DescribeCreateCharacterCandidate(byte[] data)
        {
            if (data == null)
                return "null";

            var builder = new StringBuilder(96);
            builder.Append("len=").Append(data.Length);
            builder.Append(" head=").Append(ToHex(data, Math.Min(data.Length, 16)));
            if (data.Length >= 6)
            {
                builder.Append(" job=").Append((int)data[0]);
                builder.Append(" nameLen=").Append(unchecked((int)LittleEndian.ReadUInt32(data, 1)));
            }
            return builder.ToString();
        }

        private static bool LooksLikeCreateCharacterCandidate(byte[] data)
        {
            if (data == null || data.Length < 6)
                return false;

            var job = data[0];
            var nameLength = unchecked((int)LittleEndian.ReadUInt32(data, 1));
            return job <= 10 || nameLength >= 0 && nameLength <= 32;
        }

        private static string ToHex(byte[] data, int maxBytes)
        {
            if (data == null || data.Length == 0 || maxBytes <= 0)
                return "";

            var count = Math.Min(data.Length, maxBytes);
            var builder = new StringBuilder(count * 2);
            for (var index = 0; index < count; index++)
                builder.Append(data[index].ToString("X2"));
            return builder.ToString();
        }

        private static string TryFindAsciiAccountToken(byte[] data)
        {
            if (data == null || data.Length == 0)
                return null;

            var token = new StringBuilder(64);
            for (var index = 0; index < data.Length; index++)
            {
                var value = (char)data[index];
                if (IsAccountTokenChar(value))
                {
                    token.Append(value);
                    if (token.Length >= 64)
                    {
                        var accepted = AcceptAccountToken(token);
                        if (accepted != null)
                            return accepted;
                        token.Length = 0;
                    }
                    continue;
                }

                var result = AcceptAccountToken(token);
                if (result != null)
                    return result;
                token.Length = 0;
            }

            return AcceptAccountToken(token);
        }

        private static string AcceptAccountToken(StringBuilder token)
        {
            if (token == null || token.Length < 4)
                return null;

            var value = token.ToString().Trim('.', '-', '_', '@');
            if (value.Length < 4)
                return null;

            if (!((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z')))
                return null;

            var hasLetter = false;
            for (var index = 0; index < value.Length; index++)
            {
                if ((value[index] >= 'A' && value[index] <= 'Z') || (value[index] >= 'a' && value[index] <= 'z'))
                {
                    hasLetter = true;
                    break;
                }
            }
            if (!hasLetter)
                return null;

            return value.Length <= 32 ? value : value.Substring(0, 32);
        }

        private static bool IsAccountTokenChar(char value)
        {
            return value >= 'A' && value <= 'Z' ||
                   value >= 'a' && value <= 'z' ||
                   value >= '0' && value <= '9' ||
                   value == '_' || value == '-' || value == '.' || value == '@';
        }

        private static byte[] TryDecryptSeedZeroPayload(byte[] requestBody)
        {
            if (requestBody == null || requestBody.Length == 0)
                return null;

            var data = (byte[])requestBody.Clone();
            var key = 0x04453eb5u;
            var rotate = (int)((key >> 8) & 7);
            var keyByte = (byte)key;

            for (var index = 0; index < data.Length; index++)
                data[index] = (byte)(RotateLeft(data[index], rotate) ^ keyByte);

            return data;
        }

        internal static byte MakeSuperFastHashByte(byte[] data, int offset, int count, byte key)
        {
            unchecked
            {
                uint hash = (uint)count;
                var remaining = count & 3;
                var blocks = count >> 2;
                var index = offset;

                for (var block = 0; block < blocks; block++)
                {
                    hash += Get16Bits(data, index);
                    var tmp = (Get16Bits(data, index + 2) << 11) ^ hash;
                    hash = (hash << 16) ^ tmp;
                    index += 4;
                    hash += hash >> 11;
                }

                switch (remaining)
                {
                    case 3:
                        hash += Get16Bits(data, index);
                        hash ^= hash << 16;
                        hash ^= (uint)data[index + 2] << 18;
                        hash += hash >> 11;
                        break;
                    case 2:
                        hash += Get16Bits(data, index);
                        hash ^= hash << 11;
                        hash += hash >> 17;
                        break;
                    case 1:
                        hash += data[index];
                        hash ^= hash << 10;
                        hash += hash >> 1;
                        break;
                }

                hash ^= hash << 3;
                hash += hash >> 5;
                hash ^= hash << 4;
                hash += hash >> 17;
                hash ^= hash << 25;
                hash += hash >> 6;

                return (byte)((hash & 0xff) ^
                              ((hash >> 8) & 0xff) ^
                              ((hash >> 16) & 0xff) ^
                              ((hash >> 24) & 0xff) ^
                              key);
            }
        }

        private static void FinalizeEncryptAndSeal(List<byte> packet, GamePacketSession session)
        {
            AppendNotiHashIfNeeded(packet);
            PadOriginalCipherPayloadIfNeeded(packet);

            WriteUInt32(packet, 3, (uint)packet.Count);
            var plainBytes = packet.ToArray();
            var plainCrc = ComputeGameCrc32N(plainBytes, GamePacketHeader.HeaderSize, plainBytes.Length - GamePacketHeader.HeaderSize);
            WriteUInt32(packet, 7, plainCrc);
            WriteUInt32(packet, 11, plainCrc);

            var wireBytes = packet.ToArray();
            EncryptPayloadForWire(wireBytes, session);

            var encryptedCrc = ComputeGameCrc32N(wireBytes, GamePacketHeader.HeaderSize, wireBytes.Length - GamePacketHeader.HeaderSize);
            LittleEndian.WriteUInt32(wireBytes, 3, (uint)wireBytes.Length);
            LittleEndian.WriteUInt32(wireBytes, 7, encryptedCrc);
            LittleEndian.WriteUInt32(wireBytes, 11, encryptedCrc);

            ReconstructSecondPiHash(wireBytes, session);

            packet.Clear();
            packet.AddRange(wireBytes);
        }

        private static void AppendNotiHashIfNeeded(List<byte> packet)
        {
            if (packet[0] != PacketClassNoti)
                return;

            var bodyLength = packet.Count - GamePacketHeader.HeaderSize;
            uint hash;
            if (TryMakeNotiHash(packet.ToArray(), GamePacketHeader.HeaderSize, bodyLength, out hash))
                PutUInt32(packet, hash);
        }

        private static bool TryMakeNotiHash(byte[] data, int offset, int count, out uint hash)
        {
            hash = 0;
            if (count <= 0 || count > MaxNotiHashBodyLength)
                return false;

            using (var md5 = MD5.Create())
            {
                var digest = md5.ComputeHash(data, offset, count);
                hash =
                    (uint)(digest[0] ^ digest[10] ^ digest[8] ^ digest[13] ^ 0x81) |
                    (uint)(digest[1] ^ digest[12] ^ digest[5] ^ digest[9] ^ 0x78) << 8 |
                    (uint)(digest[2] ^ digest[4] ^ digest[14] ^ digest[6] ^ 0x1a) << 16 |
                    (uint)(digest[3] ^ digest[7] ^ digest[11] ^ digest[15] ^ 0xbf) << 24;
                return true;
            }
        }

        private static void PadOriginalCipherPayloadIfNeeded(List<byte> packet)
        {
            if (packet == null || packet.Count < GamePacketHeader.HeaderSize)
                return;

            var blockSize = GetOriginalCipherBlockSize(packet[0], ReadUInt16(packet, 1));
            if (blockSize <= 1)
                return;

            var bodyLength = packet.Count - GamePacketHeader.HeaderSize;
            var paddedLength = ((bodyLength + blockSize - 1) / blockSize) * blockSize;
            while (bodyLength < paddedLength)
            {
                packet.Add(0);
                bodyLength++;
            }
        }

        private static int GetOriginalCipherBlockSize(byte packetClass, ushort packetId)
        {
            if (packetClass == PacketClassNoti && packetId == NotiChannelInfo)
                return 1;

            var cryptoType = GetCryptoType(packetId);
            if (cryptoType == CryptoTypeRijndael)
                return RijndaelBlockSize;
            if (cryptoType == CryptoTypeBlowfish)
                return OriginalBlowfish.BlockSize;
            if (cryptoType == CryptoTypeTwofish)
                return TwofishBlockSize;
            if (cryptoType == CryptoTypeTea)
                return 8;
            return 1;
        }

        private static int GetCryptoType(ushort packetId)
        {
            return packetId % CryptoGraphCount;
        }

        private static void ReconstructSecondPiHash(byte[] packet, GamePacketSession session)
        {
            var bodyLength = packet.Length - GamePacketHeader.HeaderSize;
            var initialPacket = packet[0] == PacketClassNoti && LittleEndian.ReadUInt16(packet, 1) == NotiChannelInfo;
            var sendHash = session.MakeHashForSending(packet, GamePacketHeader.HeaderSize, bodyLength, initialPacket);
            var checksum = LittleEndian.ReadUInt32(packet, 11);
            checksum = (checksum & 0xffu) | (sendHash << 8);
            LittleEndian.WriteUInt32(packet, 11, checksum);
        }

        private static void EncryptPayloadForWire(byte[] data, GamePacketSession session)
        {
            var count = data.Length - GamePacketHeader.HeaderSize;
            if (count <= 0)
                return;

            var packetClass = data[0];
            var packetId = LittleEndian.ReadUInt16(data, 1);
            if (packetClass == PacketClassNoti && packetId == NotiChannelInfo)
            {
                // 初始密钥交换包：固定 seed-zero Shift 变换，客户端无需会话密钥即可解密
                EncryptPayload(data, GamePacketHeader.HeaderSize, count, 0);
                return;
            }

            if (GetCryptoType(packetId) == CryptoTypeRijndael)
            {
                EncryptRijndaelPayload(data, GamePacketHeader.HeaderSize, count, session.GetOriginalCipherKey());
                return;
            }

            if (GetCryptoType(packetId) == CryptoTypeBlowfish)
            {
                EncryptBlowfishPayload(data, GamePacketHeader.HeaderSize, count, session.GetOriginalCipherKey(), session.BlowfishKeyOffset);
                return;
            }

            if (GetCryptoType(packetId) == CryptoTypeTwofish)
            {
                EncryptTwofishPayload(data, GamePacketHeader.HeaderSize, count, session.GetOriginalCipherKey(), session.TwofishKeyOffset);
                return;
            }

            if (GetCryptoType(packetId) == CryptoTypeTea)
            {
                EncryptXteaPayload(data, GamePacketHeader.HeaderSize, count, session.GetOriginalCipherKey(), TeaKeyOffset);
                return;
            }

            if (GetCryptoType(packetId) == CryptoTypeKasumi)
            {
                EncryptKasumiPayload(data, GamePacketHeader.HeaderSize, count, session.GetOriginalCipherKey(), KasumiKeyOffset);
                return;
            }

            // Kept for non-login packets until the remaining original crypto graphs are ported.
            EncryptPayload(data, GamePacketHeader.HeaderSize, count, 0);
        }

        /// <summary>
        /// 入站包体解密 (对应原版 CUser::Parsing → Cipher::Decrypt)
        /// 根据 packetId % 14 选择加密算法对 body 进行 ECB 解密
        /// </summary>
        public static byte[] DecryptInboundBody(GamePacketSession session, byte[] body, byte packetClass, ushort packetId)
        {
            if (body == null || body.Length == 0)
                return body;

            var count = body.Length;
            var output = new byte[count];
            Buffer.BlockCopy(body, 0, output, 0, count);

            var cryptoType = GetCryptoType(packetId);
            var originalKey = session.GetOriginalCipherKey();

            if (cryptoType == CryptoTypeRijndael && count % RijndaelBlockSize == 0)
            {
                DecryptRijndaelPayload(output, 0, count, originalKey);
            }
            else if (cryptoType == CryptoTypeBlowfish && count % OriginalBlowfish.BlockSize == 0)
            {
                DecryptBlowfishPayload(output, 0, count, originalKey, session.BlowfishKeyOffset);
            }
            else if (cryptoType == CryptoTypeTwofish && count % TwofishBlockSize == 0)
            {
                DecryptTwofishPayload(output, 0, count, originalKey, session.TwofishKeyOffset);
            }
            else if (cryptoType == CryptoTypeTea && count % 8 == 0)
            {
                DecryptXteaPayload(output, 0, count, originalKey, TeaKeyOffset);
            }
            else if (cryptoType == CryptoTypeKasumi && count % KasumiBlockSize == 0)
            {
                DecryptKasumiPayload(output, 0, count, originalKey, KasumiKeyOffset);
            }

            return output;
        }

        /// <summary>
        /// 入站 XTEA ECB 解密 (不校验偏移，直接尝试 TeaKeyOffset)
        /// </summary>
        private static void DecryptXteaPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % 8 != 0)
                throw new InvalidOperationException("XTEA payload must be 8-byte aligned.");
            if (keyOffset < 0 || keyOffset + TeaKeyLength > originalCipherKey.Length)
                throw new InvalidOperationException("XTEA key offset is outside original cipher key.");

            var key = new uint[TeaKeyLength / 4];
            for (var index = 0; index < key.Length; index++)
                key[index] = BigEndian.ReadUInt32(originalCipherKey, keyOffset + index * 4);

            for (var pos = offset; pos < offset + count; pos += 8)
            {
                var y = BigEndian.ReadUInt32(data, pos);
                var z = BigEndian.ReadUInt32(data, pos + 4);

                uint sum = 0xC6EF3720;
                for (var round = 0; round < TeaRounds; round++)
                {
                    z -= (((y << 4) ^ (y >> 5)) + y) ^ (sum + key[(sum >> 11) & 3]);
                    sum -= TeaDelta;
                    y -= (((z << 4) ^ (z >> 5)) + z) ^ (sum + key[sum & 3]);
                }

                BigEndian.WriteUInt32(data, pos, y);
                BigEndian.WriteUInt32(data, pos + 4, z);
            }
        }

        /// <summary>
        /// 入站 Rijndael ECB 解密
        /// </summary>
        private static void DecryptRijndaelPayload(byte[] data, int offset, int count, byte[] originalCipherKey)
        {
            if (count % RijndaelBlockSize != 0)
                throw new InvalidOperationException("Rijndael payload must be 16-byte aligned.");

            var key = new byte[RijndaelKeyLength];
            Buffer.BlockCopy(originalCipherKey, RijndaelKeyOffset, key, 0, RijndaelKeyLength);

            using (var aes = Aes.Create())
            {
                aes.KeySize = 128;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var transform = aes.CreateDecryptor())
                {
                    var decrypted = transform.TransformFinalBlock(data, offset, count);
                    Buffer.BlockCopy(decrypted, 0, data, offset, count);
                }
            }
        }

        /// <summary>
        /// 入站 Blowfish ECB 解密
        /// </summary>
        private static void DecryptBlowfishPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % OriginalBlowfish.BlockSize != 0)
                throw new InvalidOperationException("Blowfish payload must be 8-byte aligned.");

            var blowfishKey = new byte[OriginalBlowfish.KeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOffset, blowfishKey, 0, OriginalBlowfish.KeyLength);
            OriginalBlowfish.DecryptEcb(data, offset, count, blowfishKey);
        }

        /// <summary>
        /// 入站 Twofish ECB 解密
        /// </summary>
        private static void DecryptTwofishPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % TwofishBlockSize != 0)
                throw new InvalidOperationException("Twofish payload must be 16-byte aligned.");

            var key = new byte[TwofishKeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOffset, key, 0, TwofishKeyLength);

            var engine = new TwofishEngine();
            engine.Init(false, new KeyParameter(key));

            for (var pos = offset; pos < offset + count; pos += TwofishBlockSize)
                engine.ProcessBlock(data, pos, data, pos);
        }

        /// <summary>
        /// 入站 KASUMI ECB 解密
        /// KASUMI 是 64-bit 块密码（8 字节块），128-bit 密钥
        /// </summary>
        private static byte[] _lastKasumiKey;            // 自测用：上次解密密钥
        private static byte[] _lastKasumiPlaintext;     // 自测用：加密后解密验证

        private static void DecryptKasumiPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % KasumiBlockSize != 0)
                throw new InvalidOperationException("KASUMI payload must be 8-byte aligned.");

            var key = new byte[KasumiKeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOffset, key, 0, KasumiKeyLength);

            // 自测：加密固定块再解密，验证对称性
            if (_lastKasumiKey == null || !ByteArrayEquals(_lastKasumiKey, key))
            {
                _lastKasumiKey = (byte[])key.Clone();
                var testBlock = new byte[] { 0xEA, 0x02, 0x47, 0x14, 0xAD, 0x5C, 0x4D, 0x84 };
                var enc = (byte[])testBlock.Clone();
                var encEngine = new KasumiEngine();
                encEngine.Init(true, new KeyParameter(key));
                encEngine.ProcessBlock(enc, 0, enc, 0);

                var dec = (byte[])enc.Clone();
                var decEngine = new KasumiEngine();
                decEngine.Init(false, new KeyParameter(key));
                decEngine.ProcessBlock(dec, 0, dec, 0);

                var selfTestOk = ByteArrayEquals(dec, testBlock);
                Console.Error.WriteLine("KASUMI self-test: enc={0} dec={1} match={2} key={3}",
                    ToHex(enc, 8), ToHex(dec, 8), selfTestOk, ToHex(key, 16));
            }

            var engine = new KasumiEngine();
            engine.Init(false, new KeyParameter(key));

            for (var pos = offset; pos < offset + count; pos += KasumiBlockSize)
                engine.ProcessBlock(data, pos, data, pos);
        }

        private static bool ByteArrayEquals(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (var i = 0; i < a.Length; i++)
                if (a[i] != b[i]) return false;
            return true;
        }

        /// <summary>
        /// KASUMI 解密并验证 body 格式（slot 0-15 + nameLen 0-30）
        /// 优先使用已知正确偏移 0xBC，再暴力扫描其他偏移
        /// </summary>
        public static byte[] TryDecryptKasumiWithKeyScan(byte[] requestBody, byte[] originalCipherKey, out int matchedOffset)
        {
            matchedOffset = -1;
            if (requestBody == null || requestBody.Length == 0 || requestBody.Length % KasumiBlockSize != 0)
                return null;

            var maxOffset = originalCipherKey.Length - KasumiKeyLength;

            // 优先尝试已知正确的偏移量
            foreach (var keyOff in new[] { KasumiKeyOffset })
            {
                var dec = TryDecryptWithKey(requestBody, originalCipherKey, keyOff);
                if (dec != null && IsValidDeleteCharBody(dec))
                {
                    matchedOffset = keyOff;
                    return dec;
                }
            }

            // 兜底：扫描所有 4 字节对齐偏移
            for (var keyOff = 0; keyOff <= maxOffset; keyOff += 4)
            {
                if (keyOff == KasumiKeyOffset)
                    continue; // 已尝试过

                var dec = TryDecryptWithKey(requestBody, originalCipherKey, keyOff);
                if (dec != null && IsValidDeleteCharBody(dec))
                {
                    matchedOffset = keyOff;
                    return dec;
                }
            }

            return null;
        }

        private static byte[] TryDecryptWithKey(byte[] requestBody, byte[] originalCipherKey, int keyOff)
        {
            var dec = new byte[requestBody.Length];
            Buffer.BlockCopy(requestBody, 0, dec, 0, dec.Length);

            var key = new byte[KasumiKeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOff, key, 0, KasumiKeyLength);

            var engine = new KasumiEngine();
            engine.Init(false, new KeyParameter(key));

            for (var pos = 0; pos < dec.Length; pos += KasumiBlockSize)
                engine.ProcessBlock(dec, pos, dec, pos);

            return dec;
        }

        /// <summary>
        /// 用指定偏移的 KASUMI 密钥解密（不做格式校验，用于调试）
        /// </summary>
        public static byte[] TryDecryptKasumiWithKnownOffset(byte[] requestBody, byte[] originalCipherKey, int keyOffset)
        {
            if (requestBody == null || requestBody.Length == 0 || requestBody.Length % KasumiBlockSize != 0)
                return null;
            if (keyOffset < 0 || keyOffset + KasumiKeyLength > originalCipherKey.Length)
                return null;
            return TryDecryptWithKey(requestBody, originalCipherKey, keyOffset);
        }

        /// <summary>
        /// 验证解密后的 CMD_DELETE_CHARACTER body 格式：slot(0-15) + nameLen(0-30) + name
        /// </summary>
        private static bool IsValidDeleteCharBody(byte[] dec)
        {
            if (dec == null || dec.Length < 5)
                return false;

            // slot 在 0-15 范围内
            if (dec[0] > 15)
                return false;

            // nameLen 在 0-30 范围内
            var nameLen = (int)LittleEndian.ReadUInt32(dec, 1);
            if (nameLen < 0 || nameLen > 30)
                return false;

            return true;
        }

        private static void EncryptRijndaelPayload(byte[] data, int offset, int count, byte[] originalCipherKey)
        {
            if (count % RijndaelBlockSize != 0)
                throw new InvalidOperationException("Rijndael payload must be 16-byte aligned.");

            var key = new byte[RijndaelKeyLength];
            Buffer.BlockCopy(originalCipherKey, RijndaelKeyOffset, key, 0, RijndaelKeyLength);

            using (var aes = Aes.Create())
            {
                aes.KeySize = 128;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key;
                using (var transform = aes.CreateEncryptor())
                {
                    var encrypted = transform.TransformFinalBlock(data, offset, count);
                    Buffer.BlockCopy(encrypted, 0, data, offset, encrypted.Length);
                }
            }
        }

        private static void EncryptBlowfishPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % OriginalBlowfish.BlockSize != 0)
                throw new InvalidOperationException("BlowFish payload must be 8-byte aligned.");
            if (keyOffset < 0 || keyOffset + OriginalBlowfish.KeyLength > originalCipherKey.Length)
                throw new InvalidOperationException("BlowFish key offset is outside original cipher key.");

            var key = new byte[OriginalBlowfish.KeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOffset, key, 0, key.Length);
            OriginalBlowfish.EncryptEcb(data, offset, count, key);
        }

        private static void EncryptTwofishPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % TwofishBlockSize != 0)
                throw new InvalidOperationException("Twofish payload must be 16-byte aligned.");
            if (keyOffset < 0 || keyOffset + TwofishKeyLength > originalCipherKey.Length)
                throw new InvalidOperationException("Twofish key offset is outside original cipher key.");

            TransformTwofishEcb(data, offset, count, originalCipherKey, keyOffset, true);
        }

        private static void TransformTwofishEcb(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset, bool encrypt)
        {
            var key = new byte[TwofishKeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOffset, key, 0, key.Length);

            var engine = new TwofishEngine();
            engine.Init(encrypt, new KeyParameter(key));

            var output = new byte[count];
            for (var position = 0; position < count; position += TwofishBlockSize)
                engine.ProcessBlock(data, offset + position, output, position);

            Buffer.BlockCopy(output, 0, data, offset, output.Length);
        }

        /// <summary>
        /// 出站 KASUMI ECB 加密
        /// </summary>
        private static void EncryptKasumiPayload(byte[] data, int offset, int count, byte[] originalCipherKey, int keyOffset)
        {
            if (count % KasumiBlockSize != 0)
                throw new InvalidOperationException("KASUMI payload must be 8-byte aligned.");
            if (keyOffset < 0 || keyOffset + KasumiKeyLength > originalCipherKey.Length)
                throw new InvalidOperationException("KASUMI key offset is outside original cipher key.");

            var key = new byte[KasumiKeyLength];
            Buffer.BlockCopy(originalCipherKey, keyOffset, key, 0, KasumiKeyLength);

            var engine = new KasumiEngine();
            engine.Init(true, new KeyParameter(key));

            var output = new byte[count];
            for (var position = 0; position < count; position += KasumiBlockSize)
                engine.ProcessBlock(data, offset + position, output, position);

            Buffer.BlockCopy(output, 0, data, offset, output.Length);
        }

        private static void EncryptPayload(byte[] data, int offset, int count, uint seed)
        {
            var key = seed == 0 ? 0x04453eb5u : SeedRand(ref seed);
            var rotate = (int)((key >> 8) & 7);
            var keyByte = (byte)key;

            for (var index = offset; index < offset + count; index++)
            {
                var value = (byte)(data[index] ^ keyByte);
                data[index] = RotateRight(value, rotate);
            }
        }

        private static uint SeedRand(ref uint seed)
        {
            unchecked
            {
                seed = seed * 0x41c64e6d + 0x3039;
                var value = (seed >> 16) & 0x7ff;
                seed = seed * 0x41c64e6d + 0x3039;
                value = (value << 10) ^ ((seed >> 16) & 0x3ff);
                seed = seed * 0x41c64e6d + 0x3039;
                value = (value << 10) ^ ((seed >> 16) & 0x3ff);
                return value;
            }
        }

        private static byte RotateRight(byte value, int count)
        {
            count &= 7;
            return count == 0 ? value : (byte)((value >> count) | (value << (8 - count)));
        }

        private static byte RotateLeft(byte value, int count)
        {
            count &= 7;
            return count == 0 ? value : (byte)((value << count) | (value >> (8 - count)));
        }

        private static uint ComputeGameCrc32N(byte[] data, int offset, int count)
        {
            unchecked
            {
                var crc = ~0u;
                for (var index = offset; index < offset + count; index++)
                    crc = CrcTable[(crc ^ data[index]) & 0xff] ^ (crc >> 8);
                crc = ~crc;

                var b0 = (byte)crc;
                var b1 = (byte)(crc >> 8);
                var b2 = (byte)(crc >> 16);
                var b3 = (byte)(crc >> 24);
                b0 = (byte)(b0 ^ b1 ^ b2 ^ b3 ^ 0x18);
                return (crc & 0xffffff00u) | b0;
            }
        }

        private static uint[] CreateCrcTable()
        {
            var table = new uint[256];
            for (uint index = 0; index < 256; index++)
            {
                var value = index;
                for (var bit = 0; bit < 8; bit++)
                    value = (value & 1) != 0 ? 0xedb88320u ^ (value >> 1) : value >> 1;
                table[index] = value;
            }
            return table;
        }

        internal static byte[] CreateOriginalCipherKey()
        {
            var phrase = Encoding.ASCII.GetBytes("neople-dnf-tw-channel-game-cipher-");
            var key = new byte[GameCipherKeyLength];
            for (var index = 0; index < key.Length; index++)
                key[index] = (byte)(phrase[index % phrase.Length] ^ ((index * 29 + 0x63) & 0xff));
            return key;
        }

        private static int GetDateSeed()
        {
            var now = DateTime.Now;
            return now.Year * 10000 + now.Month * 100 + now.Day;
        }

        private static int GetCurrentUnixSeconds()
        {
            var epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            return unchecked((int)(DateTime.UtcNow - epoch).TotalSeconds);
        }

        private static void PutByte(List<byte> packet, byte value)
        {
            packet.Add(value);
        }

        private static void PutByte(List<byte> packet, int value)
        {
            packet.Add((byte)value);
        }

        private static void PutShort(List<byte> packet, ushort value)
        {
            packet.Add((byte)value);
            packet.Add((byte)(value >> 8));
        }

        private static void PutInt(List<byte> packet, int value)
        {
            PutUInt32(packet, unchecked((uint)value));
        }

        private static void PutUInt32(List<byte> packet, uint value)
        {
            packet.Add((byte)value);
            packet.Add((byte)(value >> 8));
            packet.Add((byte)(value >> 16));
            packet.Add((byte)(value >> 24));
        }

        private static void PutBytes(List<byte> packet, byte[] value)
        {
            packet.AddRange(value);
        }

        private static void WriteFixedText(byte[] buffer, int offset, int length, string value)
        {
            if (buffer == null || string.IsNullOrEmpty(value) || length <= 0)
                return;

            var bytes = Encoding.GetEncoding(936).GetBytes(value);
            var count = Math.Min(bytes.Length, length - 1);
            if (count > 0)
                Array.Copy(bytes, 0, buffer, offset, count);
        }

        private static void WriteUInt16(List<byte> packet, int offset, ushort value)
        {
            packet[offset] = (byte)value;
            packet[offset + 1] = (byte)(value >> 8);
        }

        private static ushort ReadUInt16(List<byte> packet, int offset)
        {
            return (ushort)(packet[offset] | packet[offset + 1] << 8);
        }

        private static void WriteUInt32(List<byte> packet, int offset, uint value)
        {
            packet[offset] = (byte)value;
            packet[offset + 1] = (byte)(value >> 8);
            packet[offset + 2] = (byte)(value >> 16);
            packet[offset + 3] = (byte)(value >> 24);
        }

        private static uint Get16Bits(byte[] data, int offset)
        {
            return (uint)(data[offset] | data[offset + 1] << 8);
        }
    }
}
