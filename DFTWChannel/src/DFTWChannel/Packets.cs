using System;
using System.IO;
using System.Text;

namespace DFTWChannel
{
    /// <summary>
    /// 台服 DNF Channel 包头部结构
    /// 对应 df_channel_r 二进制中 tagPacketHeader 结构
    /// 
    /// 台服包格式：
    /// - 使用 tagPacketHeader 基类，包含 getSize()/getPacketID()/setAckOk() 等方法
    /// - 包体通过 CMsgCell/TSerializer 序列化
    /// - 加密采用 Rijndael (AES) + wrapEncrypt 方案
    /// - 压缩采用 zlib compress2
    /// 
    /// 发送流程：构建包体 → 加密 → 压缩 → 发送
    /// 对应 binary 中：buffer → wrapEncrypt → compress2 → onWrite2Buffer
    /// </summary>

    /// <summary>
    /// 包头部基础结构（11 字节）
    /// 
    /// 布局（与参考实现 PacketHeader 及 binary tagPacketHeader 一致）:
    ///   [0]     classification (u8) - 0x00=客户端, 0x7C=服务端
    ///   [1]     msg_no (u8)         - 协议 ID
    ///   [2-5]   sLength (u32 LE)    - 包总长度（含头）
    ///   [6-9]   check_sum (u32 LE)  - 校验和
    ///   [10]    ack (u8)            - ACK 标志: 0=失败, 1=成功
    /// </summary>
    internal class PacketHeader
    {
        public const int HeaderSize = 11;

        /// <summary>包分类: 0x00=客户端, 0x7C=服务端</summary>
        public byte Type;

        /// <summary>协议 ID</summary>
        public byte ProtocolId;

        /// <summary>包总长度（含头）</summary>
        public uint TotalSize;

        /// <summary>校验和</summary>
        public uint CheckSum;

        /// <summary>ACK 标志: 0=失败, 1=成功（位于字节 10）</summary>
        public byte AckFlag;

        /// <summary>从字节数组解析包头</summary>
        public static PacketHeader Parse(byte[] bytes)
        {
            if (bytes.Length < HeaderSize)
                throw new InvalidDataException("包长度不足 " + HeaderSize);
            return new PacketHeader
            {
                Type = bytes[0],
                ProtocolId = bytes[1],
                TotalSize = LittleEndian.ReadUInt32(bytes, 2),
                CheckSum = LittleEndian.ReadUInt32(bytes, 6),
                AckFlag = bytes[10]
            };
        }

        /// <summary>将包头写入字节数组</summary>
        public byte[] ToBytes()
        {
            var bytes = new byte[HeaderSize];
            bytes[0] = Type;
            bytes[1] = ProtocolId;
            LittleEndian.WriteUInt32(bytes, 2, TotalSize);
            LittleEndian.WriteUInt32(bytes, 6, CheckSum);
            bytes[10] = AckFlag;
            return bytes;
        }

        /// <summary>设置 ACK 成功标志</summary>
        public void SetAckOk()
        {
            AckFlag = 1;
        }

        /// <summary>设置 ACK 失败标志</summary>
        public void SetAckFail()
        {
            AckFlag = 0;
        }

        /// <summary>获取协议 ID（与 binary getPacketID 对应）</summary>
        public byte GetPacketId()
        {
            return ProtocolId;
        }

        /// <summary>获取包大小</summary>
        public int GetSize()
        {
            return (int)TotalSize;
        }
    }

    /// <summary>
    /// 协议 ID 常量
    /// 对应 df_channel_r 中 registerProtocols() 注册的处理器
    /// 
    /// CS = Client→Server, SC = Server→Client
    /// </summary>
    internal static class ChannelProtocols
    {
        /// <summary>CS: 客户端请求频道信息</summary>
        public const byte CS_ASK_CHANNEL_INFO = 1;

        /// <summary>CS: 客户端更新频道信息</summary>
        public const byte CS_UPDATE_CHANNEL_INFO = 2;

        /// <summary>SC: 服务端请求频道信息（反向，df_channel_r 中 server 到另一个 server）</summary>
        public const byte SC_ASK_CHANNEL_INFO = 3;

        /// <summary>CS: 客户端检查脚本版本</summary>
        public const byte CS_CHECK_SCRIPT_VERSION = 5;

        /// <summary>SC: 服务端检查脚本版本（反向）</summary>
        public const byte SC_CHECK_SCRIPT_VERSION = 6;

        /// <summary>CS: 客户端获取频道脚本</summary>
        public const byte CS_GET_SCRIPT = 9;

        /// <summary>SC: 服务端获取频道脚本（反向）</summary>
        public const byte SC_GET_SCRIPT = 10;

        /// <summary>CS: 客户端连接认证</summary>
        public const byte CS_CONNECT = 11;

        /// <summary>SC: 服务端连接认证响应</summary>
        public const byte SC_CONNECT = 12;

        /// <summary>SC: 服务端获取 GC 信息（反向）</summary>
        public const byte SC_GET_GC_INFO = 14;
    }

    /// <summary>
    /// CS_CONNECT 请求包
    /// 客户端发送的连接认证包，包含加密的验证数据
    /// 对应 binary 中 PCK_CS_CONNECT
    /// </summary>
    internal sealed class PckCsConnect : PacketHeader
    {
        /// <summary>加密验证数据（客户端用服务器公钥加密的 "dnf_game" 字符串）</summary>
        public byte[] EncryptData;

        public static PckCsConnect Parse(byte[] body)
        {
            var pck = new PckCsConnect();
            pck.Type = body[0];
            pck.ProtocolId = body[1];
            pck.TotalSize = LittleEndian.ReadUInt32(body, 2);
            pck.AckFlag = body[6];
            var dataSize = pck.TotalSize - HeaderSize;
            if (dataSize > 0 && body.Length >= HeaderSize + dataSize)
            {
                pck.EncryptData = new byte[dataSize];
                Buffer.BlockCopy(body, HeaderSize, pck.EncryptData, 0, (int)dataSize);
            }
            return pck;
        }
    }

    /// <summary>
    /// SC_CONNECT 响应包
    /// 服务端返回的连接认证响应
    /// 对应 binary 中 tagSC_CONNECT:
    ///   header(11) + is_valid_key(int32,4) + key(32) = 47 bytes
    /// </summary>
    internal sealed class PckScConnect
    {
        /// <summary>密钥验证是否通过: 1=通过, 0=失败（返回新密钥），int32</summary>
        public int IsValidKey = 1;

        /// <summary>新密钥（仅当验证失败时填充，32字节）</summary>
        public byte[] Key = new byte[32];

        public byte[] Serialize()
        {
            var size = 4 + 32; // IsValidKey(int32) + Key[32]
            var bytes = new byte[size];
            LittleEndian.WriteUInt32(bytes, 0, (uint)IsValidKey);
            Buffer.BlockCopy(Key, 0, bytes, 4, 32);
            return bytes;
        }
    }

    /// <summary>
    /// CS_ASK_CHANNEL_INFO 请求包
    /// 对应 binary 中 PCK_CS_ASK_CHANNEL_INFO
    /// </summary>
    internal sealed class PckCsAskChannelInfo : PacketHeader
    {
        public static PckCsAskChannelInfo Parse(byte[] body)
        {
            var pck = new PckCsAskChannelInfo();
            pck.Type = body[0];
            pck.ProtocolId = body[1];
            pck.TotalSize = LittleEndian.ReadUInt32(body, 2);
            pck.AckFlag = body[6];
            return pck;
        }
    }

    /// <summary>
    /// SC_ASK_CHANNEL_INFO 响应包
    /// 对应 binary 中 tagSC_ASK_CHANNEL_INFO
    /// 结构：server_group_count + server_groups[]
    /// </summary>
    internal sealed class PckScAskChannelInfo
    {
        /// <summary>服务器组数量</summary>
        public int ServerGroupCount;
    }

    /// <summary>
    /// CS_CHECK_SCRIPT_VERSION 请求包
    /// 对应 binary 中 PCK_CS_CHECK_SCRIPT_VERSION
    /// </summary>
    internal sealed class PckCsCheckScriptVersion : PacketHeader
    {
        /// <summary>客户端持有的脚本版本号</summary>
        public int ClientScriptVersion;

        public static PckCsCheckScriptVersion Parse(byte[] body)
        {
            var pck = new PckCsCheckScriptVersion();
            pck.Type = body[0];
            pck.ProtocolId = body[1];
            pck.TotalSize = LittleEndian.ReadUInt32(body, 2);
            pck.AckFlag = body[6];
            if (pck.TotalSize >= HeaderSize + 4)
                pck.ClientScriptVersion = (int)LittleEndian.ReadUInt32(body, HeaderSize);
            return pck;
        }
    }

    /// <summary>
    /// SC_CHECK_SCRIPT_VERSION 响应包
    /// 对应 binary 中 tagSC_CHECK_SCRIPT_VERSION
    /// </summary>
    internal sealed class PckScCheckScriptVersion
    {
        /// <summary>ACK 标志</summary>
        public byte AckFlag = 1;

        /// <summary>是否需要更新脚本: 0=不需要, 非0=需要</summary>
        public byte NeedUpdate;

        /// <summary>服务端当前脚本版本号</summary>
        public int ServerScriptVersion;

        /// <summary>脚本压缩后的大小</summary>
        public int CompressedScriptSize;

        public byte[] Serialize()
        {
            var bytes = new byte[1 + 1 + 4 + 4];
            bytes[0] = AckFlag;
            bytes[1] = NeedUpdate;
            LittleEndian.WriteUInt32(bytes, 2, (uint)ServerScriptVersion);
            LittleEndian.WriteUInt32(bytes, 6, (uint)CompressedScriptSize);
            return bytes;
        }
    }

    /// <summary>
    /// CS_GET_SCRIPT 请求包
    /// 对应 binary 中 PCK_CS_GET_SCRIPT
    /// </summary>
    internal sealed class PckCsGetScript : PacketHeader
    {
        public static PckCsGetScript Parse(byte[] body)
        {
            var pck = new PckCsGetScript();
            pck.Type = body[0];
            pck.ProtocolId = body[1];
            pck.TotalSize = LittleEndian.ReadUInt32(body, 2);
            pck.AckFlag = body[6];
            return pck;
        }
    }
}
