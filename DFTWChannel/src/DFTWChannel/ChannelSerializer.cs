using System;
using System.IO;
using System.Text;

namespace DFTWChannel
{
    /// <summary>
    /// 频道数据序列化器
    /// 
    /// df_channel_r 二进制格式：
    ///   [int32] server_group_count
    ///   每个组：server_group_name[20] + server_count(int32) + channels[]
    ///   每个频道：channel_name[20] + max_user_num(int32) + cur_user_num(int32) + server_ip[16] + port(int32)
    /// </summary>
    internal static class ChannelSerializer
    {
        private const int GroupNameSize = 20;
        private const int ChannelNameSize = 20;
        private const int ServerIpSize = 16;

        /// <summary>
        /// 序列化所有服务器组到流
        /// 格式: server_group_count(int32) + 每组序列化数据
        /// </summary>
        public static byte[] SerializeAllGroups(ServerGroup[] groups)
        {
            using (var stream = new MemoryStream())
            {
                // server_group_count (int32 LE)
                var countBytes = new byte[4];
                LittleEndian.WriteUInt32(countBytes, 0, (uint)groups.Length);
                stream.Write(countBytes, 0, 4);

                for (var i = 0; i < groups.Length; i++)
                {
                    var groupBytes = SerializeServerGroup(groups[i]);
                    stream.Write(groupBytes, 0, groupBytes.Length);
                }

                return stream.ToArray();
            }
        }

        /// <summary>
        /// 序列化单个服务器组
        /// 格式: server_group_name[20] + server_count(int32) + channels[]
        /// </summary>
        public static byte[] SerializeServerGroup(ServerGroup group)
        {
            var headerSize = GroupNameSize + 4; // name + count
            var totalSize = headerSize + group.ChannelCount * SerializedServerInfoSize();
            var bytes = new byte[totalSize];
            var offset = 0;

            // server_group_name[20]
            WriteFixed(bytes, ref offset, group.GroupName ?? "", GroupNameSize);
            // server_count (int32)
            LittleEndian.WriteUInt32(bytes, offset, (uint)group.ChannelCount);
            offset += 4;
            // channels[]
            foreach (var ch in group.Channels)
            {
                SerializeServerInfo(bytes, ref offset, ch);
            }

            return bytes;
        }

        /// <summary>
        /// 序列化单个频道
        /// 格式: channel_name[20] + max_user_num(int32) + cur_user_num(int32) + server_ip[16] + port(int32)
        /// </summary>
        private static void SerializeServerInfo(byte[] bytes, ref int offset, ChannelRecord channel)
        {
            // channel_name[20]
            WriteFixed(bytes, ref offset, channel.ChannelName ?? "", ChannelNameSize);
            // max_user_num
            LittleEndian.WriteUInt32(bytes, offset, (uint)channel.MaxUserCount);
            offset += 4;
            // cur_user_num
            LittleEndian.WriteUInt32(bytes, offset, (uint)channel.CurrentUserCount);
            offset += 4;
            // server_ip[16]
            WriteFixed(bytes, ref offset, channel.ServerIp ?? "", ServerIpSize);
            // port
            LittleEndian.WriteUInt32(bytes, offset, (uint)channel.Port);
            offset += 4;
        }

        private static int SerializedServerInfoSize()
        {
            return ChannelNameSize + 4 + 4 + ServerIpSize + 4;
        }

        private static void WriteFixed(byte[] bytes, ref int offset, string value, int width)
        {
            var ascii = Encoding.ASCII.GetBytes(value ?? "");
            var len = Math.Min(ascii.Length, width);
            Buffer.BlockCopy(ascii, 0, bytes, offset, len);
            offset += width;
        }
    }
}
