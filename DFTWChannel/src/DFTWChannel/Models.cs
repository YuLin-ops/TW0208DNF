using System;
using System.Collections.Generic;

namespace DFTWChannel
{
    /// <summary>
    /// 服务器组频道信息模型
    /// 对应 df_channel_r 中 tServerGroupInfo / tpServerInfo 结构
    /// </summary>
    
    /// <summary>
    /// 单个频道（服务器）信息
    /// 对应 tpServerInfo: channel_name[20] + max_user_num + cur_user_num + server_ip[16] + port
    /// </summary>
    internal sealed class ChannelRecord
    {
        /// <summary>频道名称，最多 20 字节 ASCII</summary>
        public string ChannelName;

        /// <summary>最大用户数</summary>
        public int MaxUserCount;

        /// <summary>当前在线用户数</summary>
        public int CurrentUserCount;

        /// <summary>服务器 IP 地址，最多 16 字节 ASCII</summary>
        public string ServerIp;

        /// <summary>服务器端口</summary>
        public int Port;
    }

    /// <summary>
    /// 服务器组信息
    /// 对应 tServerGroupInfo: server_group_name[20] + server_count + channels[]
    /// </summary>
    internal sealed class ServerGroup
    {
        /// <summary>服务器组名称，最多 20 字节 ASCII</summary>
        public string GroupName;

        /// <summary>组内频道列表</summary>
        public List<ChannelRecord> Channels = new List<ChannelRecord>();

        /// <summary>频道数量</summary>
        public int ChannelCount { get { return Channels.Count; } }
    }

    /// <summary>
    /// 频道脚本记录
    /// </summary>
    internal sealed class ChannelScript
    {
        /// <summary>频道脚本原始字节</summary>
        public byte[] RawData;

        /// <summary>脚本版本号（整数）</summary>
        public int ScriptVersion;

        /// <summary>脚本版本号（字符串，从 channel_info/version 读取）</summary>
        public string VersionStr;
    }

    /// <summary>
    /// 服务器选项配置
    /// </summary>
    internal sealed class ServerOptions
    {
        /// <summary>监听 IP</summary>
        public string Host = "127.0.0.1";
        
        /// <summary>监听端口</summary>
        public int Port = 7001;

        /// <summary>游戏服务器监听 IP（频道列表指向此处）</summary>
        public string GameHost = "127.0.0.1";

        /// <summary>游戏服务器监听端口</summary>
        public int GamePort = 10011;

        public List<int> ExtraGamePorts = new List<int>();
        
        /// <summary>数据目录</summary>
        public string DataDirectory;
        
        /// <summary>日志目录</summary>
        public string LogDirectory;
        
        /// <summary>数据库路径</summary>
        public string DatabasePath;
        
        /// <summary>Schema 路径</summary>
        public string SchemaPath;
        
        /// <summary>Script.pvf 路径（用于 --inspect-pvf 等工具命令读取 PVF）</summary>
        public string ScriptPvfPath;

        /// <summary>频道脚本文件路径 (channel_info/channel_info.etc)
        /// 对应 binary 中 ChannelScript::ReloadScript() 读取的纯文本文件</summary>
        public string ChannelScriptPath;

        /// <summary>服务器组名称</summary>
        public string ServerGroupName = "Taiwan";

        /// <summary>频道名称</summary>
        public string ChannelName = "Channel 1";

        /// <summary>频道最大用户数</summary>
        public int MaxUsers = 60000;

        /// <summary>脚本版本号</summary>
        public int ScriptVersion = 1;

        public int GameCommandPacketCount = 0x25c;

        public int GameNotifyPacketCount = 0x22f;

        public int GameBlowfishKeyOffset = 0x18;

        public int GetExtraGamePortOrDefault(int index, int defaultPort)
        {
            return index >= 0 && index < ExtraGamePorts.Count ? ExtraGamePorts[index] : defaultPort;
        }

        public static ServerOptions Parse(string[] args)
        {
            var baseDirectory = AppDomain.CurrentDomain.BaseDirectory;
            var projectRoot = PathHelper.FindProjectRoot(baseDirectory);
            var options = new ServerOptions
            {
                DataDirectory = PathHelper.Combine(baseDirectory, "data"),
                LogDirectory = PathHelper.Combine(baseDirectory, "logs"),
                SchemaPath = PathHelper.Combine(baseDirectory, "schema.sql")
            };
            // PVF 路径（仅用于工具命令）
            options.ScriptPvfPath = PathHelper.Combine(projectRoot, "data", "Script.pvf");
            // 频道脚本路径：对应 binary 中 channel_info/channel_info.etc
            options.ChannelScriptPath = PathHelper.Combine(baseDirectory, "channel_info", "channel_info.etc");

            for (var index = 0; index < args.Length; index++)
            {
                var value = index + 1 < args.Length ? args[index + 1] : null;
                switch (args[index].ToLowerInvariant())
                {
                    case "--host": if (value != null) { options.Host = value; index++; } break;
                    case "--port": if (value != null) { options.Port = int.Parse(value); index++; } break;
                    case "--game-host": if (value != null) { options.GameHost = value; index++; } break;
                    case "--game-port": if (value != null) { options.GamePort = int.Parse(value); index++; } break;
                    case "--extra-game-port": if (value != null) { options.ExtraGamePorts.Add(int.Parse(value)); index++; } break;
                    case "--data": if (value != null) { options.DataDirectory = PathHelper.GetFullPath(value); index++; } break;
                    case "--group": if (value != null) { options.ServerGroupName = value; index++; } break;
                    case "--channel": if (value != null) { options.ChannelName = value; index++; } break;
                    case "--pvf": if (value != null) { options.ScriptPvfPath = PathHelper.GetFullPath(value); index++; } break;
                    case "--script": if (value != null) { options.ChannelScriptPath = PathHelper.GetFullPath(value); index++; } break;
                    case "--max-users": if (value != null) { options.MaxUsers = int.Parse(value); index++; } break;
                    case "--script-version": if (value != null) { options.ScriptVersion = int.Parse(value); index++; } break;
                    case "--cmd-packet-count": if (value != null) { options.GameCommandPacketCount = ParseFlexibleInt(value); index++; } break;
                    case "--noti-packet-count": if (value != null) { options.GameNotifyPacketCount = ParseFlexibleInt(value); index++; } break;
                    case "--blowfish-key-offset": if (value != null) { options.GameBlowfishKeyOffset = ParseFlexibleInt(value); index++; } break;
                }
            }

            options.DatabasePath = PathHelper.Combine(options.DataDirectory, "dftw_channel.sqlite");
            return options;
        }

        private static int ParseFlexibleInt(string value)
        {
            if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return Convert.ToInt32(value.Substring(2), 16);
            return int.Parse(value);
        }
    }

    /// <summary>
    /// 路径辅助工具（避免硬编码，从外部配置解析路径）
    /// </summary>
    internal static class PathHelper
    {
        public static string Combine(params string[] paths)
        {
            var result = paths[0];
            for (var index = 1; index < paths.Length; index++)
                result = System.IO.Path.Combine(result, paths[index]);
            return result;
        }

        public static string GetFullPath(string path)
        {
            return System.IO.Path.GetFullPath(path);
        }

        public static string FindProjectRoot(string baseDirectory)
        {
            // 向上查找 data/Script.pvf 所在的目录
            var current = baseDirectory;
            for (var level = 0; level < 10; level++)
            {
                var dataDir = System.IO.Path.Combine(current, "data");
                if (System.IO.Directory.Exists(dataDir))
                    return current;
                var parent = System.IO.Path.GetDirectoryName(current);
                if (parent == null || parent == current)
                    break;
                current = parent;
            }
            return baseDirectory;
        }
    }
}
