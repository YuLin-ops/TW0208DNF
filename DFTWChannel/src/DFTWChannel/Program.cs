using System;
using System.IO;
using System.Linq;
using System.Text;

namespace DFTWChannel
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;

            var options = ServerOptions.Parse(args);

            // --inspect-pvf: 查看 PVF 内频道脚本
            if (args.Any(x => string.Equals(x, "--inspect-pvf", StringComparison.OrdinalIgnoreCase)))
            {
                uint fileNumber;
                var bytes = new PvfArchiveReader(options.ScriptPvfPath).ReadAllBytes("etc/channel_info.etc", out fileNumber);
                Console.WriteLine("fileNumber={0} length={1}", fileNumber, bytes.Length);
                Console.WriteLine(Encoding.GetEncoding(949).GetString(bytes).Replace("\0", string.Empty));
                return 0;
            }

            // --list-pvf: 列出 PVF 内文件路径
            var listPvfIndex = Array.FindIndex(args, x => string.Equals(x, "--list-pvf", StringComparison.OrdinalIgnoreCase));
            if (listPvfIndex >= 0)
            {
                var filter = listPvfIndex + 1 < args.Length ? args[listPvfIndex + 1] : string.Empty;
                foreach (var path in new PvfArchiveReader(options.ScriptPvfPath).FindPaths(filter))
                    Console.WriteLine(path);
                return 0;
            }

            // --dump-pvf: 导出 PVF 内文件
            var dumpPvfIndex = Array.FindIndex(args, x => string.Equals(x, "--dump-pvf", StringComparison.OrdinalIgnoreCase));
            if (dumpPvfIndex >= 0 && dumpPvfIndex + 1 < args.Length)
            {
                uint fileNumber;
                var bytes = new PvfArchiveReader(options.ScriptPvfPath).ReadAllBytes(args[dumpPvfIndex + 1], out fileNumber);
                Console.WriteLine("fileNumber={0} length={1}", fileNumber, bytes.Length);
                Console.WriteLine(BitConverter.ToString(bytes).Replace("-", string.Empty));
                Console.WriteLine(Encoding.GetEncoding(949).GetString(bytes).Replace("\0", string.Empty));
                return 0;
            }

            // 确保必要目录存在
            Directory.CreateDirectory(options.DataDirectory);
            Directory.CreateDirectory(options.LogDirectory);

            // 创建数据库和服务端
            using (var store = new SqliteStore(options.DatabasePath, options.SchemaPath))
            using (var server = new ChannelServer(options, store))
            using (var gameServer = new GameServer(options, store))
            {
                Console.CancelKeyPress += delegate (object sender, ConsoleCancelEventArgs eventArgs)
                {
                    eventArgs.Cancel = true;
                    gameServer.Stop();
                    server.Stop();
                };

                // 游戏服务器在另一个线程上运行
                var gameThread = new System.Threading.Thread(() => gameServer.Run())
                {
                    IsBackground = true
                };
                gameThread.Start();

                server.Run();
            }

            return 0;
        }
    }
}
