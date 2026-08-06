using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace DFTWChannel
{
    /// <summary>
    /// 台服 DNF PVF (Script.pvf) 文件读取器
    /// 
    /// 台服 PVF 格式（基于 pydoftools 逆向）：
    /// 
    /// Header (56 bytes):
    ///   int32  uuid_len      = 36
    ///   char[36] uuid        = "fa08bf71-4395-6a4b-a3e3-2617c9fee116" (hex)
    ///   int32  version
    ///   int32  dir_tree_len
    ///   uint32 dir_tree_crc32
    ///   int32  file_count
    /// 
    /// Tree 解密: XOR(key=0x81A79011 ^ dir_tree_crc32) → ROL6
    /// 删除掉上述解密逻辑修改为python中pydoftools中decrypt的实现
    /// pydoftools解密逻辑：
    ///     key = 0x81A79011
    ///     xor = crc ^ key
    ///     int_num = len(data) // 4
    ///     key_all = xor.to_bytes(4, 'little') * int_num
    ///     value_xored_all = int.from_bytes(key_all, 'little') ^ int.from_bytes(data, 'little')
    ///     mask1 = 0b00000000_00000000_00000000_00111111
    ///     mask2 = 0b11111111_11111111_11111111_11000000
    ///     mask1_all = int.from_bytes(mask1.to_bytes(4, 'little') * int_num, 'little')
    ///     mask2_all = int.from_bytes(mask2.to_bytes(4, 'little') * int_num, 'little')
    ///     value1 = value_xored_all & mask1_all
    ///     value2 = value_xored_all & mask2_all
    ///     value = value1 << 26 | value2 >> 6
    ///     return value.to_bytes(4 * int_num, 'little')
    /// 
    /// 每条树记录（解密后）:
    ///   fn(4) + path_len(4) + path(var, CP949) + file_len(4) + file_crc32(4) + offset(4)
    /// 
    /// 文件内容解密: 同上，使用 file_crc32 作为 crc
    /// </summary>
    internal sealed class PvfArchiveReader : IDisposable
    {
        /// <summary>PVF 解密常量密钥</summary>
        private const uint DecryptKey = 0x81A79011;

        private readonly byte[] _archive;
        private readonly int _bodyOffset;
        private readonly Dictionary<string, Entry> _entries = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// 构建 PvfArchiveReader
        /// </summary>
        public PvfArchiveReader(string path)
        {
            _archive = File.ReadAllBytes(path);
            if (_archive.Length < 56)
                throw new InvalidDataException("PVF 文件太小: " + path);

            // === 解析台服 PVF 头部 ===
            var uuidLen = (int)LittleEndian.ReadUInt32(_archive, 0);
            if (uuidLen < 1 || uuidLen > 256 || 4 + uuidLen > _archive.Length - 16)
                throw new InvalidDataException("PVF UUID 长度无效: " + uuidLen);

            var uuid = Encoding.ASCII.GetString(_archive, 4, uuidLen);
            var headerOffset = 4 + uuidLen; // = 40

            if (headerOffset + 16 > _archive.Length)
                throw new InvalidDataException("PVF 头部不完整");

            var version = (int)LittleEndian.ReadUInt32(_archive, headerOffset);
            var treeLength = (int)LittleEndian.ReadUInt32(_archive, headerOffset + 4);
            var treeCrc = LittleEndian.ReadUInt32(_archive, headerOffset + 8);
            var fileCount = (int)LittleEndian.ReadUInt32(_archive, headerOffset + 12);

            Log("INFO", "PVF: UUID={0}, version={1}, treeLength={2}, treeCrc=0x{3:X8}, fileCount={4}",
                uuid, version, treeLength, treeCrc, fileCount);

            if (treeLength <= 0 || treeLength > _archive.Length - headerOffset - 16)
                throw new InvalidDataException("PVF 树长度无效");

            // 读取并解密树
            var treeStart = headerOffset + 16; // = 56
            var tree = new byte[treeLength];
            Buffer.BlockCopy(_archive, treeStart, tree, 0, treeLength);
            Transform(tree, treeCrc);

            // 解析树条目
            var cursor = 0;
            var encoding = Encoding.GetEncoding(949); // CP949 (韩文)

            for (var index = 0; index < fileCount; index++)
            {
                if (cursor + 12 > treeLength)
                    throw new InvalidDataException("PVF 树条目不完整");

                var fn = LittleEndian.ReadUInt32(tree, cursor);          // 文件编号
                var pathLen = (int)LittleEndian.ReadUInt32(tree, cursor + 4); // 路径长度
                cursor += 8;

                if (pathLen <= 0 || cursor + pathLen > treeLength)
                    throw new InvalidDataException("PVF 路径无效");

                var entryPath = encoding.GetString(tree, cursor, pathLen)
                    .TrimEnd('\0').Replace('\\', '/').TrimStart('/').ToLowerInvariant();
                cursor += pathLen;

                if (cursor + 12 > treeLength)
                    throw new InvalidDataException("PVF 条目数据不完整");

                var fileLen = (int)LittleEndian.ReadUInt32(tree, cursor);
                var fileCrc = LittleEndian.ReadUInt32(tree, cursor + 4);
                var relativeOffset = LittleEndian.ReadUInt32(tree, cursor + 8);
                cursor += 12;

                _entries[entryPath] = new Entry(fn, relativeOffset, fileLen, fileCrc);
            }

            _bodyOffset = treeStart + treeLength;
            Log("INFO", "PVF 加载完成: {0} 个文件, bodyOffset=0x{1:X}",
                _entries.Count, _bodyOffset);
        }

        /// <summary>
        /// 按路径读取 PVF 内文件内容（解密后）
        /// </summary>
        public byte[] ReadAllBytes(string path, out uint fileNumber)
        {
            var normalized = path.Replace('\\', '/').TrimStart('/').ToLowerInvariant();

            if (!_entries.TryGetValue(normalized, out var entry))
                throw new FileNotFoundException("PVF 内不存在文件: " + path);

            fileNumber = entry.Number;

            // 台服 PVF 使用 4 字节对齐的 padded size
            var paddedLen = (entry.Length + 3) & ~3;
            var absolute = checked(_bodyOffset + (int)entry.Offset);

            if (absolute < _bodyOffset || absolute > _archive.Length - paddedLen)
                throw new InvalidDataException("PVF 条目偏移越界: " + path);

            var content = new byte[paddedLen];
            Buffer.BlockCopy(_archive, absolute, content, 0, paddedLen);

            // 用文件 CRC 解密内容
            Transform(content, entry.Crc);

            // 去掉 padding
            if (content.Length == entry.Length)
                return content;

            var result = new byte[entry.Length];
            Buffer.BlockCopy(content, 0, result, 0, result.Length);
            return result;
        }

        /// <summary>
        /// 搜索包含指定字符串的 PVF 路径
        /// </summary>
        public IEnumerable<string> FindPaths(string contains)
        {
            var needle = (contains ?? string.Empty).Replace('\\', '/').TrimStart('/').ToLowerInvariant();
            var results = new List<string>();
            foreach (var path in _entries.Keys)
                if (path.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                    results.Add(path);
            results.Sort(StringComparer.OrdinalIgnoreCase);
            return results;
        }

        /// <summary>
        /// PVF 解密变换（对应 pydoftools decrypt_bytes）
        /// 
        /// 等价操作:
        ///   for each u32 word:
        ///     word = ROR6(word ^ (crc ^ 0x81A79011))
        ///   (注意是 ROR6 右旋，不是 ROL6 左旋)
        /// </summary>
        private static void Transform(byte[] bytes, uint crc)
        {
            if (bytes.Length < 4) return;

            var xorKey = crc ^ DecryptKey;
            var intCount = bytes.Length / 4;
            for (var i = 0; i < intCount; i++)
            {
                var offset = i * 4;
                var value = LittleEndian.ReadUInt32(bytes, offset);
                // XOR → ROR6（对应 pydoftools: value1 << 26 | value2 >> 6）
                value = RotateRight(value ^ xorKey, 6);
                LittleEndian.WriteUInt32(bytes, offset, value);
            }
        }

        private static uint RotateRight(uint value, int count)
        {
            return (value >> count) | (value << (32 - count));
        }

        private static void Log(string level, string format, params object[] args)
        {
            Console.WriteLine("{0:O} [PvfArchive.{1}] {2}",
                DateTimeOffset.Now, level, string.Format(format, args));
        }

        public void Dispose() { }

        private sealed class Entry
        {
            public readonly uint Number, Offset, Crc;
            public readonly int Length;
            public Entry(uint number, uint offset, int length, uint crc)
            {
                Number = number;
                Offset = offset;
                Length = length;
                Crc = crc;
            }
        }
    }
}
