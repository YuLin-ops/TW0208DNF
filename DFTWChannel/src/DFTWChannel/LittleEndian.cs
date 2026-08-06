using System;
using System.IO;
using System.Text;

namespace DFTWChannel
{
    /// <summary>
    /// 小端序读写工具，与 DF60A1 保持一致的位运算实现
    /// </summary>
    internal static class LittleEndian
    {
        public static ushort ReadUInt16(byte[] value, int offset)
        {
            return (ushort)(value[offset] | value[offset + 1] << 8);
        }

        public static short ReadInt16(byte[] value, int offset)
        {
            return unchecked((short)ReadUInt16(value, offset));
        }

        public static uint ReadUInt32(byte[] value, int offset)
        {
            return (uint)(value[offset] | value[offset + 1] << 8 | value[offset + 2] << 16 | value[offset + 3] << 24);
        }

        public static void WriteUInt16(byte[] value, int offset, ushort number)
        {
            value[offset] = (byte)number;
            value[offset + 1] = (byte)(number >> 8);
        }

        public static void WriteUInt32(byte[] value, int offset, uint number)
        {
            value[offset] = (byte)number;
            value[offset + 1] = (byte)(number >> 8);
            value[offset + 2] = (byte)(number >> 16);
            value[offset + 3] = (byte)(number >> 24);
        }
    }

    /// <summary>
    /// 大端序读写工具
    /// 原版 df_game_r 中 TEA/XTEA 使用 Big Endian（IMethod::BytesToWord / WordToBytes）
    /// </summary>
    internal static class BigEndian
    {
        public static uint ReadUInt32(byte[] value, int offset)
        {
            return (uint)(value[offset] << 24 | value[offset + 1] << 16 | value[offset + 2] << 8 | value[offset + 3]);
        }

        public static void WriteUInt32(byte[] value, int offset, uint number)
        {
            value[offset] = (byte)(number >> 24);
            value[offset + 1] = (byte)(number >> 16);
            value[offset + 2] = (byte)(number >> 8);
            value[offset + 3] = (byte)number;
        }
    }

    /// <summary>
    /// CRC32 计算，与 DF60A1 一致
    /// </summary>
    internal static class Crc32
    {
        private static readonly uint[] Table = CreateTable();

        public static uint Compute(byte[] bytes)
        {
            var crc = ~0u;
            for (var index = 0; index < bytes.Length; index++)
                crc = Table[(crc ^ bytes[index]) & 0xff] ^ (crc >> 8);
            return ~crc;
        }

        private static uint[] CreateTable()
        {
            var table = new uint[256];
            for (uint index = 0; index < 256; index++)
            {
                var value = index;
                for (var bit = 0; bit < 8; bit++)
                    value = (value & 1) != 0 ? 0xEDB88320u ^ (value >> 1) : value >> 1;
                table[index] = value;
            }
            return table;
        }
    }
}
