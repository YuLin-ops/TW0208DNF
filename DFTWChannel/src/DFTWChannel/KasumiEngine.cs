using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Engines
{
    /// <summary>
    /// KASUMI 分组密码（libtomcrypt 实现，匹配原版 df_game_r 中 CNCryptoKasumi）
    /// 64-bit 块，128-bit 密钥，无 Feistel 交换的 XOR 累加式加解密
    /// 用于 DNF cryptoType=6（CNCryptoKasumi）
    /// </summary>
    public class KasumiEngine : IBlockCipher
    {
        private bool _forEncryption;
        private bool _initialised;
        // 子密钥，1-based 轮索引（匹配二进制 0-based 的 key[a2+offset] 布局）
        private readonly ushort[] _kli1 = new ushort[9];
        private readonly ushort[] _kli2 = new ushort[9];
        private readonly ushort[] _koi1 = new ushort[9];
        private readonly ushort[] _koi2 = new ushort[9];
        private readonly ushort[] _koi3 = new ushort[9];
        private readonly ushort[] _kii1 = new ushort[9];
        private readonly ushort[] _kii2 = new ushort[9];
        private readonly ushort[] _kii3 = new ushort[9];

        // S7: 7-bit → 7-bit 置换（libtomcrypt 标准表）
        private static readonly byte[] S7 = new byte[128]
        {
            54, 50, 62, 56, 22, 34, 94, 96, 38,  6, 63, 93,  2, 18,123, 33,
            55,113, 39,114, 21, 67, 65, 12, 47, 73, 46, 27, 25,111,124, 81,
            53,  9,121, 79, 52, 60, 58, 48,101,127, 40,120,104, 70, 71, 43,
            20,122, 72, 61, 23,109, 13,100, 77,  1, 16,  7, 82, 10,105, 98,
            117,116, 76, 11, 89,106,  0,125,118, 99, 86, 69, 30, 57,126, 87,
            112, 51, 17,  5, 95, 14, 90, 84, 91,  8, 35,103, 32, 97, 28, 66,
            102, 31, 26, 45, 75,  4, 85, 92, 37, 74, 80, 49, 68, 29,115, 44,
            64,107,108, 24, 83, 36, 78, 41, 88, 15, 19, 59,  3,110, 42,119
        };

        // S9: 9-bit → 9-bit 置换（来自二进制 0x8b1a640，512 项 DWORD 表）
        private static readonly ushort[] S9 = new ushort[512]
        {
            167, 239, 161, 379, 391, 334,   9, 338,  38, 226,  48, 358, 452,
            385,  90, 397, 183, 253, 147, 331, 415, 340,  51, 362, 306, 500,
            262,  82, 216, 159, 356, 177, 175, 241, 489,  37, 206,  17,   0,
            333,  44, 254, 378,  58, 143, 220,  81, 400,  95,   3, 315, 245,
             54, 235, 218, 405, 472, 264, 172, 494, 371, 290, 399,  76, 165,
            197, 395, 121, 257, 480, 423, 212, 240,  28, 462, 176, 406, 507,
            288, 223, 501, 407, 249, 265,  89, 186, 221, 428, 164,  74, 440,
            196, 458, 421, 350, 163, 232, 158, 134, 354,  13, 250, 491, 142,
            191,  69, 193, 425, 152, 227, 366, 135, 344, 300, 276, 242, 437,
            320, 113, 278,  11, 243,  87, 317,  36,  93, 496,  27, 487, 446,
            482,  41,  68, 156, 457, 131, 326, 403, 339,  20,  39, 115, 442,
            124, 475, 384, 508,  53, 112, 170, 479, 151, 126, 169,  73, 268,
            279, 321, 168, 364, 363, 292,  46, 499, 393, 327, 324,  24, 456,
            267, 157, 460, 488, 426, 309, 229, 439, 506, 208, 271, 349, 401,
            434, 236,  16, 209, 359,  52,  56, 120, 199, 277, 465, 416, 252,
            287, 246,   6,  83, 305, 420, 345, 153, 502,  65,  61, 244, 282,
            173, 222, 418,  67, 386, 368, 261, 101, 476, 291, 195, 430,  49,
             79, 166, 330, 280, 383, 373, 128, 382, 408, 155, 495, 367, 388,
            274, 107, 459, 417,  62, 454, 132, 225, 203, 316, 234,  14, 301,
             91, 503, 286, 424, 211, 347, 307, 140, 374,  35, 103, 125, 427,
             19, 214, 453, 146, 498, 314, 444, 230, 256, 329, 198, 285,  50,
            116,  78, 410,  10, 205, 510, 171, 231,  45, 139, 467,  29,  86,
            505,  32,  72,  26, 342, 150, 313, 490, 431, 238, 411, 325, 149,
            473,  40, 119, 174, 355, 185, 233, 389,  71, 448, 273, 372,  55,
            110, 178, 322,  12, 469, 392, 369, 190,   1, 109, 375, 137, 181,
             88,  75, 308, 260, 484,  98, 272, 370, 275, 412, 111, 336, 318,
              4, 504, 492, 259, 304,  77, 337, 435,  21, 357, 303, 332, 483,
             18,  47,  85,  25, 497, 474, 289, 100, 269, 296, 478, 270, 106,
             31, 104, 433,  84, 414, 486, 394,  96,  99, 154, 511, 148, 413,
            361, 409, 255, 162, 215, 302, 201, 266, 351, 343, 144, 441, 365,
            108, 298, 251,  34, 182, 509, 138, 210, 335, 133, 311, 352, 328,
            141, 396, 346, 123, 319, 450, 281, 429, 228, 443, 481,  92, 404,
            485, 422, 248, 297,  23, 213, 130, 466,  22, 217, 283,  70, 294,
            360, 419, 127, 312, 377,   7, 468, 194,   2, 117, 295, 463, 258,
            224, 447, 247, 187,  80, 398, 284, 353, 105, 390, 299, 471, 470,
            184,  57, 200, 348,  63, 204, 188,  33, 451,  97,  30, 310, 219,
             94, 160, 129, 493,  64, 179, 263, 102, 189, 207, 114, 402, 438,
            477, 387, 122, 192,  42, 381,   5, 145, 118, 180, 449, 293, 323,
            136, 380,  43,  66,  60, 455, 341, 445, 202, 432,   8, 237,  15,
            376, 436, 464,  59, 461
        };

        public string AlgorithmName => "KASUMI";

        public void Init(bool forEncryption, ICipherParameters parameters)
        {
            _forEncryption = forEncryption;
            var keyParam = parameters as KeyParameter;
            if (keyParam == null)
                throw new ArgumentException("KASUMI requires a KeyParameter.");
            var key = keyParam.GetKey();
            if (key.Length != 16)
                throw new ArgumentException("KASUMI requires a 128-bit (16 byte) key.");
            SetKey(key);
            _initialised = true;
        }

        public int GetBlockSize() => 8;

        /// <summary>
        /// 加解密一个 64-bit 块，匹配原版 kasumi_ecb_encrypt/kasumi_ecb_decrypt
        /// 无传统 Feistel 交换，每轮迭代同时处理两个回合（XOR 累加 L/R）
        /// </summary>
        public int ProcessBlock(byte[] input, int inOff, byte[] output, int outOff)
        {
            if (!_initialised)
                throw new InvalidOperationException("KASUMI engine not initialised.");

            // 读入 64-bit 块（Big Endian → BSWAP 匹配 _byteswap_ulong）
            uint L = (uint)((input[inOff] << 24) | (input[inOff + 1] << 16) |
                            (input[inOff + 2] << 8) | input[inOff + 3]);
            uint R = (uint)((input[inOff + 4] << 24) | (input[inOff + 5] << 16) |
                            (input[inOff + 6] << 8) | input[inOff + 7]);

            if (_forEncryption)
            {
                // 加密: v10 = 0,2,4,6（偶数轮 FL→FO；奇数轮 FO→FL）
                var v10 = 0;
                while (v10 <= 7)
                {
                    var v8 = FlFunc(L, v10);            // FL on L at even round
                    var v11 = v10 + 1;
                    R ^= FoFunc(v8, v10);               // R ^= FO(FL(L, even), even)

                    var v9 = FoFunc(R, v11);            // FO on R at odd round
                    v10 = v11 + 1;
                    L ^= FlFunc(v9, v11);               // L ^= FL(FO(R, odd), odd)
                }
            }
            else
            {
                // 解密: 与加密相同操作模式（偶数轮 FL→FO，奇数轮 FO→FL），轮数递降
                // 匹配 libtomcrypt: 先 FL(L,even)→FO→R，再 FO(R,odd)→FL→L
                var v10 = 7;
                while (v10 >= 0)
                {
                    var evenRound = v10 - 1;            // 6, 4, 2, 0
                    var oddRound = v10;                 // 7, 5, 3, 1

                    var v8 = FlFunc(L, evenRound);      // FL on L at even round
                    R ^= FoFunc(v8, evenRound);         // R ^= FO(FL(L, even), even)

                    var v9 = FoFunc(R, oddRound);       // FO on R at odd round
                    v10 = evenRound - 1;                // 下一轮迭代
                    L ^= FlFunc(v9, oddRound);          // L ^= FL(FO(R, odd), odd)
                }
            }

            // 写出 64-bit 块（Big Endian，匹配 HIBYTE/BYTE2/BYTE1/byte）
            output[outOff] = (byte)(L >> 24);
            output[outOff + 1] = (byte)(L >> 16);
            output[outOff + 2] = (byte)(L >> 8);
            output[outOff + 3] = (byte)L;
            output[outOff + 4] = (byte)(R >> 24);
            output[outOff + 5] = (byte)(R >> 16);
            output[outOff + 6] = (byte)(R >> 8);
            output[outOff + 7] = (byte)R;

            return 8;
        }

        /// <summary>
        /// FL 线性混合函数（匹配二进制 0x80b1680）
        /// key[round] = KLi1, key[round+8] = KLi2
        /// </summary>
        private uint FlFunc(uint x, int round)
        {
            var round1 = round + 1; // 二进制 0-based → C# 1-based
            var l = (ushort)(x >> 16);
            var r = (ushort)(x & 0xFFFF);

            var tmp = (ushort)(l & _kli1[round1]);
            r ^= Rotl16(tmp, 1);
            tmp = (ushort)(r | _kli2[round1]);
            l ^= Rotl16(tmp, 1);

            return ((uint)l << 16) | r;
        }

        /// <summary>
        /// FO 3轮 FI 函数（匹配二进制 0x80b15c2）
        /// key[round+16]=KO1, key[round+24]=KO2, key[round+32]=KO3
        /// key[round+40]=KI1, key[round+48]=KI2, key[round+56]=KI3
        /// </summary>
        private uint FoFunc(uint x, int round)
        {
            var round1 = round + 1;
            var t0 = (ushort)(x >> 16);
            var t1 = (ushort)(x & 0xFFFF);

            t0 ^= _koi1[round1];
            t0 = FiFunc(t0, _kii1[round1]);
            t0 ^= t1;

            t1 ^= _koi2[round1];
            t1 = FiFunc(t1, _kii2[round1]);
            t1 ^= t0;

            t0 ^= _koi3[round1];
            t0 = FiFunc(t0, _kii3[round1]);
            t0 ^= t1;

            return ((uint)t1 << 16) | t0;
        }

        /// <summary>
        /// FI 非线性置换（匹配二进制 0x80b153c）
        /// 二进制 FI(unsigned short I, unsigned int KI):
        ///   v3 = (I & 0x7F) ^ S9[I >> 7];
        ///   v5 = (KI >> 9) ^ (v3 & 0x7F) ^ S7[I & 0x7F];
        ///   v4 = v5 ^ S9[(KI & 0x1FF) ^ v3];
        ///   return v4 + (((v4 & 0x7F) ^ S7[v5]) << 9);
        /// </summary>
        private static ushort FiFunc(ushort input, ushort subkey)
        {
            var I_seven = input & 0x7F;
            var I_nine = input >> 7;

            // v3 = seven ^ S9[nine]
            var v3 = I_seven ^ S9[I_nine];

            // v5 = KI_nine ^ (v3_lo7) ^ S7[I_seven]
            var KIn = (uint)(subkey >> 9);          // KI[15:9] → 7 bits
            var v5 = (uint)(KIn ^ (v3 & 0x7F) ^ S7[I_seven]);

            // v4 = v5 ^ S9[KI_low9 ^ v3]
            var KIl = (uint)(subkey & 0x1FF);        // KI[8:0] → 9 bits
            var v4 = (uint)(v5 ^ S9[(int)(KIl ^ (uint)v3)]);

            // return v4 | (((v4 & 0x7F) ^ S7[v5]) << 9)
            var high = (uint)(((v4 & 0x7F) ^ S7[(int)v5]) << 9);
            return (ushort)(v4 | high);
        }

        private static ushort Rotl16(ushort value, int bits)
        {
            bits &= 15;
            return (ushort)((value << bits) | (value >> (16 - bits)));
        }

        /// <summary>
        /// 从 128-bit 密钥派生子密钥（匹配原版 kasumi_setup @ 0x80b1a27）
        /// C 常数表用于生成 K' = K XOR C
        /// </summary>
        private void SetKey(byte[] keyBytes)
        {
            // C 常量表（16-bit XOR 值，来自二进制 @ 0x8b1a620）
            ushort[] C = { 0x0123, 0x4567, 0x89AB, 0xCDEF, 0xFEDC, 0xBA98, 0x7654, 0x3210 };

            // K: 16-bit 字拆解（Big Endian，匹配 key[2*i]<<8 | key[2*i+1]）
            var K = new ushort[8];
            for (var i = 0; i < 8; i++)
                K[i] = (ushort)((keyBytes[i * 2] << 8) | keyBytes[i * 2 + 1]);

            // K' = K XOR C（用于 KLi2, KIi1, KIi2, KIi3）
            var Kx = new ushort[8];
            for (var i = 0; i < 8; i++)
                Kx[i] = (ushort)(K[i] ^ C[i]);

            // 轮调度（i=0..7，存为 1-based round）
            for (var i = 0; i < 8; i++)
            {
                var round = i + 1;

                // KLi1 = ROL(K[i], 1)
                _kli1[round] = Rotl16(K[i], 1);
                // KLi2 = K'[(i+2)%8]
                _kli2[round] = Kx[(i + 2) & 7];

                // KOi1 = ROL(K[(i+1)%8], 5)
                _koi1[round] = Rotl16(K[(i + 1) & 7], 5);
                // KOi2 = ROL(K[(i+5)%8], 8)
                _koi2[round] = Rotl16(K[(i + 5) & 7], 8);
                // KOi3 = ROL(K[(i+6)%8], 13)
                _koi3[round] = Rotl16(K[(i + 6) & 7], 13);

                // KIi1 = K'[(i+4)%8]
                _kii1[round] = Kx[(i + 4) & 7];
                // KIi2 = K'[(i+3)%8]
                _kii2[round] = Kx[(i + 3) & 7];
                // KIi3 = K'[(i+7)%8]
                _kii3[round] = Kx[(i + 7) & 7];
            }
        }
    }
}
