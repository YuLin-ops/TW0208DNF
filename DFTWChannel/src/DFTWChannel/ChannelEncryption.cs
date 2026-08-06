using System;
using System.Security.Cryptography;

namespace DFTWChannel
{
    /// <summary>
    /// 台服 Channel 加密模块
    /// 对应 df_channel_r 二进制中 ChannelServiceApp::EncyptTool
    /// 
    /// 加密方案（从 binary 逆向分析）：
    /// - 使用 CRijndael (AES-128-ECB)
    /// - 密钥由 createEncKey() 从当前日期时间生成:
    ///   sprintf(EncKey, "%04d%02d%02d%02d%02d%02d", year, mon, day, hour, min, sec)
    ///   → "YYYYMMDDHHMMSS\0\0" (16 bytes, AES-128 key)
    /// - CRijndael::Initialize(key, 32, sm_chain0, 16, 16, 0, 0)
    ///   其中 keylength=16 (AES-128), blockSize=16 (128-bit), mode=0 (ECB)
    /// - 加密: wrapEncrypt → Pad → IMethod::Encrypt
    /// - 解密: IMethod::Decrypt (vtable[1])
    /// </summary>
    internal sealed class ChannelCipher
    {
        /// <summary>验证密钥: "dnf_game"（onCS_CONNECT 验证字符串）</summary>
        private static readonly byte[] VerificationKey = System.Text.Encoding.ASCII.GetBytes("dnf_game");

        /// <summary>当前 16 字节 AES-128 密钥</summary>
        private readonly byte[] _aesKey;

        /// <summary>完整 32 字节 EncKey（前 16 字节为 AES key，后 16 字节为零）</summary>
        private readonly byte[] _encKey;

        public ChannelCipher(byte[] encKey)
        {
            _encKey = new byte[32];
            Buffer.BlockCopy(encKey, 0, _encKey, 0, Math.Min(encKey.Length, 32));

            // AES-128 key = EncKey 前 16 字节
            _aesKey = new byte[16];
            Buffer.BlockCopy(_encKey, 0, _aesKey, 0, 16);
        }

        /// <summary>
        /// 生成加密密钥: yyyyMMddHHmmss
        /// 
        /// 对应 df_channel_r 二进制 createEncKey (0x804de8a) 及 C++ 参考实现:
        ///   sprintf(EncKey,     "%04d%02d%02d", year, mon, day);   → [0..7]
        ///   sprintf(&EncKey[8], "%02d%02d%02d", hour, min, sec);   → [8..13]
        ///   EncKey[14]=0; EncKey[15]=0;                             → 
        /// 
        /// AES-128 密钥 = EncKey 前 16 字节 = "YYYYMMDDHHMMSS\0\0"
        /// </summary>
        public static byte[] CreateEncryptionKey()
        {
            var now = DateTime.Now;
            var keyStr = string.Format("{0:D4}{1:D2}{2:D2}{3:D2}{4:D2}{5:D2}",
                now.Year, now.Month, now.Day, now.Hour, now.Minute, now.Second);

            var key = new byte[32];
            var strBytes = System.Text.Encoding.ASCII.GetBytes(keyStr); // 14 bytes
            Buffer.BlockCopy(strBytes, 0, key, 0, Math.Min(strBytes.Length, 14));
            return key;
        }

        /// <summary>
        /// 刷新 AES 密钥（每次 CS_CONNECT 时调用，确保日期变更后密钥更新）
        /// 对应参考实现 HandleConnect 中的 SetKeyFromString(GetDefaultKey())
        /// </summary>
        public void RefreshKey()
        {
            var newEncKey = CreateEncryptionKey();
            Buffer.BlockCopy(newEncKey, 0, _encKey, 0, 32);
            Buffer.BlockCopy(_encKey, 0, _aesKey, 0, 16);
        }


        /// <summary>
        /// 验证客户端发来的加密数据是否能解密为 "dnf_game"
        /// 对应 binary: strncmp("dnf_game", decryptresult, 8)
        /// </summary>
        public bool VerifyConnection(byte[] encryptedData)
        {
            try
            {
                var decrypted = Decrypt(encryptedData);
                if (decrypted.Length < 8) return false;
                for (var index = 0; index < 8; index++)
                {
                    if (decrypted[index] != VerificationKey[index])
                        return false;
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// AES-128-ECB 加密（无填充，手动补零到 16 字节对齐）
        /// 对应 binary: wrapEncrypt → Pad → IMethod::Encrypt
        /// </summary>
        public byte[] Encrypt(byte[] plaintext)
        {
            if (plaintext == null || plaintext.Length == 0)
                return new byte[0];

            var paddedLength = ((plaintext.Length + 15) / 16) * 16;
            var padded = new byte[paddedLength];
            Buffer.BlockCopy(plaintext, 0, padded, 0, plaintext.Length);

            using (var aes = Aes.Create())
            {
                aes.KeySize = 128;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = _aesKey;
                using (var transform = aes.CreateEncryptor())
                    return transform.TransformFinalBlock(padded, 0, padded.Length);
            }
        }

        /// <summary>
        /// AES-128-ECB 解密（无填充）
        /// 对应 binary: IMethod::Decrypt (CRijndael vtable[1])
        /// </summary>
        public byte[] Decrypt(byte[] ciphertext)
        {
            if (ciphertext == null || ciphertext.Length == 0)
                return new byte[0];

            using (var aes = Aes.Create())
            {
                aes.KeySize = 128;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = _aesKey;
                using (var transform = aes.CreateDecryptor())
                    return transform.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
            }
        }

        /// <summary>
        /// 获取 32 字节 EncKey 副本（前 14 字节为日期时间字符串）
        /// 对应 binary: EncyptTool::getEncKey
        /// </summary>
        public byte[] GetEncryptionKey()
        {
            var copy = new byte[_encKey.Length];
            Buffer.BlockCopy(_encKey, 0, copy, 0, _encKey.Length);
            return copy;
        }
    }
}
