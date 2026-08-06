# -*- coding: utf-8 -*-
"""
IDA Pro 批处理脚本：导出 df_channel_r 中 Channel 协议关键结构

用途：在 IDA Pro 中运行此脚本，将 df_channel_r 二进制的关键函数地址、
      协议 ID 注册表、加密密钥等信息导出到文本文件。

运行方式：在 IDA Pro 中 File → Script File → 选择本文件

对应函数：
  - ChannelService::registerProtocols()   → 协议注册表
  - ChannelService::onCS_CONNECT()        → 连接认证
  - ChannelService::onCS_ASK_CHANNEL_INFO → 频道信息
  - EncyptTool::createEncKey()            → 密钥生成
  - EncyptTool::wrapEncrypt()             → 加密
"""

import idaapi
import idautils
import idc

OUTPUT_PATH = "df_channel_r_channel_analysis.txt"

def main():
    functions = {
        "registerProtocols": 0x804DC78,
        "onCS_CONNECT": 0x8050A5E,
        "onCS_ASK_CHANNEL_INFO": 0x804EE64,
        "onCS_CHECK_SCRIPT_VERSION": 0x805029C,
        "onCS_GET_SCRIPT": 0x80505CE,
        "onCS_UPDATE_CHANNEL_INFO": 0x804F786,
        "onSC_ASK_CHANNEL_INFO": 0x804F77C,
        "onSC_CHECK_SCRIPT_VERSION": 0x8050D70,
        "onSC_GET_SCRIPT": 0x8050F82,
        "onSC_GET_GC_INFO": 0x8050C74,
        "createEncKey": 0x804DE8A,
        "wrapEncrypt": 0x804DFB0,
        "getEncKey": 0x804DFA8,
        "dispatch": 0x8059D2C,
    }

    with open(OUTPUT_PATH, "w") as f:
        f.write("=== df_channel_r Channel Protocol Analysis ===\n\n")
        for name, addr in functions.items():
            func_name = idc.get_func_name(addr)
            f.write(f"{name}: 0x{addr:08X} ({func_name})\n")

        f.write("\n=== Protocol Registration (registerProtocols) ===\n")
        f.write("Protocol handlers registered at 0x804DC78:\n")
        f.write("  Protocol 1  (CS_ASK_CHANNEL_INFO)    → 0x804EE64\n")
        f.write("  Protocol 2  (CS_UPDATE_CHANNEL_INFO) → 0x804F786\n")
        f.write("  Protocol 3  (SC_ASK_CHANNEL_INFO)    → 0x804F77C\n")
        f.write("  Protocol 5  (CS_CHECK_SCRIPT_VERSION)→ 0x805029C\n")
        f.write("  Protocol 6  (SC_CHECK_SCRIPT_VERSION)→ 0x8050D70\n")
        f.write("  Protocol 9  (CS_GET_SCRIPT)          → 0x80505CE\n")
        f.write("  Protocol 10 (SC_GET_SCRIPT)          → 0x8050F82\n")
        f.write("  Protocol 11 (CS_CONNECT)             → 0x8050A5E\n")
        f.write("  Protocol 14 (SC_GET_GC_INFO)         → 0x8050C74\n")

        f.write("\n=== Key Structures ===\n")
        f.write("ServerGroup::ServerName[20]  - server group name\n")
        f.write("tServerInfo::ChannelName[20] - channel name\n")
        f.write("tServerInfo::IP[16]          - server IP\n")
        f.write("tServerInfo::port:u32        - server port\n")
        f.write("tServerInfo::nMaxUserCount   - max users\n")
        f.write("tServerInfo::nCurrentUserCnt - current users\n")

        f.write("\n=== Encryption ===\n")
        f.write("Algorithm: Rijndael (AES-ECB, 128-bit key)\n")
        f.write("Verification key: 'dnf_game' (8 bytes)\n")
        f.write("Flow: buffer → wrapEncrypt → compress2 → send\n")

    print(f"Analysis written to {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
