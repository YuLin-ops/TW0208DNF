using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.IO;

namespace DFTWChannel
{
    /// <summary>
    /// SQLite 数据存储
    /// 管理账号、角色和频道会话数据
    /// </summary>
    internal sealed class SqliteStore : IDisposable
    {
        private readonly string _connectionString;
        private readonly object _gate = new object();

        public SqliteStore(string databasePath, string schemaPath)
        {
            var directory = Path.GetDirectoryName(databasePath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
                Directory.CreateDirectory(directory);
            _connectionString = "Data Source=" + databasePath + ";Version=3;Foreign Keys=True;Journal Mode=WAL;";

            using (var connection = Open())
            using (var command = connection.CreateCommand())
            {
                command.CommandText = File.ReadAllText(schemaPath, System.Text.Encoding.UTF8);
                command.ExecuteNonQuery();
            }
        }

        /// <summary>
        /// 确保账号存在，返回 account_id
        /// </summary>
        public int EnsureAccount(string accountName, string password)
        {
            accountName = string.IsNullOrWhiteSpace(accountName) ? "test" : accountName.Trim();
            lock (_gate)
            using (var connection = Open())
            using (var transaction = connection.BeginTransaction())
            {
                using (var insert = connection.CreateCommand())
                {
                    insert.Transaction = transaction;
                    insert.CommandText = "INSERT OR IGNORE INTO accounts(account_name,password) VALUES(@name,@password);";
                    insert.Parameters.AddWithValue("@name", accountName);
                    insert.Parameters.AddWithValue("@password", password ?? string.Empty);
                    insert.ExecuteNonQuery();
                }
                int id;
                using (var select = connection.CreateCommand())
                {
                    select.Transaction = transaction;
                    select.CommandText = "SELECT account_id FROM accounts WHERE account_name=@name;";
                    select.Parameters.AddWithValue("@name", accountName);
                    id = Convert.ToInt32(select.ExecuteScalar());
                }
                using (var update = connection.CreateCommand())
                {
                    update.Transaction = transaction;
                    update.CommandText = "UPDATE accounts SET last_login_at=CURRENT_TIMESTAMP WHERE account_id=@id;";
                    update.Parameters.AddWithValue("@id", id);
                    update.ExecuteNonQuery();
                }
                transaction.Commit();
                return id;
            }
        }

        /// <summary>
        /// 记录频道会话
        /// </summary>
        public void RecordSession(string connectionKey, int scriptVersion)
        {
            lock (_gate)
            using (var connection = Open())
            using (var command = connection.CreateCommand())
            {
                command.CommandText = "INSERT OR REPLACE INTO channel_sessions(connection_key,script_version,last_active_at) VALUES(@key,@version,CURRENT_TIMESTAMP);";
                command.Parameters.AddWithValue("@key", connectionKey);
                command.Parameters.AddWithValue("@version", scriptVersion);
                command.ExecuteNonQuery();
            }
        }

        /// <summary>
        /// 获取角色列表
        /// </summary>
        public List<CharacterRecord> ListCharacters(int accountId)
        {
            var result = new List<CharacterRecord>();
            lock (_gate)
            using (var connection = Open())
            using (var command = connection.CreateCommand())
            {
                command.CommandText = "SELECT character_id,account_id,slot_index,name,job,grow_type,level,town_id,area_id,pos_x,pos_y,direction FROM characters WHERE account_id=@id ORDER BY slot_index;";
                command.Parameters.AddWithValue("@id", accountId);
                using (var reader = command.ExecuteReader())
                    while (reader.Read())
                        result.Add(MapCharacter(reader));
            }
            return result;
        }

        /// <summary>
        /// 创建角色
        /// </summary>
        public CreateCharacterResult CreateCharacter(int accountId, string name, byte job, byte initialLevel = 1, int initialEquipmentId = 0, ushort initialDurability = 35)
        {
            name = (name ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(name) || System.Text.Encoding.GetEncoding(936).GetByteCount(name) > 18)
                return CreateCharacterResult.Fail("角色名必须在 1-18 个 GBK 字节内");

            lock (_gate)
            using (var connection = Open())
            using (var transaction = connection.BeginTransaction())
            {
                int slot;
                using (var slotCommand = connection.CreateCommand())
                {
                    slotCommand.Transaction = transaction;
                    slotCommand.CommandText = "SELECT COALESCE(MAX(slot_index),-1)+1 FROM characters WHERE account_id=@id;";
                    slotCommand.Parameters.AddWithValue("@id", accountId);
                    slot = Convert.ToInt32(slotCommand.ExecuteScalar());
                }
                if (slot >= 16) return CreateCharacterResult.Fail("角色槽已满");

                try
                {
                    long id;
                    using (var insert = connection.CreateCommand())
                    {
                        insert.Transaction = transaction;
                        insert.CommandText = "INSERT INTO characters(account_id,slot_index,name,job,level,town_id,area_id,pos_x,pos_y,direction) VALUES(@account,@slot,@name,@job,@level,1,1,474,336,5); SELECT last_insert_rowid();";
                        insert.Parameters.AddWithValue("@account", accountId);
                        insert.Parameters.AddWithValue("@slot", slot);
                        insert.Parameters.AddWithValue("@name", name);
                        insert.Parameters.AddWithValue("@job", job);
                        insert.Parameters.AddWithValue("@level", initialLevel);
                        id = (long)insert.ExecuteScalar();
                    }

                    if (initialEquipmentId > 0)
                    {
                        using (var itemInsert = connection.CreateCommand())
                        {
                            itemInsert.Transaction = transaction;
                            itemInsert.CommandText = "INSERT INTO character_items(character_id,list_type,slot_index,item_id,value,durability) VALUES(@cid,3,9,@item,@seed,@dur);";
                            itemInsert.Parameters.AddWithValue("@cid", id);
                            itemInsert.Parameters.AddWithValue("@item", initialEquipmentId);
                            itemInsert.Parameters.AddWithValue("@seed", (long)CreateEquipmentSeed((int)id, (ushort)initialEquipmentId, 9));
                            itemInsert.Parameters.AddWithValue("@dur", (int)initialDurability);
                            itemInsert.ExecuteNonQuery();
                        }
                    }

                    transaction.Commit();
                    return new CreateCharacterResult
                    {
                        Success = true,
                        Character = new CharacterRecord
                        {
                            Id = (int)id,
                            AccountId = accountId,
                            Slot = (byte)slot,
                            Name = name,
                            Job = job,
                            Level = initialLevel,
                            TownId = 1,
                            AreaId = 1,
                            X = 474,
                            Y = 336,
                            Direction = 5
                        }
                    };
                }
                catch (SQLiteException exception)
                {
                    transaction.Rollback();
                    return CreateCharacterResult.Fail(exception.ResultCode == SQLiteErrorCode.Constraint ? "角色名已存在" : exception.Message);
                }
            }
        }

        /// <summary>
        /// 删除角色
        /// </summary>
        public bool DeleteCharacter(int accountId, byte slot)
        {
            lock (_gate)
            using (var connection = Open())
            using (var transaction = connection.BeginTransaction())
            {
                try
                {
                    using (var deleteCmd = connection.CreateCommand())
                    {
                        deleteCmd.Transaction = transaction;
                        deleteCmd.CommandText = "DELETE FROM character_items WHERE character_id IN (SELECT id FROM characters WHERE account_id=@account AND slot_index=@slot);";
                        deleteCmd.Parameters.AddWithValue("@account", accountId);
                        deleteCmd.Parameters.AddWithValue("@slot", (int)slot);
                        deleteCmd.ExecuteNonQuery();
                    }

                    using (var deleteCmd = connection.CreateCommand())
                    {
                        deleteCmd.Transaction = transaction;
                        deleteCmd.CommandText = "DELETE FROM characters WHERE account_id=@account AND slot_index=@slot;";
                        deleteCmd.Parameters.AddWithValue("@account", accountId);
                        deleteCmd.Parameters.AddWithValue("@slot", (int)slot);
                        var affected = deleteCmd.ExecuteNonQuery();
                        if (affected == 0)
                        {
                            transaction.Rollback();
                            return false;
                        }
                    }

                    // 重排后续 slot
                    using (var shiftCmd = connection.CreateCommand())
                    {
                        shiftCmd.Transaction = transaction;
                        shiftCmd.CommandText = "UPDATE characters SET slot_index=slot_index-1 WHERE account_id=@account AND slot_index>@slot;";
                        shiftCmd.Parameters.AddWithValue("@account", accountId);
                        shiftCmd.Parameters.AddWithValue("@slot", (int)slot);
                        shiftCmd.ExecuteNonQuery();
                    }

                    transaction.Commit();
                    return true;
                }
                catch
                {
                    transaction.Rollback();
                    return false;
                }
            }
        }

        private static uint CreateEquipmentSeed(int characterId, ushort itemId, ushort slot)
        {
            unchecked
            {
                var value = 2166136261u;
                value = (value ^ (uint)characterId) * 16777619u;
                value = (value ^ itemId) * 16777619u;
                value = (value ^ slot) * 16777619u;
                return value == 0 ? 1u : value;
            }
        }

        private static CharacterRecord MapCharacter(SQLiteDataReader reader)
        {
            return new CharacterRecord
            {
                Id = reader.GetInt32(0),
                AccountId = reader.GetInt32(1),
                Slot = (byte)reader.GetInt32(2),
                Name = reader.GetString(3),
                Job = (byte)reader.GetInt32(4),
                GrowType = (byte)reader.GetInt32(5),
                Level = (byte)reader.GetInt32(6),
                TownId = (byte)reader.GetInt32(7),
                AreaId = (byte)reader.GetInt32(8),
                X = (short)reader.GetInt32(9),
                Y = (short)reader.GetInt32(10),
                Direction = (byte)reader.GetInt32(11)
            };
        }

        private SQLiteConnection Open()
        {
            var connection = new SQLiteConnection(_connectionString);
            connection.Open();
            return connection;
        }

        public void Dispose() { }
    }

    internal sealed class CharacterRecord
    {
        public int Id;
        public int AccountId;
        public byte Slot;
        public string Name;
        public byte Job;
        public byte GrowType;
        public byte Level;
        public byte TownId;
        public byte AreaId;
        public short X;
        public short Y;
        public byte Direction;
    }

    internal sealed class CreateCharacterResult
    {
        public bool Success;
        public string Error;
        public CharacterRecord Character;

        public static CreateCharacterResult Fail(string error)
        {
            return new CreateCharacterResult { Success = false, Error = error };
        }
    }
}
