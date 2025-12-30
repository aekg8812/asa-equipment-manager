import sqlite3

def init_db():
    conn = sqlite3.connect('club_assets.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS equipment (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT,
            status TEXT DEFAULT '在庫あり',
            borrower TEXT,
            note TEXT
        )
    ''')
    # サンプルデータを1つ入れておく
    cursor.execute("INSERT INTO equipment (name, category, status) VALUES ('ワンポールテント', 'テント', '在庫あり')")
    conn.commit()
    conn.close()

if __name__ == '__main__':
    init_db()
    print("データベースが作成されました！")