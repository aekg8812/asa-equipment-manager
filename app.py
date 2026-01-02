import os
from flask import Flask, render_template, request, redirect, url_for, jsonify, flash, abort
import psycopg2
from psycopg2.extras import RealDictCursor
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import datetime
from functools import wraps

# ★Cloudinaryのインポート
import cloudinary
import cloudinary.uploader
import cloudinary.api

app = Flask(__name__)
app.secret_key = 'secret_key_asa_project'

# ==========================================
# ★設定：管理者リスト
# ここに管理者にしたいユーザー名をカンマ区切りで列挙してください
# ==========================================
ADMIN_USERNAMES = ["井手彩翔", "dkawa"] 

# --- Cloudinary設定 ---
cloudinary.config(
    cloud_name = os.environ.get('CLOUDINARY_CLOUD_NAME'),
    api_key = os.environ.get('CLOUDINARY_API_KEY'),
    api_secret = os.environ.get('CLOUDINARY_API_SECRET'),
    secure = True
)

# --- Flask-Login ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin):
    def __init__(self, id, username, password_hash, is_admin=False):
        self.id = id
        self.username = username
        self.password_hash = password_hash
        self.is_admin = is_admin

@login_manager.user_loader
def load_user(user_id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT * FROM users WHERE id = %s', (user_id,))
    user = cur.fetchone()
    cur.close()
    conn.close()
    if user:
        is_admin = user.get('is_admin', False)
        return User(user['id'], user['username'], user['password_hash'], is_admin)
    return None

# --- 管理者権限チェック用デコレータ ---
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            flash("この操作を行う権限（管理者権限）がありません。", "danger")
            return redirect('/')
        return f(*args, **kwargs)
    return decorated_function

# --- DB設定 (PostgreSQL対応) ---
def get_db_connection():
    database_url = os.environ.get('DATABASE_URL')
    if database_url:
        conn = psycopg2.connect(database_url, cursor_factory=RealDictCursor)
    else:
        # Cloudinary導入後はRender環境変数が必須になるためエラーを出す
        # ローカルで動かす場合も環境変数を設定してください
        print("警告: DATABASE_URLが設定されていません")
        return None
    return conn

def init_db():
    conn = get_db_connection()
    if conn is None: return
    cur = conn.cursor()
    
    # 1. 備品
    cur.execute('''
        CREATE TABLE IF NOT EXISTS equipment (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT,
            status TEXT DEFAULT '在庫あり',
            borrower TEXT,
            image_filename TEXT 
        )
    ''')
    # 2. カテゴリ
    cur.execute('''
        CREATE TABLE IF NOT EXISTS categories (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            display_order INTEGER DEFAULT 0
        )
    ''')
    # 3. ユーザー
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
    ''')
    # 4. 履歴
    cur.execute('''
        CREATE TABLE IF NOT EXISTS history (
            id SERIAL PRIMARY KEY,
            user_id INTEGER,
            equipment_id INTEGER,
            equipment_name TEXT,
            borrow_date TEXT,
            return_date TEXT
        )
    ''')

    # マイグレーション: is_adminカラムの追加
    try:
        cur.execute("ALTER TABLE users ADD COLUMN is_admin BOOLEAN DEFAULT FALSE;")
    except psycopg2.errors.DuplicateColumn:
        conn.rollback() 
    except Exception as e:
        conn.rollback()
        print(f"カラム追加スキップ: {e}")

    # 管理者権限の一括付与
    if ADMIN_USERNAMES:
        for name in ADMIN_USERNAMES:
            cur.execute("UPDATE users SET is_admin = TRUE WHERE username = %s", (name,))
        conn.commit()
    
    # カテゴリ初期データ
    cur.execute('SELECT count(*) FROM categories')
    if cur.fetchone()['count'] == 0:
        default_categories = ['テント・タープ', '寝具', '調理器具', '照明', 'その他']
        for i, name in enumerate(default_categories):
            cur.execute('INSERT INTO categories (name, display_order) VALUES (%s, %s)', (name, i))

    conn.commit()
    cur.close()
    conn.close()

# --- ルート ---

@app.route('/')
def index():
    conn = get_db_connection()
    cur = conn.cursor()
    search_query = request.args.get('q')
    category_filter = request.args.get('category')
    
    if search_query:
        cur.execute('SELECT * FROM equipment WHERE name LIKE %s ORDER BY id', ('%' + search_query + '%',))
    elif category_filter:
        cur.execute('SELECT * FROM equipment WHERE category = %s ORDER BY id', (category_filter,))
    else:
        cur.execute('SELECT * FROM equipment ORDER BY id')
    items = cur.fetchall()

    cur.execute('SELECT * FROM categories ORDER BY display_order')
    categories = cur.fetchall()
    
    cur.close()
    conn.close()
    return render_template('index.html', items=items, categories=categories, q=search_query, current_category=category_filter)

# --- 認証系 ---

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        if password != confirm_password:
            flash('パスワード（確認用）が一致しません。', 'danger')
            return render_template('register.html')
        
        conn = get_db_connection()
        cur = conn.cursor()
        try:
            hashed_password = generate_password_hash(password)
            cur.execute('INSERT INTO users (username, password_hash, is_admin) VALUES (%s, %s, %s)', (username, hashed_password, False))
            conn.commit()
            flash('登録完了！ログインしてください。', 'success')
            return redirect('/login')
        except psycopg2.IntegrityError:
            conn.rollback()
            flash('そのユーザー名は既に使用されています。', 'danger')
        finally:
            cur.close()
            conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('SELECT * FROM users WHERE username = %s', (username,))
        user_data = cur.fetchone()
        cur.close()
        conn.close()
        
        if user_data and check_password_hash(user_data['password_hash'], password):
            is_admin = user_data.get('is_admin', False)
            user = User(user_data['id'], user_data['username'], user_data['password_hash'], is_admin)
            login_user(user)
            flash('ログインしました！', 'success')
            return redirect('/')
        else:
            flash('ユーザー名またはパスワードが違います', 'danger')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('ログアウトしました。', 'info')
    return redirect('/login')

@app.route('/reset_password', methods=['GET', 'POST'])
def reset_password():
    if request.method == 'POST' and 'check_user' in request.form:
        username = request.form['username']
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('SELECT * FROM users WHERE username = %s', (username,))
        user = cur.fetchone()
        cur.close()
        conn.close()
        if user:
            return render_template('reset_password.html', step='new_pass', user_id=user['id'], username=username)
        else:
            flash('そのユーザー名は登録されていません。', 'danger')
            return redirect('/reset_password')
            
    if request.method == 'POST' and 'reset_pass' in request.form:
        user_id = request.form['user_id']
        new_password = request.form['new_password']
        confirm_password = request.form['confirm_password']
        if new_password != confirm_password:
            flash('新しいパスワードが一致しません。', 'danger')
            return redirect('/reset_password')
        conn = get_db_connection()
        cur = conn.cursor()
        new_hash = generate_password_hash(new_password)
        cur.execute('UPDATE users SET password_hash = %s WHERE id = %s', (new_hash, user_id))
        conn.commit()
        cur.close()
        conn.close()
        flash('パスワードを再設定しました。ログインしてください。', 'success')
        return redirect('/login')
    return render_template('reset_password.html', step='input_user')

# --- 備品・カテゴリ管理 ---

@app.route('/mypage')
@login_required
def mypage():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT * FROM equipment WHERE borrower = %s', (current_user.username,))
    current_items = cur.fetchall()
    cur.execute('SELECT * FROM history WHERE user_id = %s ORDER BY id DESC', (current_user.id,))
    history_items = cur.fetchall()
    cur.close()
    conn.close()
    return render_template('mypage.html', current_items=current_items, history_items=history_items)

@app.route('/all_status')
@login_required
def all_status():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT * FROM users ORDER BY id')
    users = cur.fetchall()
    cur.execute('''
        SELECT h.*, u.username 
        FROM history h 
        LEFT JOIN users u ON h.user_id = u.id 
        ORDER BY h.id DESC
    ''')
    all_history = cur.fetchall()
    cur.close()
    conn.close()
    return render_template('all_status.html', users=users, all_history=all_history)

# ★管理者のみ: Cloudinary対応版
@app.route('/add', methods=['POST'])
@login_required
@admin_required
def add_item():
    try:
        id_val = request.form['id']
        name = request.form['name']
        category = request.form['category']
        
        # Cloudinaryへ画像アップロード
        image_url = None
        if 'image' in request.files:
            file = request.files['image']
            if file and file.filename != '':
                # ファイルをCloudinaryに送信
                upload_result = cloudinary.uploader.upload(file)
                # 戻り値からURLを取得
                image_url = upload_result['secure_url']
        
        conn = get_db_connection()
        cur = conn.cursor()
        # DBにはファイル名ではなく、URL全体を保存する
        cur.execute('INSERT INTO equipment (id, name, category, status, borrower, image_filename) VALUES (%s, %s, %s, %s, %s, %s)',
                     (id_val, name, category, '在庫あり', '', image_url))
        conn.commit()
        cur.close()
        conn.close()
        flash(f'備品「{name}」を追加しました。', 'success')
        return redirect('/')
    except psycopg2.IntegrityError:
        flash(f"エラー：ID {id_val} は既に存在するため登録できません。", 'danger')
        return redirect('/')
    except Exception as e:
        flash(f"アップロードエラー: {e}", 'danger')
        return redirect('/')

# ★管理者のみ: Cloudinary対応版
@app.route('/edit/<int:id>', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_item(id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT * FROM equipment WHERE id = %s', (id,))
    item = cur.fetchone()
    cur.execute('SELECT * FROM categories ORDER BY display_order')
    categories = cur.fetchall()

    if request.method == 'POST':
        try:
            new_id = request.form['id']
            name = request.form['name']
            category = request.form['category']
            
            # 画像URLは既存のものをデフォルトにする
            new_image_url = item['image_filename']
            
            if 'image' in request.files:
                file = request.files['image']
                if file and file.filename != '':
                    # 新しい画像があればCloudinaryへ
                    upload_result = cloudinary.uploader.upload(file)
                    new_image_url = upload_result['secure_url']

            cur.execute('UPDATE equipment SET id = %s, name = %s, category = %s, image_filename = %s WHERE id = %s', 
                         (new_id, name, category, new_image_url, id))
            conn.commit()
            cur.close()
            conn.close()
            flash('備品情報を更新しました。', 'success')
            return redirect('/')
        except psycopg2.IntegrityError:
            conn.rollback()
            cur.close()
            conn.close()
            return render_template('edit.html', item=item, categories=categories, error=f"エラー：ID重複")
        except Exception as e:
            conn.rollback()
            cur.close()
            conn.close()
            return render_template('edit.html', item=item, categories=categories, error=f"エラー: {e}")
    
    cur.close()
    conn.close()
    return render_template('edit.html', item=item, categories=categories)

@app.route('/borrow/<int:id>', methods=['POST'])
@login_required
def borrow_item(id):
    borrower_name = current_user.username
    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    conn = get_db_connection()
    cur = conn.cursor()
    
    cur.execute('SELECT status FROM equipment WHERE id = %s', (id,))
    status = cur.fetchone()['status']
    if status == '貸出中':
        cur.close()
        conn.close()
        flash('タッチの差で貸出中になりました。', 'warning')
        return redirect('/')

    cur.execute('UPDATE equipment SET status = %s, borrower = %s WHERE id = %s', ('貸出中', borrower_name, id))
    cur.execute('SELECT name FROM equipment WHERE id = %s', (id,))
    item_name = cur.fetchone()['name']
    cur.execute('INSERT INTO history (user_id, equipment_id, equipment_name, borrow_date, return_date) VALUES (%s, %s, %s, %s, %s)', 
                 (current_user.id, id, item_name, now, None))
    conn.commit()
    cur.close()
    conn.close()
    flash(f'{borrower_name} さんとして借りました！', 'success')
    return redirect('/')

@app.route('/return/<int:id>', methods=['POST'])
@login_required
def return_item(id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT * FROM equipment WHERE id = %s', (id,))
    item = cur.fetchone()
    
    if item['borrower'] != current_user.username:
        cur.close()
        conn.close()
        flash('エラー：他人が借りている備品を返却することはできません。', 'danger')
        return redirect('/')

    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    cur.execute('UPDATE equipment SET status = %s, borrower = %s WHERE id = %s', ('在庫あり', '', id))
    cur.execute('UPDATE history SET return_date = %s WHERE user_id = %s AND equipment_id = %s AND return_date IS NULL', (now, current_user.id, id))
    conn.commit()
    cur.close()
    conn.close()
    flash('返却しました！', 'success')
    return redirect('/')

@app.route('/delete/<int:id>')
@login_required
@admin_required
def delete_item(id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('DELETE FROM equipment WHERE id = %s', (id,))
    conn.commit()
    cur.close()
    conn.close()
    flash('備品を削除しました。', 'warning')
    return redirect('/')

@app.route('/categories')
@login_required
def manage_categories():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT * FROM categories ORDER BY display_order')
    categories = cur.fetchall()
    cur.close()
    conn.close()
    return render_template('categories.html', categories=categories)

@app.route('/categories/add', methods=['POST'])
@login_required
@admin_required
def add_category():
    name = request.form['name']
    if name:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute('SELECT MAX(display_order) FROM categories')
        result = cur.fetchone()
        max_order = result['max'] if result['max'] is not None else 0
        new_order = max_order + 1
        try:
            cur.execute('INSERT INTO categories (name, display_order) VALUES (%s, %s)', (name, new_order))
            conn.commit()
        except psycopg2.IntegrityError:
            conn.rollback()
        cur.close()
        conn.close()
    return redirect('/categories')

@app.route('/categories/delete/<int:id>')
@login_required
@admin_required
def delete_category(id):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('DELETE FROM categories WHERE id = %s', (id,))
    conn.commit()
    cur.close()
    conn.close()
    return redirect('/categories')

@app.route('/categories/reorder', methods=['POST'])
@login_required
@admin_required
def reorder_categories():
    new_order = request.json.get('order')
    conn = get_db_connection()
    cur = conn.cursor()
    for index, category_id in enumerate(new_order):
        cur.execute('UPDATE categories SET display_order = %s WHERE id = %s', (index, category_id))
    conn.commit()
    cur.close()
    conn.close()
    return jsonify({'status': 'success'})

@app.route('/delete_account', methods=['POST'])
@login_required
def delete_account():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('SELECT count(*) FROM equipment WHERE borrower = %s', (current_user.username,))
    borrowing_count = cur.fetchone()['count']
    
    if borrowing_count > 0:
        flash(f'未返却の備品が {borrowing_count} 個あります。全て返却してから退会してください。', 'danger')
        cur.close()
        conn.close()
        return redirect('/mypage')
    try:
        cur.execute('DELETE FROM users WHERE id = %s', (current_user.id,))
        conn.commit()
        cur.close()
        conn.close()
        logout_user()
        flash('アカウントを削除しました。ご利用ありがとうございました。', 'info')
        return redirect('/')
    except Exception as e:
        cur.close()
        conn.close()
        flash('削除中にエラーが発生しました。', 'danger')
        return redirect('/mypage')

@app.route('/delete_user/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def delete_user(user_id):
    if user_id == current_user.id:
        flash('自分自身をこの画面から削除することはできません。（マイページから退会してください）', 'warning')
        return redirect('/all_status')

    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute('SELECT username FROM users WHERE id = %s', (user_id,))
        target_user = cur.fetchone()
        
        if not target_user:
            flash('ユーザーが見つかりません。', 'danger')
            return redirect('/all_status')

        cur.execute('UPDATE equipment SET status = %s, borrower = %s WHERE borrower = %s', 
                    ('在庫あり', '', target_user['username']))
        
        cur.execute('DELETE FROM users WHERE id = %s', (user_id,))
        conn.commit()
        flash(f'ユーザー「{target_user["username"]}」を削除しました。', 'success')
    except Exception as e:
        conn.rollback()
        flash(f'削除エラー: {e}', 'danger')
    finally:
        cur.close()
        conn.close()
    
    return redirect('/all_status')

# --- DB初期化・アプリ起動 ---
try:
    print("データベースの初期化を開始します...")
    init_db()
    print("データベースの初期化が完了しました！")
except Exception as e:
    print(f"DB初期化スキップ（またはエラー）: {e}")

if __name__ == '__main__':
    app.run(debug=True)