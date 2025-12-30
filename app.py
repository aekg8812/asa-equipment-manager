import os
from flask import Flask, render_template, request, redirect, url_for, jsonify, flash, session
import sqlite3
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import datetime

app = Flask(__name__)
app.secret_key = 'secret_key_asa_project'

# --- Flask-Login ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin):
    def __init__(self, id, username, password_hash):
        self.id = id
        self.username = username
        self.password_hash = password_hash

@login_manager.user_loader
def load_user(user_id):
    conn = get_db_connection()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    conn.close()
    if user:
        return User(user['id'], user['username'], user['password_hash'])
    return None

# --- 設定 ---
UPLOAD_FOLDER = 'static/uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# --- DB設定 ---
def get_db_connection():
    if not os.path.exists('club_assets.db'):
        init_db()
    conn = sqlite3.connect('club_assets.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = sqlite3.connect('club_assets.db')
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS equipment (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT,
            status TEXT DEFAULT '在庫あり',
            borrower TEXT,
            image_filename TEXT 
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            display_order INTEGER DEFAULT 0
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            equipment_id INTEGER,
            equipment_name TEXT,
            borrow_date TEXT,
            return_date TEXT
        )
    ''')
    
    if cursor.execute('SELECT count(*) FROM categories').fetchone()[0] == 0:
        default_categories = ['テント・タープ', '寝具', '調理器具', '照明', 'その他']
        for i, name in enumerate(default_categories):
            cursor.execute('INSERT INTO categories (name, display_order) VALUES (?, ?)', (name, i))
    conn.commit()
    conn.close()

# --- ルート ---

@app.route('/')
def index():
    conn = get_db_connection()
    search_query = request.args.get('q')
    category_filter = request.args.get('category')
    if search_query:
        items = conn.execute('SELECT * FROM equipment WHERE name LIKE ? ORDER BY id', ('%' + search_query + '%',)).fetchall()
    elif category_filter:
        items = conn.execute('SELECT * FROM equipment WHERE category = ? ORDER BY id', (category_filter,)).fetchall()
    else:
        items = conn.execute('SELECT * FROM equipment ORDER BY id').fetchall()
    categories = conn.execute('SELECT * FROM categories ORDER BY display_order').fetchall()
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
        try:
            hashed_password = generate_password_hash(password)
            conn.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', (username, hashed_password))
            conn.commit()
            flash('登録完了！ログインしてください。', 'success')
            return redirect('/login')
        except sqlite3.IntegrityError:
            flash('そのユーザー名は既に使用されています。', 'danger')
        finally:
            conn.close()
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db_connection()
        user_data = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()
        if user_data and check_password_hash(user_data['password_hash'], password):
            user = User(user_data['id'], user_data['username'], user_data['password_hash'])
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
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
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
        new_hash = generate_password_hash(new_password)
        conn.execute('UPDATE users SET password_hash = ? WHERE id = ?', (new_hash, user_id))
        conn.commit()
        conn.close()
        flash('パスワードを再設定しました。ログインしてください。', 'success')
        return redirect('/login')
    return render_template('reset_password.html', step='input_user')

# --- 備品・カテゴリ管理 ---

@app.route('/mypage')
@login_required
def mypage():
    conn = get_db_connection()
    current_items = conn.execute('SELECT * FROM equipment WHERE borrower = ?', (current_user.username,)).fetchall()
    history_items = conn.execute('SELECT * FROM history WHERE user_id = ? ORDER BY id DESC', (current_user.id,)).fetchall()
    conn.close()
    return render_template('mypage.html', current_items=current_items, history_items=history_items)

# --- ★新機能：全体状況確認 ---
@app.route('/all_status')
@login_required
def all_status():
    conn = get_db_connection()
    # 全会員リスト
    users = conn.execute('SELECT * FROM users ORDER BY id').fetchall()
    # 全体の貸出履歴（ユーザー名付き）
    all_history = conn.execute('''
        SELECT h.*, u.username 
        FROM history h 
        LEFT JOIN users u ON h.user_id = u.id 
        ORDER BY h.id DESC
    ''').fetchall()
    conn.close()
    return render_template('all_status.html', users=users, all_history=all_history)

@app.route('/add', methods=['POST'])
@login_required
def add_item():
    try:
        id = request.form['id']
        name = request.form['name']
        category = request.form['category']
        image_filename = None
        if 'image' in request.files:
            file = request.files['image']
            if file and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                timestamp = datetime.datetime.now().strftime('%Y%m%d%H%M%S_')
                image_filename = timestamp + filename
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], image_filename))
        conn = get_db_connection()
        conn.execute('INSERT INTO equipment (id, name, category, status, borrower, image_filename) VALUES (?, ?, ?, ?, ?, ?)',
                     (id, name, category, '在庫あり', '', image_filename))
        conn.commit()
        conn.close()
        return redirect('/')
    except sqlite3.IntegrityError:
        flash(f"エラー：ID {id} は登録できませんでした。", 'danger')
        return redirect('/')

@app.route('/edit/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_item(id):
    conn = get_db_connection()
    item = conn.execute('SELECT * FROM equipment WHERE id = ?', (id,)).fetchone()
    categories = conn.execute('SELECT * FROM categories ORDER BY display_order').fetchall()
    if request.method == 'POST':
        try:
            new_id = request.form['id']
            name = request.form['name']
            category = request.form['category']
            new_image_filename = item['image_filename']
            if 'image' in request.files:
                file = request.files['image']
                if file and allowed_file(file.filename):
                    filename = secure_filename(file.filename)
                    timestamp = datetime.datetime.now().strftime('%Y%m%d%H%M%S_')
                    new_image_filename = timestamp + filename
                    file.save(os.path.join(app.config['UPLOAD_FOLDER'], new_image_filename))
            conn.execute('UPDATE equipment SET id = ?, name = ?, category = ?, image_filename = ? WHERE id = ?', 
                         (new_id, name, category, new_image_filename, id))
            conn.commit()
            conn.close()
            return redirect('/')
        except sqlite3.IntegrityError:
            conn.close()
            return render_template('edit.html', item=item, categories=categories, error=f"エラー：ID重複")
    conn.close()
    return render_template('edit.html', item=item, categories=categories)

@app.route('/borrow/<int:id>', methods=['POST'])
@login_required
def borrow_item(id):
    borrower_name = current_user.username
    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    conn = get_db_connection()
    # 状態更新
    conn.execute('UPDATE equipment SET status = ?, borrower = ? WHERE id = ?', ('貸出中', borrower_name, id))
    # 履歴記録
    item_name = conn.execute('SELECT name FROM equipment WHERE id = ?', (id,)).fetchone()['name']
    conn.execute('INSERT INTO history (user_id, equipment_id, equipment_name, borrow_date, return_date) VALUES (?, ?, ?, ?, ?)', 
                 (current_user.id, id, item_name, now, None))
    conn.commit()
    conn.close()
    flash(f'{borrower_name} さんとして借りました！', 'success')
    return redirect('/')

# --- ★変更：返却機能（本人チェック付き） ---
@app.route('/return/<int:id>', methods=['POST'])
@login_required
def return_item(id):
    conn = get_db_connection()
    # 備品情報を取得
    item = conn.execute('SELECT * FROM equipment WHERE id = ?', (id,)).fetchone()
    
    # ★セキュリティチェック：借りている人と、今ログインしている人が違う場合
    if item['borrower'] != current_user.username:
        conn.close()
        flash('エラー：他人が借りている備品を返却することはできません。', 'danger')
        return redirect('/')

    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    conn.execute('UPDATE equipment SET status = ?, borrower = ? WHERE id = ?', ('在庫あり', '', id))
    conn.execute('UPDATE history SET return_date = ? WHERE user_id = ? AND equipment_id = ? AND return_date IS NULL', (now, current_user.id, id))
    conn.commit()
    conn.close()
    flash('返却しました！', 'success')
    return redirect('/')

@app.route('/delete/<int:id>')
@login_required
def delete_item(id):
    conn = get_db_connection()
    conn.execute('DELETE FROM equipment WHERE id = ?', (id,))
    conn.commit()
    conn.close()
    return redirect('/')

@app.route('/categories')
@login_required
def manage_categories():
    conn = get_db_connection()
    categories = conn.execute('SELECT * FROM categories ORDER BY display_order').fetchall()
    conn.close()
    return render_template('categories.html', categories=categories)

@app.route('/categories/add', methods=['POST'])
@login_required
def add_category():
    name = request.form['name']
    if name:
        conn = get_db_connection()
        max_order = conn.execute('SELECT MAX(display_order) FROM categories').fetchone()[0]
        new_order = (max_order + 1) if max_order is not None else 0
        try:
            conn.execute('INSERT INTO categories (name, display_order) VALUES (?, ?)', (name, new_order))
            conn.commit()
        except sqlite3.IntegrityError:
            pass
        conn.close()
    return redirect('/categories')

@app.route('/categories/delete/<int:id>')
@login_required
def delete_category(id):
    conn = get_db_connection()
    conn.execute('DELETE FROM categories WHERE id = ?', (id,))
    conn.commit()
    conn.close()
    return redirect('/categories')

@app.route('/categories/reorder', methods=['POST'])
@login_required
def reorder_categories():
    new_order = request.json.get('order')
    conn = get_db_connection()
    for index, category_id in enumerate(new_order):
        conn.execute('UPDATE categories SET display_order = ? WHERE id = ?', (index, category_id))
    conn.commit()
    conn.close()
    return jsonify({'status': 'success'})

@app.route('/delete_account', methods=['POST'])
@login_required
def delete_account():
    conn = get_db_connection()
    borrowing_count = conn.execute('SELECT count(*) FROM equipment WHERE borrower = ?', (current_user.username,)).fetchone()[0]
    if borrowing_count > 0:
        flash(f'未返却の備品が {borrowing_count} 個あります。全て返却してから退会してください。', 'danger')
        conn.close()
        return redirect('/mypage')
    try:
        conn.execute('DELETE FROM users WHERE id = ?', (current_user.id,))
        conn.commit()
        conn.close()
        logout_user()
        flash('アカウントを削除しました。ご利用ありがとうございました。', 'info')
        return redirect('/')
    except Exception as e:
        conn.close()
        flash('削除中にエラーが発生しました。', 'danger')
        return redirect('/mypage')

if __name__ == '__main__':
    if not os.path.exists('club_assets.db'):
        init_db()
    app.run(debug=True)