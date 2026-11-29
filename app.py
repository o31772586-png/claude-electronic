import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, send_from_directory, redirect, url_for, session, flash
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'vault_cloud_secret_key_999'

UPLOAD_FOLDER = 'uploads'
DB_NAME = 'users.db'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        ''')

init_db()

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('auth'))
        return f(*args, **kwargs)
    return decorated_function

def get_user_folder():
    user_folder = os.path.join(UPLOAD_FOLDER, session['username'])
    os.makedirs(user_folder, exist_ok=True)
    return user_folder

def format_size(size):
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"

@app.route('/auth', methods=['GET', 'POST'])
def auth():
    if 'username' in session:
        return redirect(url_for('index'))
        
    if request.method == 'POST':
        action = request.form.get('action')
        username = secure_filename(request.form.get('username', '').strip().lower())
        password = request.form.get('password', '')

        if not username or not password:
            flash('من فضلك اكتب اسم المستخدم وكلمة السر')
            return redirect(url_for('auth'))

        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            if action == 'register':
                try:
                    hashed_pw = generate_password_hash(password)
                    cursor.execute('INSERT INTO users (username, password) VALUES (?, ?)', (username, hashed_pw))
                    conn.commit()
                    session['username'] = username
                    return redirect(url_for('index'))
                except sqlite3.IntegrityError:
                    flash('اسم المستخدم ده موجود بالفعل، جرب اسم تاني')
            
            elif action == 'login':
                cursor.execute('SELECT password FROM users WHERE username = ?', (username,))
                user = cursor.fetchone()
                if user and check_password_hash(user[0], password):
                    session['username'] = username
                    return redirect(url_for('index'))
                else:
                    flash('اسم المستخدم أو كلمة السر غلط!')

    return render_template('auth.html')

@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('auth'))

@app.route('/')
@login_required
def index():
    user_folder = get_user_folder()
    files_data = []
    total_size = 0
    for filename in os.listdir(user_folder):
        filepath = os.path.join(user_folder, filename)
        if os.path.isfile(filepath):
            stats = os.stat(filepath)
            total_size += stats.st_size
            ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else 'file'
            files_data.append({
                'name': filename,
                'size': format_size(stats.st_size),
                'date': datetime.fromtimestamp(stats.st_mtime).strftime('%Y-%m-%d %H:%M'),
                'ext': ext
            })
    files_data.sort(key=lambda x: x['date'], reverse=True)
    return render_template('index.html', files=files_data, total_size=format_size(total_size), count=len(files_data), username=session['username'])

@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    user_folder = get_user_folder()
    uploaded_files = request.files.getlist('files')
    for file in uploaded_files:
        if file and file.filename:
            filename = secure_filename(file.filename)
            file.save(os.path.join(user_folder, filename))
    return redirect(url_for('index'))

@app.route('/download/<filename>')
@login_required
def download_file(filename):
    return send_from_directory(get_user_folder(), filename, as_attachment=True)

@app.route('/delete/<filename>', methods=['POST'])
@login_required
def delete_file(filename):
    filepath = os.path.join(get_user_folder(), filename)
    if os.path.exists(filepath):
        os.remove(filepath)
    return redirect(url_for('index'))
@app.route('/preview/<filename>')
@login_required
def preview_file(filename):
    return send_from_directory(get_user_folder(), filename)


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
