from flask import Flask, render_template, request, redirect, flash, session, jsonify
from passlib.hash import pbkdf2_sha256
import sqlite3
import re
import random
import string
import webbrowser
import threading

app = Flask(__name__)
app.secret_key = "supersecretkey"  # Change this in production

DB_NAME = "auth.db"


# ---------- Database Setup ----------
def init_db():
    """Create users table if it doesn't exist."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


# ---------- Helper Functions ----------
def get_user(username):
    """Return user tuple if exists, else None."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = c.fetchone()
    conn.close()
    return user


def add_user(username, password_hash):
    """Add a new user to the database."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, password_hash))
    conn.commit()
    conn.close()


def is_strong_password(password):
    """Check password meets strength requirements."""
    if len(password) < 8:
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"\d", password):
        return False
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False
    return True


def suggest_usernames(username, count=3):
    """Generate username suggestions (3 random digits appended)."""
    suggestions = []
    attempts = 0
    while len(suggestions) < count and attempts < 10:
        suffix = ''.join(random.choices(string.digits, k=3))
        suggestion = f"{username}{suffix}"
        if not get_user(suggestion):
            suggestions.append(suggestion)
        attempts += 1
    return suggestions


# ---------- Routes ----------
@app.route('/')
def home():
    if 'username' in session:
        return render_template('profile.html', username=session['username'])
    return redirect('/login')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        if not username or not password:
            flash('Username and password cannot be empty.', 'danger')
            return redirect('/register')

        if not is_strong_password(password):
            flash('Password must be at least 8 characters long and include uppercase, lowercase, number, and special character.', 'danger')
            return redirect('/register')

        if get_user(username):
            flash('Username already taken! Please pick another.', 'danger')
            return redirect('/register')

        password_hash = pbkdf2_sha256.hash(password)
        add_user(username, password_hash)
        flash('Registration successful! Please log in.', 'success')
        return redirect('/login')

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        user = get_user(username)
        if user and pbkdf2_sha256.verify(password, user[2]):
            session['username'] = username
            flash('Login successful!', 'success')
            return redirect('/')
        else:
            flash('Invalid username or password.', 'danger')
            return redirect('/login')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('username', None)
    flash('You have been logged out successfully.', 'info')
    return redirect('/login')


# ---------- AJAX Endpoint for Real-Time Username Check ----------
@app.route('/check_username', methods=['POST'])
def check_username():
    """Check if username exists and return suggestions."""
    username = request.json.get('username', '').strip()
    if not username:
        return jsonify({'taken': False, 'suggestions': []})

    if get_user(username):
        suggestions = suggest_usernames(username)
        return jsonify({'taken': True, 'suggestions': suggestions})
    return jsonify({'taken': False, 'suggestions': []})


# ---------- Auto Open Browser ----------
def open_browser():
    webbrowser.open_new("http://127.0.0.1:5000/")


# ---------- Run App ----------
if __name__ == "__main__":
    init_db()
    threading.Timer(1.0, open_browser).start()
    app.run(debug=True)
