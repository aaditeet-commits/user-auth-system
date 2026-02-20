from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import random
import os

app = Flask(__name__)
app.secret_key = 'your_secret_key_change_this'

# ─── Gmail Config ───────────────────────────────────────────
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'aaditeethorat@gmail.com'
app.config['MAIL_PASSWORD'] = 'cttjahyjyszdrkhf'          # App Password (no spaces)
mail = Mail(app)

# ─── Database Setup ─────────────────────────────────────────
def get_db():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS user (
            employee_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            first_name    VARCHAR(100),
            last_name     VARCHAR(100),
            username      VARCHAR(100) UNIQUE NOT NULL,
            password      VARCHAR(100) NOT NULL,
            email         VARCHAR(100) UNIQUE NOT NULL,
            mobile        VARCHAR(100),
            dept_id       INTEGER,
            role_id       INTEGER,
            reporting_manager_id INTEGER,
            date_of_joining DATE,
            created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
            updated_at    DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    # Add a demo user (password: admin123)
    try:
        conn.execute('''
            INSERT INTO user (first_name, last_name, username, password, email, mobile)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', ('Admin', 'User', 'admin',
              generate_password_hash('admin123'),
              'admin@example.com', '9876543210'))
        conn.commit()
    except:
        pass
    conn.close()

# ─── Routes ─────────────────────────────────────────────────

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        user = conn.execute('SELECT * FROM user WHERE username = ?', (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user['password'], password):
            session['user'] = user['username']
            session['name'] = user['first_name']
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password.', 'error')
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', name=session.get('name'))

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        conn = get_db()
        user = conn.execute('SELECT * FROM user WHERE email = ?', (email,)).fetchone()
        conn.close()
        if user:
            otp = str(random.randint(100000, 999999))
            session['otp'] = otp
            session['reset_email'] = email
            try:
                msg = Message('Password Reset OTP',
                              sender=app.config['MAIL_USERNAME'],
                              recipients=[email])
                msg.body = f'Your OTP for password reset is: {otp}\nThis OTP is valid for 10 minutes.'
                mail.send(msg)
                flash('OTP sent to your email!', 'success')
                return redirect(url_for('verify_otp'))
            except Exception as e:
                flash(f'Error sending email: {str(e)}', 'error')
        else:
            flash('Email not registered in the system.', 'error')
    return render_template('forgot_password.html')

@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp():
    if 'otp' not in session:
        return redirect(url_for('forgot_password'))
    if request.method == 'POST':
        entered_otp = request.form['otp']
        if entered_otp == session.get('otp'):
            session['otp_verified'] = True
            return redirect(url_for('reset_password'))
        else:
            flash('Invalid OTP. Please try again.', 'error')
    return render_template('verify_otp.html')

@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    if not session.get('otp_verified'):
        return redirect(url_for('forgot_password'))
    if request.method == 'POST':
        new_password = request.form['new_password']
        confirm_password = request.form['confirm_password']
        if new_password != confirm_password:
            flash('Passwords do not match!', 'error')
        elif len(new_password) < 6:
            flash('Password must be at least 6 characters.', 'error')
        else:
            hashed = generate_password_hash(new_password)
            conn = get_db()
            conn.execute('UPDATE user SET password = ?, updated_at = CURRENT_TIMESTAMP WHERE email = ?',
                         (hashed, session['reset_email']))
            conn.commit()
            conn.close()
            session.pop('otp', None)
            session.pop('otp_verified', None)
            session.pop('reset_email', None)
            flash('Password reset successfully! Please login.', 'success')
            return redirect(url_for('login'))
    return render_template('reset_password.html')

if __name__ == '__main__':
    init_db()
    app.run(debug=True)
