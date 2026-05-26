from flask import Flask, request, redirect, url_for, render_template, session, flash
from flask_bcrypt import Bcrypt
from flask_session import Session
import mysql.connector

app = Flask(__name__)
app.secret_key = "supersecretkey"  # replace with env var in production
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

bcrypt = Bcrypt(app)

# --- Database Setup ---
def init_db():
    conn = mysql.connector.connect(
        host="localhost",
        user="root",      # XAMPP default user
        password=""       # empty unless you set one
    )
    cursor = conn.cursor()
    cursor.execute("CREATE DATABASE IF NOT EXISTS secure_login")
    cursor.execute("USE secure_login")
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) UNIQUE NOT NULL,
            pwd_hash VARCHAR(100) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    cursor.close()
    conn.close()

def get_db():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="secure_login"
    )

# --- Routes ---
@app.route("/")
def home():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # Input validation
        if len(username) < 3 or len(password) < 6:
            flash("Username must be >=3 chars, password >=6 chars")
            return redirect(url_for("register"))

        pwd_hash = bcrypt.generate_password_hash(password).decode("utf-8")

        db = get_db()
        cursor = db.cursor()
        try:
            cursor.execute("INSERT INTO users (username, pwd_hash) VALUES (%s, %s)", (username, pwd_hash))
            db.commit()
            flash("Account created successfully! Please login.")
            return redirect(url_for("login"))
        except mysql.connector.IntegrityError:
            flash("Username already exists")
            return redirect(url_for("register"))
        finally:
            cursor.close()
            db.close()

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT pwd_hash FROM users WHERE username=%s", (username,))
        result = cursor.fetchone()
        cursor.close()
        db.close()

        if result and bcrypt.check_password_hash(result[0], password):
            session["username"] = username
            flash("Login successful!")
            return redirect(url_for("home"))
        else:
            flash("Invalid username or password")
            return redirect(url_for("login"))

    return render_template("login.html")

@app.route("/logout")
def logout():
    session.pop("username", None)
    flash("You have been logged out.")
    return redirect(url_for("home"))

if __name__ == "__main__":
    init_db()   # Ensure DB and table exist
    app.run(debug=True)