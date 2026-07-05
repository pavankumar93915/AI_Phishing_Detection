from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import joblib
import hashlib

app = Flask(__name__)
app.secret_key = "phishing_secret_key"

# Load model
model = joblib.load("model/phishing_model.pkl")
vectorizer = joblib.load("model/vectorizer.pkl")


# ---------------- DATABASE ----------------
def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT UNIQUE,
            password TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            input_text TEXT,
            result TEXT
        )
    """)

    conn.commit()
    conn.close()

init_db()


# ---------------- HOME ----------------
@app.route("/")
def home():
    return render_template("index.html")


# ---------------- REGISTER ----------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":

        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]

        hashed_password = hashlib.sha256(password.encode()).hexdigest()

        try:
            conn = get_db()
            cursor = conn.cursor()

            cursor.execute(
                "INSERT INTO users(username,email,password) VALUES(?,?,?)",
                (username, email, hashed_password)
            )

            conn.commit()
            conn.close()

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            return render_template("register.html", message="User already exists")

    return render_template("register.html")


# ---------------- LOGIN ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":

        username = request.form["username"]
        password = request.form["password"]

        hashed_password = hashlib.sha256(password.encode()).hexdigest()

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username=? AND password=?",
            (username, hashed_password)
        )

        user = cursor.fetchone()
        conn.close()

        if user:
            session["username"] = username
            return redirect(url_for("dashboard"))
        else:
            return render_template("login.html", message="Invalid credentials")

    return render_template("login.html")


# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))

    return render_template("dashboard.html", username=session["username"])


# ---------------- SCANNER (IMPROVED) ----------------
@app.route("/scanner", methods=["GET", "POST"])
def scanner():
    if "username" not in session:
        return redirect(url_for("login"))

    prediction = ""

    if request.method == "POST":

        email = request.form["email"]

        # vectorize input
        email_vector = vectorizer.transform([email])

        # probability prediction (IMPORTANT UPGRADE)
        proba = model.predict_proba(email_vector)[0]

        phishing_prob = proba[1] * 100
        safe_prob = proba[0] * 100

        # decision logic
        if phishing_prob >= 50:
            prediction = f"⚠️ Phishing Email Detected ({phishing_prob:.2f}%)"
        else:
            prediction = f"✅ Safe Email ({safe_prob:.2f}%)"

        # save history
        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            "INSERT INTO history(username,input_text,result) VALUES(?,?,?)",
            (session["username"], email, prediction)
        )

        conn.commit()
        conn.close()

    return render_template("scanner.html", prediction=prediction)


# ---------------- HISTORY ----------------
@app.route("/history")
def history():
    if "username" not in session:
        return redirect(url_for("login"))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT input_text, result FROM history WHERE username=?",
        (session["username"],)
    )

    data = cursor.fetchall()
    conn.close()

    return render_template("history.html", data=data)


# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)