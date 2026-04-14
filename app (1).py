import os, re, sqlite3, hashlib, random
from datetime import datetime
from functools import wraps
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort

# ================= CONFIG =================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "evidence.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = "change_this_secret"

# ================= DATABASE =================
def get_conn():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    cur = conn.cursor()

    # USERS TABLE
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT,
        email TEXT UNIQUE,
        phone TEXT,
        position TEXT,
        station TEXT,
        username TEXT UNIQUE,
        password_hash TEXT,
        role TEXT,
        approved INTEGER DEFAULT 0,
        reset_otp TEXT,
        created_at TEXT
    )
    """)

    # EVIDENCE TABLE
    cur.execute("""
    CREATE TABLE IF NOT EXISTS evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT,
        filename TEXT,
        storage_name TEXT,
        officer TEXT,
        sha256 TEXT,
        verified_sha256 TEXT,
        verification_status TEXT,
        verified_at TEXT,
        timestamp TEXT
    )
    """)

    # CHAIN OF CUSTODY
    cur.execute("""
    CREATE TABLE IF NOT EXISTS custody (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        evidence_id INTEGER,
        action TEXT,
        officer TEXT,
        timestamp TEXT
    )
    """)

    conn.commit()
    conn.close()

def create_admin():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT id FROM users WHERE username='admin'")

    if not cur.fetchone():
        cur.execute("""
        INSERT INTO users
        (full_name,email,username,password_hash,role,approved,created_at)
        VALUES (?,?,?,?,?,?,?)
        """,(
            "Administrator",
            "admin@example.com",
            "admin",
            generate_password_hash("admin123"),
            "admin",
            1,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()

    conn.close()

# ================= HELPERS =================
EMAIL_RE = re.compile(r"^[^@]+@[^@]+\.[^@]+$")

def calculate_sha256(path):

    sha = hashlib.sha256()

    with open(path,"rb") as f:
        for chunk in iter(lambda: f.read(8192),b""):
            sha.update(chunk)

    return sha.hexdigest()

def generate_case_id():
    return "CE-" + datetime.now().strftime("%y%m%d") + "-" + str(random.randint(100,999))

def role_required(*roles):

    def decorator(f):

        @wraps(f)
        def wrapper(*args,**kwargs):

            if "role" not in session:
                return redirect(url_for("login"))

            if session["role"] not in roles:
                abort(403)

            return f(*args,**kwargs)

        return wrapper

    return decorator

# ================= HOME =================
@app.route("/")
def home():
    return redirect(url_for("login"))

# ================= LOGIN =================
@app.route("/login", methods=["GET","POST"])
def login():

    if request.method == "POST":

        user_input = request.form["username"].lower()
        password = request.form["password"]

        conn = get_conn()
        cur = conn.cursor()

        cur.execute("""
        SELECT * FROM users
        WHERE lower(username)=? OR lower(email)=?
        """,(user_input,user_input))

        user = cur.fetchone()
        conn.close()

        if not user or not check_password_hash(user["password_hash"], password):
            return render_template("login.html", message="Invalid login")

        if user["role"] != "admin" and user["approved"] != 1:
            return render_template("login.html", message="Waiting for admin approval")

        session["username"] = user["username"]
        session["role"] = user["role"]

        if user["role"] == "admin":
            return redirect(url_for("dashboard"))
        else:
            return redirect(url_for("index"))

    return render_template("login.html")

@app.route('/forgot_password')
def forgot_password():
    return "Forgot password page"

# ================= SIGNUP =================
@app.route("/signup", methods=["GET","POST"])
def signup():

    if request.method == "POST":

        full_name = request.form["full_name"]
        email = request.form["email"].lower()
        phone = request.form["phone"]
        position = request.form.get("position","")
        station = request.form.get("station","")
        password = request.form["password"]

        if not EMAIL_RE.match(email):
            return render_template("signup.html", message="Invalid email")

        username = email.split("@")[0]

        conn = get_conn()
        cur = conn.cursor()

        try:
            cur.execute("""
            INSERT INTO users
            (full_name,email,phone,position,station,username,password_hash,role,approved,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            """,(
                full_name,
                email,
                phone,
                position,
                station,
                username,
                generate_password_hash(password),
                "officer",
                0,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

            conn.commit()

        except sqlite3.IntegrityError:
            conn.close()
            return render_template("signup.html", message="Email already exists")

        conn.close()

        return render_template("signup.html", success=True, username=username)

    return render_template("signup.html")

# ================= LOGOUT =================
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ================= OFFICER =================
@app.route("/index")
@role_required("officer")
def index():
    return render_template("index.html")

@app.route("/upload_page")
@role_required("officer")
def upload_page():
    return render_template("upload.html")

@app.route("/upload", methods=["POST"])
@role_required("officer")
def upload():

    file = request.files["file"]
    filename = secure_filename(file.filename)

    storage = datetime.now().strftime("%Y%m%d%H%M%S_") + filename
    path = os.path.join(UPLOAD_FOLDER, storage)

    file.save(path)

    sha256 = calculate_sha256(path)
    case_id = generate_case_id()

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    INSERT INTO evidence
    (case_id,filename,storage_name,officer,sha256,timestamp)
    VALUES (?,?,?,?,?,?)
    """,(
        case_id,
        filename,
        storage,
        session["username"],
        sha256,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    evidence_id = cur.lastrowid

    cur.execute("""
    INSERT INTO custody (evidence_id,action,officer,timestamp)
    VALUES (?,?,?,?)
    """,(
        evidence_id,
        "Evidence Uploaded",
        session["username"],
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()

    flash("Evidence uploaded successfully")
    return redirect(url_for("view"))

# ================= VIEW =================
@app.route("/view")
@role_required("officer","admin")
def view():

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT * FROM evidence ORDER BY timestamp DESC")
    rows = cur.fetchall()

    conn.close()

    return render_template("view.html", evidence=rows)

@app.route("/reports")
@role_required("officer","admin")
def reports():

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT * FROM evidence ORDER BY timestamp DESC")
    rows = cur.fetchall()

    conn.close()

    return render_template("reports.html", evidence=rows)

# ================= VERIFY =================
@app.route("/verify/<int:evidence_id>", methods=["GET","POST"])
@role_required("officer","admin")
def verify(evidence_id):

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,))
    row = cur.fetchone()

    if not row:
        conn.close()
        abort(404)

    if request.method == "POST":

        file = request.files["file"]

        temp_path = os.path.join(UPLOAD_FOLDER, "tmp_" + file.filename)
        file.save(temp_path)

        new_sha = calculate_sha256(temp_path)
        os.remove(temp_path)

        if new_sha == row["sha256"]:
            status = "Verified"
            flash("File verified — No tampering detected")
        else:
            status = "Tampered"
            flash("Warning: Evidence may be tampered")

        cur.execute("""
        UPDATE evidence
        SET verified_sha256=?,
            verification_status=?,
            verified_at=?
        WHERE id=?
        """,(
            new_sha,
            status,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            evidence_id
        ))

        if row["verification_status"] != "Verified":
            cur.execute("""
            INSERT INTO custody (evidence_id,action,officer,timestamp)
            VALUES (?,?,?,?)
            """,(
                evidence_id,
                "Evidence Verified",
                session["username"],
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

        conn.commit()
        conn.close()

        # redirect to view page after verification
        return redirect(url_for("view"))

    conn.close()

    # IMPORTANT: this handles GET requests
    return render_template("verify.html", row=row)

# ================= REPORT =================
@app.route("/report/<int:evidence_id>")
@role_required("officer","admin")
def report(evidence_id):

    conn = get_conn()
    cur = conn.cursor()

    # evidence info
    cur.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,))
    row = cur.fetchone()

    # custody logs
    cur.execute("""
    SELECT * FROM custody
    WHERE evidence_id=?
    ORDER BY timestamp ASC
    """,(evidence_id,))

    logs = cur.fetchall()

    conn.close()

    return render_template(
        "report.html",
        row=row,
        logs=logs
    )
# ================= REPORT PDF =================
@app.route("/report_pdf/<int:evidence_id>")
@role_required("officer","admin")
def report_pdf(evidence_id):

    conn = get_conn()
    cur = conn.cursor()

    # ===== Evidence data =====
    cur.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,))
    row = cur.fetchone()

    # ===== Custody logs =====
    cur.execute("""
    SELECT * FROM custody
    WHERE evidence_id=?
    ORDER BY timestamp ASC
    """,(evidence_id,))

    logs = cur.fetchall()

    conn.close()

    import io
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)

    width, height = A4
    y = height - 60


    # ================================
    # Title
    # ================================

    pdf.setFont("Helvetica-Bold",18)
    pdf.drawString(150, y, "Digital Evidence Integrity Report")

    y -= 40

    pdf.setFont("Helvetica",11)

    pdf.drawString(50,y,f"Case ID: {row['case_id']}")
    y -= 20

    pdf.drawString(50,y,f"Filename: {row['filename']}")
    y -= 20

    pdf.drawString(50,y,f"Uploaded By: {row['officer']}")
    y -= 20

    pdf.drawString(50,y,f"Uploaded On: {row['timestamp']}")

    y -= 30


    # ================================
    # SHA256 Hash
    # ================================

    pdf.setFont("Helvetica-Bold",12)
    pdf.drawString(50,y,"Original SHA256 Hash")

    y -= 15

    pdf.setFont("Helvetica",9)
    pdf.drawString(50,y,row["sha256"])

    y -= 30

    pdf.setFont("Helvetica-Bold",12)
    pdf.drawString(50,y,"Verified SHA256 Hash")

    y -= 15

    pdf.setFont("Helvetica",9)

    verified_hash = row["verified_sha256"] if row["verified_sha256"] else "Not verified yet"

    pdf.drawString(50,y,verified_hash)

    y -= 30


    # ================================
    # Evidence Integrity Status
    # ================================

    status = row["verification_status"] if row["verification_status"] else "Not Verified"

    pdf.setFont("Helvetica-Bold",12)
    pdf.drawString(50,y,"Evidence Integrity Status")

    y -= 20

    pdf.setFont("Helvetica",11)
    pdf.drawString(50,y,f"Status: {status}")

    y -= 30


    # ================================
    # Chain of Custody
    # ================================

    pdf.setFont("Helvetica-Bold",14)
    pdf.drawString(50,y,"Chain of Custody")

    y -= 20

    pdf.setFont("Helvetica-Bold",10)
    pdf.drawString(50,y,"Timestamp")
    pdf.drawString(200,y,"Officer")
    pdf.drawString(350,y,"Action")

    y -= 15
    pdf.line(50,y,550,y)

    y -= 15

    pdf.setFont("Helvetica",10)

    for log in logs:

        pdf.drawString(50,y,str(log["timestamp"]))
        pdf.drawString(200,y,str(log["officer"]))
        pdf.drawString(350,y,str(log["action"]))

        y -= 18

        if y < 60:
            pdf.showPage()
            pdf.setFont("Helvetica",10)
            y = height - 60


    # ================================
    # Verification Details
    # ================================

    y -= 20

    pdf.setFont("Helvetica-Bold",12)
    pdf.drawString(50,y,"Verification Details")

    y -= 20

    pdf.setFont("Helvetica",11)

    verified_by = row["officer"]
    verified_time = row["verified_at"] if row["verified_at"] else "N/A"

    pdf.drawString(50,y,f"Verified By: {verified_by}")
    y -= 20

    pdf.drawString(50,y,f"Verification Time: {verified_time}")
    y -= 30

    pdf.drawString(50,y,"Digital Signature: ______________________________")



    pdf.save()
    buffer.seek(0)

    from flask import send_file
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"Evidence_Report_{row['case_id']}.pdf",
        mimetype="application/pdf"
    )
# ================= ADMIN =================
@app.route("/dashboard")
@role_required("admin")
def dashboard():

    conn = get_conn()
    cur = conn.cursor()

    cur.execute("SELECT * FROM users ORDER BY created_at DESC")
    users = cur.fetchall()

    conn.close()

    return render_template("dashboard.html", users=users)

# ================= USER APPROVAL =================
@app.route("/approve_user/<int:user_id>", methods=["POST"])
@role_required("admin")
def approve_user(user_id):

    action = request.form.get("action")

    conn = get_conn()
    cur = conn.cursor()

    if action == "approve":
        cur.execute("UPDATE users SET approved=1 WHERE id=?", (user_id,))
    else:
        cur.execute("DELETE FROM users WHERE id=?", (user_id,))

    conn.commit()
    conn.close()

    return redirect(url_for("dashboard"))

# ================= START =================
if __name__ == "__main__":
    init_db()
    create_admin()
    app.run(debug=True)