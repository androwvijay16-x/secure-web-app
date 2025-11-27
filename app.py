from flask import Flask, request, jsonify
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt
from werkzeug.security import generate_password_hash, check_password_hash
from models import db, User

app = Flask(__name__)

# Flask app settings
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"  # SQLite database
app.config["JWT_SECRET_KEY"] = "your-jwt-secret-key"  # Change this in production

# Initialize Flask extensions
db.init_app(app)
jwt = JWTManager(app)

# Create DB tables
with app.app_context():
    db.create_all()

@app.route("/")
def home():
    return "<h1>Secure Web Application Running</h1>"

# Register endpoint
@app.route("/register", methods=["POST"])
def register():
    data = request.json
    hashed_pw = generate_password_hash(data["password"])

    new_user = User(username=data["username"], password=hashed_pw)
    db.session.add(new_user)
    db.session.commit()

    return jsonify({"msg": "User registered successfully"})

# Login endpoint
@app.route("/login", methods=["POST"])
def login():
    data = request.json
    user = User.query.filter_by(username=data["username"]).first()

    if not user or not check_password_hash(user.password, data["password"]):
        return jsonify({"msg": "Invalid credentials"}), 401

    token = create_access_token(identity=user.username, additional_claims={"role": user.role})
    return jsonify(access_token=token)

# Admin protected route
@app.route("/admin", methods=["GET"])
@jwt_required()
def admin_route():
    claims = get_jwt()
    if claims["role"] != "admin":
        return jsonify({"msg": "Admins only"}), 403

    return jsonify({"msg": "Welcome, admin!"})

if __name__ == "__main__":
    app.run(debug=True)
