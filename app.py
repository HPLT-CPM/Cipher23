from flask import Flask, render_template, request, jsonify
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
import base64
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash # Для хеширования паролей
from flask import flash, redirect, url_for, session, g # Импортируем flash, redirect, url_for, session, g
from functools import wraps # Для создания декоратора
from datetime import datetime # Для временных меток
import os # Импортируем os для доступа к переменным окружения

app = Flask(__name__)

# Конфигурация базы данных
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# Получаем SECRET_KEY из переменной окружения, иначе используем заглушку для разработки
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'your_super_secret_key_for_development')
db = SQLAlchemy(app)

# Определение модели пользователя
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)

    def __repr__(self):
        return f"User('{self.username}')"

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

# Определение модели сообщения
class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    encrypted_content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, index=True, default=datetime.utcnow)

    # Определяем отношения с моделью User
    sender = db.relationship('User', foreign_keys=[sender_id], backref=db.backref('sent_messages', lazy='dynamic'))
    recipient = db.relationship('User', foreign_keys=[recipient_id], backref=db.backref('received_messages', lazy='dynamic'))

    def __repr__(self):
        return f"Message('{self.sender_id}' to '{self.recipient_id}' at '{self.timestamp}')"

# Декоратор для защиты маршрутов
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Пожалуйста, войдите, чтобы получить доступ к этой странице.', 'info')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Generate RSA key pair
key = RSA.generate(2048)
private_key = key.export_key()
public_key = key.publickey().export_key()

@app.before_request
def create_tables():
    db.create_all()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        user = User.query.filter_by(username=username).first()
        if user:
            flash('Имя пользователя уже существует!', 'danger')
        else:
            new_user = User(username=username)
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()
            flash('Вы успешно зарегистрированы! Теперь вы можете войти.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['user_id'] = user.id
            flash('Вы успешно вошли в систему!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Неверное имя пользователя или пароль.', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('index'))

@app.route('/public-key')
@login_required # Защищаем маршрут
def get_public_key():
    return jsonify({'public_key': public_key.decode('utf-8')})

@app.route('/users')
@login_required
def get_users():
    current_user_id = session.get('user_id')
    users = User.query.filter(User.id != current_user_id).all()
    users_data = [{'id': user.id, 'username': user.username} for user in users]
    return jsonify(users_data)

@app.route('/encrypt-and-decrypt', methods=['POST'])
@login_required # Добавил обратно защиту маршрута
def encrypt_and_decrypt():
    encrypted_data_b64 = request.json.get('encrypted_data')
    recipient_id = request.json.get('recipient_id')
    current_user_id = session.get('user_id')

    if not recipient_id or not current_user_id:
        return jsonify({'error': 'Recipient or sender not specified'}), 400
    
    try:
        # Здесь мы НЕ расшифровываем, а сохраняем зашифрованное сообщение
        new_message = Message(
            sender_id=current_user_id,
            recipient_id=recipient_id,
            encrypted_content=encrypted_data_b64
        )
        db.session.add(new_message)
        db.session.commit()
        return jsonify({'message': 'Encrypted message sent successfully!'})
    except Exception as e:
        print(f"Error sending message: {e}")
        return jsonify({'error': str(e)}), 400

@app.route('/messages')
@login_required
def get_messages():
    current_user_id = session.get('user_id')
    # Получаем сообщения, где текущий пользователь является получателем
    received_messages = Message.query.filter_by(recipient_id=current_user_id).order_by(Message.timestamp.desc()).all()

    messages_data = []
    for msg in received_messages:
        sender_user = User.query.get(msg.sender_id)
        messages_data.append({
            'id': msg.id,
            'sender_id': msg.sender_id,
            'sender_username': sender_user.username if sender_user else 'Неизвестный',
            'encrypted_content': msg.encrypted_content,
            'timestamp': msg.timestamp.isoformat()
        })
    return jsonify(messages_data)

@app.route('/decrypt-message', methods=['POST'])
@login_required
def decrypt_message_on_server():
    encrypted_data_b64 = request.json.get('encrypted_content')
    if not encrypted_data_b64:
        return jsonify({'error': 'Encrypted content not provided'}), 400

    try:
        private_rsa_key = RSA.import_key(private_key)
        cipher_rsa = PKCS1_v1_5.new(private_rsa_key)
        encrypted_data = base64.b64decode(encrypted_data_b64)
        decrypted_data_bytes = cipher_rsa.decrypt(encrypted_data, None)

        if decrypted_data_bytes is None:
            raise ValueError("Decryption failed or incorrect padding")

        decrypted_data = decrypted_data_bytes.decode('utf-8')
        return jsonify({'decrypted_data': decrypted_data})
    except Exception as e:
        print(f"Server Decryption error: {e}")
        return jsonify({'error': str(e)}), 400

if __name__ == '__main__':
    app.run(debug=True)
