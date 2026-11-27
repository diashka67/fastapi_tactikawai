# Запуск по HTTPS:  python file.py   (потом открыть https://localhost:8000)  uvicorn file:app --reload --ssl-keyfile=key.pem --ssl-certfile=cert.pem
import csv
import hashlib
import ipaddress
import logging
import os
import re
import secrets
import tempfile
import uuid
import uvicorn
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from fastapi.exception_handlers import http_exception_handler
from starlette.exceptions import HTTPException

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa


app = FastAPI()
app.add_middleware(HTTPSRedirectMiddleware)
app.mount('/static', StaticFiles(directory='static'), name='static')
templates = Jinja2Templates(directory='templates')

USERS = 'users.csv'             # имя, email, хэш пароля, роль, путь к аватару
DATA = 'data.csv'               # каталог приколюх
LOG_FILE = 'logs'               # журнал действий
IMAGES_DIR = 'static/items'     # картинки приколюх
AVATARS_DIR = 'static/avatars'  # аватары

HOST = '127.0.0.1'              
PORT = 8000                    

SESSION_TTL = timedelta(minutes=5)
sessions = {}                   
messages = {}
white_urls = ['/', '/login', '/logout', '/register', '/403', '/404']   # сюда можно без входа

USER_FIELDS = ['name', 'email', 'password', 'role', 'avatar']
ITEM_FIELDS = ['id', 'category', 'name', 'specs', 'description', 'image']

CATEGORIES = {'Оружие': '🔫', 'Броня': '🛡️', 'Обвесы': '💄', 'Техника': '🚜', 'Снаряжение': '🎒'}
ROLES = {'admin': 'Главнокомандующая 👑', 'reader': 'Рядовая блёстка 🎀'}

os.makedirs(IMAGES_DIR, exist_ok=True)
os.makedirs(AVATARS_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s',
    handlers=[logging.FileHandler(LOG_FILE, encoding='utf-8'), logging.StreamHandler()]
)


# Хэширование пароля
def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000).hex()
    return salt + '$' + h


def verify_password(password, hashed):
    salt = hashed.split('$')[0]
    return hash_password(password, salt) == hashed


def check_register(name, email, password, confirm):
    if len(name) < 2 or len(name) > 50:
        return 'Имя: от 2 до 50 символов'
    if len(email) > 100 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
        return 'Некорректный email'
    if len(password) < 8 or len(password) > 64:
        return 'Пароль: от 8 до 64 символов'
    if not re.search(r'[A-Za-zА-Яа-яЁё]', password):
        return 'В пароле должна быть хотя бы одна буква'
    if not re.search(r'[0-9]', password):
        return 'В пароле должна быть хотя бы одна цифра'
    if password != confirm:
        return 'Пароли не совпадают'
    if find_user(email) is not None:
        return 'Такой email уже зарегистрирован'
    return None


# Работа с csv 
def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, 'r', encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def write_csv(path, fields, rows):
    with open(path, 'w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


def find_user(email):
    for user in read_csv(USERS):
        if user['email'] == email:
            return user
    return None


def find_item(items, item_id):
    for item in items:
        if item['id'] == item_id:
            return item
    return None



# Для страницы делаем из цсв строки список пар: [["Калибр, мм", "17"], ["Масса, кг", "3,6"]]
def get_specs(text):
    rows = []
    for line in text.split('|'):
        if line.strip() == '':
            continue
        if ':' in line:
            name, value = line.split(':', 1)
        else:
            name = ''
            value = line
        rows.append([name.strip(), value.strip()])
    return rows


# Делаем строку для csv из текста формы
def specs_to_csv(text):
    lines = []
    for line in text.splitlines():
        line = line.strip().replace('|', '/')
        if line != '':
            lines.append(line)
    return '|'.join(lines)


def read_items():
    items = read_csv(DATA)
    for item in items:
        item['spec_rows'] = get_specs(item['specs'])
    return items


# Картинки 
def has_file(file):
    return file is not None and getattr(file, 'filename', '') != ''


def check_image(file):
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in ['.png', '.jpg', '.jpeg', '.gif', '.webp']:
        return 'Нужна картинка: png, jpg, gif или webp'
    return None


def save_image(file, folder):
    ext = os.path.splitext(file.filename)[1].lower()
    name = str(uuid.uuid4()) + ext
    with open(os.path.join(folder, name), 'wb') as f:
        f.write(file.file.read())
    return name


def get_user(request):
    session_id = request.cookies.get('session_id')
    if session_id in sessions:
        return find_user(sessions[session_id]['email'])
    return None


# Обновление сессии, любое действие продлевает её ещё на 5 минут
def refresh_session(request):
    session_id = request.cookies.get('session_id')
    sessions[session_id]['time'] = datetime.now()


@app.middleware('http')
async def check_session(request: Request, call_next):
    path = request.url.path
    if path.startswith('/static'):
        return await call_next(request)

    session_id = request.cookies.get('session_id')
    email = 'аноним'
    if session_id in sessions:
        email = sessions[session_id]['email']

    response = None
    if path not in white_urls:
        if session_id not in sessions:
            response = RedirectResponse(url='/login?need=1', status_code=303)
        elif datetime.now() - sessions[session_id]['time'] > SESSION_TTL:
            del sessions[session_id]
            logging.info(f'Сессия истекла | email={email}')
            response = RedirectResponse(url='/login?expired=1', status_code=303)
        else:
            refresh_session(request)

    if response is None:
        response = await call_next(request)

    logging.info(f'{email} | {request.method} {path} | {response.status_code}')
    response.headers['Cache-Control'] = 'no-store'
    return response


# Страницы ошибок
@app.exception_handler(HTTPException)
async def error_pages(request: Request, exc: HTTPException):
    if exc.status_code == 403:
        return templates.TemplateResponse(request=request, name='403.html', status_code=403)
    if exc.status_code == 404:
        return templates.TemplateResponse(request=request, name='404.html', status_code=404)
    return await http_exception_handler(request, exc)


@app.get('/403', response_class=HTMLResponse)
def page_403(request: Request):
    return templates.TemplateResponse(request=request, name='403.html', status_code=403)


@app.get('/404', response_class=HTMLResponse)
def page_404(request: Request):
    return templates.TemplateResponse(request=request, name='404.html', status_code=404)


# Маршрутизация приложения 
@app.get('/', response_class=HTMLResponse)
@app.get('/login', response_class=HTMLResponse)
def login_page(request: Request, registered: str = None, need: str = None,
            expired: str = None, loggedout: str = None):
    notice = None
    if registered:
        notice = 'Аккаунт создан, теперь войди 💖'
    if need:
        notice = 'Сюда пускают только по розовому пропуску. Войди, пожалуйста 🎀'
    if expired:
        notice = 'Ты долго молчала (5 минут), и охрана закрыла сессию. Войди снова 💅'
    if loggedout:
        notice = 'Ты вышла из штаба. Возвращайся скорее 💖'
    return templates.TemplateResponse(request=request, name='login.html', context={'notice': notice})


@app.post('/login')
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    user = find_user(username.strip().lower())
    if user is None or not verify_password(password, user['password']):
        logging.warning(f'Неудачный вход | email={username}')
        return templates.TemplateResponse(request=request, name='login.html', status_code=400,
                                        context={'error': 'Неверный email или пароль'})

    session_id = str(uuid.uuid4())
    sessions[session_id] = {'email': user['email'], 'time': datetime.now()}
    response = RedirectResponse(url='/home', status_code=303)
    response.set_cookie(key='session_id', value=session_id, httponly=True, secure=True, samesite='lax')
    logging.info(f'Вход | email={user["email"]} | role={user["role"]}')
    return response


@app.get('/logout')
def logout(request: Request):
    session_id = request.cookies.get('session_id')
    if session_id in sessions:
        logging.info(f'Выход | email={sessions[session_id]["email"]}')
        del sessions[session_id]
    response = RedirectResponse(url='/login?loggedout=1', status_code=303)
    response.delete_cookie('session_id')
    return response


@app.get('/register', response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(request=request, name='register.html')


@app.post('/register')
def register(request: Request, name: str = Form(...), email: str = Form(...),
            password: str = Form(...), confirm: str = Form(...)):
    name = name.strip()
    email = email.strip().lower()

    error = check_register(name, email, password, confirm)
    if error:
        return templates.TemplateResponse(request=request, name='register.html', status_code=400,
                                        context={'error': error, 'name': name, 'email': email})

    users = read_csv(USERS)
    role = 'reader'
    if len(users) == 0:
        role = 'admin'      # первая зарегистрированная красотка - админ
    users.append({'name': name, 'email': email, 'password': hash_password(password),
                'role': role, 'avatar': ''})
    write_csv(USERS, USER_FIELDS, users)
    logging.info(f'Регистрация | email={email} | role={role}')
    return RedirectResponse(url='/login?registered=1', status_code=303)


@app.get('/home', response_class=HTMLResponse)
def home(request: Request):
    user = get_user(request)
    items = read_items()
    counts = {}
    for c in CATEGORIES:
        counts[c] = 0
    for item in items:
        if item['category'] in counts:
            counts[item['category']] += 1

    return templates.TemplateResponse(request=request, name='home.html', context={
        'user': user, 'username': user['name'], 'items': items, 'total': len(items),
        'counts': counts, 'categories': CATEGORIES})


# Профиль
def show_profile(request, user, message=None, status=200):
    if message is None:
        message = messages.pop(user['email'], None)
    return templates.TemplateResponse(request=request, name='profile.html', status_code=status, context={
        'user': user, 'role_label': ROLES[user['role']], 'message': message})


@app.get('/profile', response_class=HTMLResponse)
def profile(request: Request):
    return show_profile(request, get_user(request))


@app.post('/profile/avatar')
async def update_avatar(request: Request):
    user = get_user(request)
    form = await request.form()
    file = form.get('file')
    if not has_file(file):
        return show_profile(request, user, 'Файл не выбран', 400)
    error = check_image(file)
    if error:
        return show_profile(request, user, error, 400)

    name = save_image(file, AVATARS_DIR)
    users = read_csv(USERS)
    for u in users:
        if u['email'] == user['email']:
            u['avatar'] = AVATARS_DIR + '/' + name
    write_csv(USERS, USER_FIELDS, users)
    logging.info(f'Аватар обновлён | email={user["email"]}')
    messages[user['email']] = 'Фото обновлено, красотка! 📸'
    return RedirectResponse(url='/profile', status_code=303)


# Редактор каталога(только админ) 
def get_item_form(form):
    data = {}
    data['category'] = form.get('category', '')
    data['name'] = form.get('name', '').strip()
    data['specs'] = form.get('specs', '')
    data['description'] = form.get('description', '').strip()
    return data


def check_item(data):
    if data['category'] not in CATEGORIES:
        return 'Выбери категорию из списка'
    if len(data['name']) < 2 or len(data['name']) > 100:
        return 'Название: от 2 до 100 символов'
    if len(data['description']) > 1000:
        return 'Описание: не больше 1000 символов'
    return None


def show_edit(request, user, form=None, error=None, status=200):
    if form is None:
        form = {}
    return templates.TemplateResponse(request=request, name='edit.html', status_code=status, context={
        'user': user, 'items': read_items(), 'users': read_csv(USERS), 'categories': CATEGORIES,
        'roles': ROLES, 'form': form, 'error': error, 'message': messages.pop(user['email'], None)})


def show_edit_item(request, user, item_id, form, error=None, status=200):
    return templates.TemplateResponse(request=request, name='edit_item.html', status_code=status, context={
        'user': user, 'item_id': item_id, 'form': form, 'categories': CATEGORIES, 'error': error})


@app.get('/edit', response_class=HTMLResponse)
def edit_page(request: Request):
    user = get_user(request)
    if user['role'] != 'admin':
        raise HTTPException(status_code=403)
    return show_edit(request, user)


@app.post('/edit')
async def add_item(request: Request):
    user = get_user(request)
    if user['role'] != 'admin':
        raise HTTPException(status_code=403)

    form = await request.form()
    data = get_item_form(form)
    file = form.get('image')
    error = check_item(data)
    if error is None and has_file(file):
        error = check_image(file)
    if error:
        return show_edit(request, user, data, error, 400)

    image = ''
    if has_file(file):
        image = save_image(file, IMAGES_DIR)

    items = read_csv(DATA)
    items.append({'id': secrets.token_hex(4), 'category': data['category'], 'name': data['name'],
                    'specs': specs_to_csv(data['specs']), 'description': data['description'], 'image': image})
    write_csv(DATA, ITEM_FIELDS, items)
    logging.info(f'Предмет добавлен | by={user["email"]} | name={data["name"]}')
    messages[user['email']] = f'Предмет «{data["name"]}» принят на склад 💖'
    return RedirectResponse(url='/edit', status_code=303)


@app.get('/edit/{item_id}', response_class=HTMLResponse)
def edit_item_page(request: Request, item_id: str):
    user = get_user(request)
    if user['role'] != 'admin':
        raise HTTPException(status_code=403)

    item = find_item(read_csv(DATA), item_id)
    if item is None:
        raise HTTPException(status_code=404)
    form = {'category': item['category'], 'name': item['name'], 'specs': item['specs'].replace('|', '\n'),
            'description': item['description'], 'image': item['image']}
    return show_edit_item(request, user, item_id, form)


@app.post('/edit/{item_id}/delete')
def delete_item(request: Request, item_id: str):
    user = get_user(request)
    if user['role'] != 'admin':
        raise HTTPException(status_code=403)

    items = read_csv(DATA)
    item = find_item(items, item_id)
    if item is None:
        raise HTTPException(status_code=404)

    new_items = []
    for i in items:
        if i['id'] != item_id:
            new_items.append(i)
    write_csv(DATA, ITEM_FIELDS, new_items)
    logging.info(f'Предмет удалён | by={user["email"]} | name={item["name"]}')
    messages[user['email']] = f'Предмет «{item["name"]}» списан со склада 🗑️'
    return RedirectResponse(url='/edit', status_code=303)


@app.post('/edit/{item_id}')
async def update_item(request: Request, item_id: str):
    user = get_user(request)
    if user['role'] != 'admin':
        raise HTTPException(status_code=403)

    items = read_csv(DATA)
    item = find_item(items, item_id)
    if item is None:
        raise HTTPException(status_code=404)

    form = await request.form()
    data = get_item_form(form)
    data['image'] = item['image']
    file = form.get('image')
    error = check_item(data)
    if error is None and has_file(file):
        error = check_image(file)
    if error:
        return show_edit_item(request, user, item_id, data, error, 400)

    item['category'] = data['category']
    item['name'] = data['name']
    item['specs'] = specs_to_csv(data['specs'])
    item['description'] = data['description']
    if has_file(file):
        item['image'] = save_image(file, IMAGES_DIR)
    write_csv(DATA, ITEM_FIELDS, items)
    logging.info(f'Предмет изменён | by={user["email"]} | name={data["name"]}')
    messages[user['email']] = f'Предмет «{data["name"]}» обновлён ✨'
    return RedirectResponse(url='/edit', status_code=303)


# HTTPS 
def generate_self_signed_cert():
    key_path = 'key.pem'
    cert_path = 'cert.pem'

    if os.path.exists(key_path) and os.path.exists(cert_path):
        return key_path, cert_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'BY'),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'Minsk'),
        x509.NameAttribute(NameOID.LOCALITY_NAME, 'Minsk'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'BarbieLand'),
        x509.NameAttribute(NameOID.COMMON_NAME, 'localhost'),
    ])

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName('localhost'),
                x509.IPAddress(ipaddress.ip_address(HOST))
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    with open(key_path, 'wb') as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    with open(cert_path, 'wb') as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f'Созданы сертификаты: {key_path} и {cert_path}')
    return key_path, cert_path


if __name__ == '__main__':
    key_path, cert_path = generate_self_signed_cert()
    uvicorn.run(app, host=HOST, port=PORT, ssl_keyfile=key_path, ssl_certfile=cert_path)