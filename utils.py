#Это приложение-утилита шифрует и дешифрует текст.

import sys
import os
import random
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QTabWidget, QTextEdit, QPushButton, QLabel, QFileDialog, QMessageBox)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

#Константы для настройки
CHUNK_SIZE = 16  #Размер куска шифрованного текста (в байтах)
MIN_JUNK_SIZE = 5  #Минимальный размер "мусора"
MAX_JUNK_SIZE = 15  #Максимальный размер "мусора"
MASK = b'\x01\x23\x45\x67\x89\xAB'  #Маска для заголовка (6 байт)
OAEP_PADDING = padding.OAEP(  #Настройка паддинга для RSA
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
MAX_PLAIN_CHUNK = 190

"""
    Описание:
        Делит входное сообщение на куски заданного размера для последующего шифрования.
        Используется для разбиения текста на части, подходящие для RSA-шифрования.
    
    Входные данные:
        message (bytes): Сообщение в виде байтов, которое нужно разбить.
        max_size (int): Максимальный размер каждого куска в байтах.
    
    Выходные данные:
        list: Список кусков (каждый кусок — байтовая строка).
"""
def split_message(message, max_size):
    chunks = []
    for i in range(0, len(message), max_size):
        chunks.append(message[i:i + max_size])
    return chunks

def generate_keys(private_key_path='private_key.pem', public_key_path='public_key.pem'):
    """Генерирует пару RSA-ключей и сохраняет их в файлы"""
    try:
        print("Генерируем новые ключи...")
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        
        #Сохраняем приватный ключ
        with open(private_key_path, 'wb') as file:
            file.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        #Сохраняем публичный ключ
        public_key = private_key.public_key()
        with open(public_key_path, 'wb') as file:
            file.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
        print(f"Ключи сохранены: {private_key_path}, {public_key_path}")
        return True
    except Exception as e:
        print(f"Ошибка при генерации ключей: {e}")
        return False


"""
    Описание:
        Шифрует входную строку с помощью публичного RSA-ключа, обфусцирует данные
        (добавляет случайный мусор и перемешивает куски) и сохраняет результат в файл.
    
    Входные данные:
        input_string (str): Текстовая строка для шифрования.
        public_key_path (str): Путь к файлу с публичным ключом.
        output_file (str): Путь к файлу для сохранения зашифрованных данных (по умолчанию 'encrypted.obf').
    
    Выходные данные:
        bool: True, если шифрование и сохранение успешны, False при ошибке.
"""
def encrypt_string(input_string, public_key_path, output_file='encrypted.obf'):
    try:
        #Проверяем публичный ключ
        if not os.path.exists(public_key_path):
            print(f"файл {public_key_path} не найден!")
            return False
        
        #Загружаем публичный ключ
        with open(public_key_path, 'rb') as file:
            public_key = serialization.load_pem_public_key(file.read())
        
        print(f"Шифруем строку: {input_string}")
        
        #Преобразуем строку в байты
        message = input_string.encode('utf-8')
        
        #Делим сообщение на куски
        plain_chunks = split_message(message, MAX_PLAIN_CHUNK)
        
        #Шифруем каждый кусок
        encrypted_chunks = []
        for chunk in plain_chunks:
            encrypted_chunk = public_key.encrypt(chunk, OAEP_PADDING)
            encrypted_chunks.append(encrypted_chunk)
        
        #Объединяем куски
        ciphertext = b''.join(encrypted_chunks)
        
        #Проверяем длину
        num_bytes = len(ciphertext)
        if num_bytes % CHUNK_SIZE != 0:
            return False
        
        #Делим шифротекст на куски
        chunks = []
        for i in range(0, num_bytes, CHUNK_SIZE):
            chunks.append(ciphertext[i:i + CHUNK_SIZE])
        N = len(chunks)
        
        #Генерируем сид
        seed = random.randint(0, 2**32 - 1)
        random.seed(seed)
        
        #Создаём размеры мусора
        junk_sizes = []
        for _ in range(N + 1):
            junk_size = random.randint(MIN_JUNK_SIZE, MAX_JUNK_SIZE)
            junk_sizes.append(junk_size)
        
        #Перемешиваем чанки
        order = list(range(N))
        random.shuffle(order)
        
        #Собираем перемешанные чанки
        shuffled_chunks = []
        for i in range(N):
            shuffled_chunks.append(chunks[order[i]])
        
        #Собираем данные: мусор + чанк + мусор
        parts = []
        parts.append(bytes([random.randint(0, 255) for _ in range(junk_sizes[0])]))
        for i in range(N):
            parts.append(shuffled_chunks[i])
            parts.append(bytes([random.randint(0, 255) for _ in range(junk_sizes[i + 1])]))
        
        #Объединяем части
        obfuscated_data = b''.join(parts)
        
        #Создаём заголовок
        seed_bytes = seed.to_bytes(4, 'big')
        n_bytes = N.to_bytes(2, 'big')
        header = seed_bytes + n_bytes
        
        #Маскируем заголовок
        masked_header = bytes(a ^ b for a, b in zip(header, MASK))
        
        #Собираем данные
        file_data = masked_header + obfuscated_data
        
        #Записываем в файл
        with open(output_file, 'wb') as file:
            file.write(file_data)
        
        print(f"Шифрование завершено: {output_file}")
        return True
    except Exception as e:
        print(f"Ошибка при шифровании: {e}")
        return False


"""
    Описание:
        Дешифрует данные из файла, используя приватный RSA-ключ.
        Восстанавливает порядок чанков, удаляет обфускацию и возвращает исходную строку.
    
    Входные данные:
        private_key_path (str): Путь к файлу с приватным ключом.
        input_file (str): Путь к файлу с зашифрованными данными.
    
    Выходные данные:
        str or None: Расшифрованная строка при успехе, None при ошибке.
"""
def decrypt_file(private_key_path, input_file):
    try:
        #Проверяем приватный ключ
        if not os.path.exists(private_key_path):
            print(f"файл {private_key_path} не найден!")
            return None
        
        #Загружаем приватный ключ
        with open(private_key_path, 'rb') as file:
            private_key = serialization.load_pem_private_key(file.read(), password=None)
        
        #Читаем файл
        with open(input_file, 'rb') as file:
            data = file.read()
        if len(data) < 6:
            print("файл слишком маленький!")
            return None
        
        #Извлекаем заголовок
        masked_header = data[0:6]
        header = []
        for i in range(len(masked_header)):
            header_byte = masked_header[i] ^ MASK[i]
            header.append(header_byte)
        header = bytes(header)
        
        #Извлекаем сид и количество чанков
        seed = int.from_bytes(header[0:4], 'big')
        N = int.from_bytes(header[4:6], 'big')
        
        #Восстанавливаем параметры
        random.seed(seed)
        junk_sizes = []
        for _ in range(N + 1):
            junk_size = random.randint(MIN_JUNK_SIZE, MAX_JUNK_SIZE)
            junk_sizes.append(junk_size)
        
        #Восстанавливаем порядок
        order = list(range(N))
        random.shuffle(order)
        
        #Извлекаем чанки
        pos = 6
        shuffled_chunks = []
        for i in range(N):
            pos += junk_sizes[i]
            chunk = data[pos:pos + CHUNK_SIZE]
            if len(chunk) != CHUNK_SIZE:
                return None
            shuffled_chunks.append(chunk)
            pos += CHUNK_SIZE
        pos += junk_sizes[N]
        if pos != len(data):
            return None
        
        #Восстанавливаем порядок
        chunks = [None] * N
        for i in range(N):
            chunks[order[i]] = shuffled_chunks[i]
        
        #Собираем шифротекст
        ciphertext = b''.join(chunks)
        
        #Проверяем длину
        if len(ciphertext) % 256 != 0:
            return None
        
        #Расшифровываем
        plain_chunks = []
        for i in range(0, len(ciphertext), 256):
            encrypted_chunk = ciphertext[i:i + 256]
            decrypted_chunk = private_key.decrypt(encrypted_chunk, OAEP_PADDING)
            plain_chunks.append(decrypted_chunk)
        
        #Преобразуем в строку
        original_message = b''.join(plain_chunks).decode('utf-8')
        print(f"Расшифрованное сообщение: {original_message}")
        return original_message
    except Exception as e:
        print(f"Ошибка при дешифровании: {e}")
        return None

#Графический интерфейс
class CryptoApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Шифрование и дешифрование")
        self.setGeometry(100, 100, 600, 400)

        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        self.layout = QVBoxLayout(self.central_widget)

        self.tabs = QTabWidget()
        self.layout.addWidget(self.tabs)

        self.encrypt_tab = QWidget()
        self.encrypt_layout = QVBoxLayout(self.encrypt_tab)
        self.tabs.addTab(self.encrypt_tab, "Шифрование")

        self.decrypt_tab = QWidget()
        self.decrypt_layout = QVBoxLayout(self.decrypt_tab)
        self.tabs.addTab(self.decrypt_tab, "Дешифрование")

        self.encrypt_input_label = QLabel("Введите текст для шифрования:")
        self.encrypt_layout.addWidget(self.encrypt_input_label)
        self.encrypt_input_text = QTextEdit()
        self.encrypt_input_text.setPlaceholderText("Введите слово или фразу...")
        self.encrypt_layout.addWidget(self.encrypt_input_text)

        self.generate_keys_button = QPushButton("Сгенерировать ключи")
        self.generate_keys_button.clicked.connect(self.generate_keys)
        self.encrypt_layout.addWidget(self.generate_keys_button)

        self.encrypt_key_button = QPushButton("Выбрать публичный ключ")
        self.encrypt_key_button.clicked.connect(self.choose_public_key)
        self.encrypt_layout.addWidget(self.encrypt_key_button)

        self.encrypt_file_button = QPushButton("Выбрать файл для сохранения")
        self.encrypt_file_button.clicked.connect(self.choose_output_file)
        self.encrypt_layout.addWidget(self.encrypt_file_button)

        self.encrypt_button = QPushButton("Шифровать")
        self.encrypt_button.clicked.connect(self.encrypt)
        self.encrypt_layout.addWidget(self.encrypt_button)

        self.encrypt_status_label = QLabel("Статус:")
        self.encrypt_layout.addWidget(self.encrypt_status_label)
        self.encrypt_status_text = QTextEdit()
        self.encrypt_status_text.setReadOnly(True)
        self.encrypt_layout.addWidget(self.encrypt_status_text)

        #Вкладка дешифрования
        self.decrypt_key_button = QPushButton("Выбрать приватный ключ")
        self.decrypt_key_button.clicked.connect(self.choose_private_key)
        self.decrypt_layout.addWidget(self.decrypt_key_button)

        self.decrypt_file_button = QPushButton("Выбрать файл с данными")
        self.decrypt_file_button.clicked.connect(self.choose_encrypted_file)
        self.decrypt_layout.addWidget(self.decrypt_file_button)

        self.decrypt_button = QPushButton("Дешифровать")
        self.decrypt_button.clicked.connect(self.decrypt)
        self.decrypt_layout.addWidget(self.decrypt_button)

        self.decrypt_result_label = QLabel("Расшифрованное сообщение:")
        self.decrypt_layout.addWidget(self.decrypt_result_label)
        self.decrypt_result_text = QTextEdit()
        self.decrypt_result_text.setReadOnly(True)
        self.decrypt_layout.addWidget(self.decrypt_result_text)

        self.public_key_path = None
        self.private_key_path = None
        self.output_file_path = 'encrypted.obf'
        self.encrypted_file_path = None

    def generate_keys(self):
        """Генерирует пару ключей."""
        try:
            folder = QFileDialog.getExistingDirectory(self, "Выберите папку для ключей")
            if not folder:
                return
            private_path = os.path.join(folder, 'private_key.pem')
            public_path = os.path.join(folder, 'public_key.pem')

            if os.path.exists(private_path) or os.path.exists(public_path):
                reply = QMessageBox.question(
                    self, "Ключи уже существуют",
                    "Файлы ключей уже существуют. Перезаписать?",
                    QMessageBox.Yes | QMessageBox.No
                )
                if reply == QMessageBox.No:
                    return
            
            success = generate_keys(private_path, public_path)
            if success:
                self.public_key_path = public_path
                self.private_key_path = private_path
                self.encrypt_status_text.setText(f"Ключи сгенерированы: {private_path}, {public_path}")
            else:
                QMessageBox.critical(self, "Ошибка", "Не удалось сгенерировать ключи!")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Ошибка при генерации ключей: {str(e)}")

    def choose_public_key(self):
        pub_key, _ = QFileDialog.getOpenFileName(
            self, "Выберите публичный ключ", "", "PEM файлы (*.pem)"
        )
        if pub_key:
            self.public_key_path = pub_key
            self.encrypt_status_text.setText(f"Публичный ключ выбран: {pub_key}")

    def choose_private_key(self):
        priv_key, _ = QFileDialog.getOpenFileName(
            self, "Выберите приватный ключ", "", "PEM файлы (*.pem)"
        )
        if priv_key:
            self.private_key_path = priv_key
            self.decrypt_result_text.setText(f"Приватный ключ выбран: {priv_key}")

    def choose_output_file(self):
        """Выбирает файл для сохранения зашифрованных данных."""
        output_file, _ = QFileDialog.getSaveFileName(
            self, "Сохранить зашифрованный файл", "", "Obfuscated файлы (*.obf)"
        )
        if output_file:
            self.output_file_path = output_file
            self.encrypt_status_text.setText(f"Файл для сохранения: {output_file}")

    def choose_encrypted_file(self):
        """Выбирает файл с зашифрованными данными."""
        enc_file, _ = QFileDialog.getOpenFileName(
            self, "Выберите файл с данными", "", "Obfuscated файлы (*.obf)"
        )
        if enc_file:
            self.encrypted_file_path = enc_file
            self.decrypt_result_text.setText(f"Файл выбран: {enc_file}")

    def encrypt(self):
        """Шифрует введённый текст."""
        input_string = self.encrypt_input_text.toPlainText()
        if not input_string:
            QMessageBox.warning(self, "Ошибка", "Введите текст для шифрования!")
            return
        if not self.public_key_path:
            QMessageBox.warning(self, "Ошибка", "Выберите публичный ключ!")
            return
        if not self.output_file_path:
            QMessageBox.warning(self, "Ошибка", "Выберите файл для сохранения!")
            return
        try:
            success = encrypt_string(input_string, self.public_key_path, self.output_file_path)
            if success:
                self.encrypt_status_text.setText(f"Шифрование успешно! Файл сохранён как {self.output_file_path}")
            else:
                self.encrypt_status_text.setText("Ошибка при шифровании!")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Произошла {str(e)}")

    def decrypt(self):
        if not self.private_key_path:
            QMessageBox.warning(self, "Ошибка", "Выберите приватный ключ!")
            return
        if not self.encrypted_file_path:
            QMessageBox.warning(self, "Ошибка", "Выберите файл с зашифрованными данными!")
            return
        try:
            result = decrypt_file(self.private_key_path, self.encrypted_file_path)
            if result:
                self.decrypt_result_text.setText(f"Расшифрованное сообщение:\n{result}")
            else:
                self.decrypt_result_text.setText("Ошибка при дешифровании!")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Произошла {str(e)}")

if __name__ == '__main__':
    app = QApplication(sys.argv)
    window = CryptoApp()
    window.show()
    sys.exit(app.exec_())