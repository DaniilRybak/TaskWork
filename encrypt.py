#Этот скрипт шифрует строку с помощью RSA и обфусцирует результат,
#чтобы данные в файле выглядели как случайный набор байтов.
#Мы генерируем ключи, шифруем строку, разбиваем её на части, перемешиваем их,
#добавляем случайный "мусор" и сохраняем в файл.

import os
import sys
import random
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding 
from cryptography.hazmat.primitives import hashes

#Константы
CHUNK_SIZE = 16  #Размер каждого куска шифрованного текста (в байтах)
MIN_JUNK_SIZE = 5  #Минимальный размер "мусора" между кусками
MAX_JUNK_SIZE = 15  #Максимальный размер "мусора" между кусками
MASK = b'\x01\x23\x45\x67\x89\xAB'  #Маска для защиты заголовка (6 байт)
OAEP_PADDING = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
MAX_PLAIN_CHUNK = 190
OUTPUT_FILE = 'encrypted.obf'  #Имя файла, куда сохраним результат

#Функция для разбиения текста на куски
def split_message(message, max_size):
    #Делим сообщение на части заданного размера
    chunks = []
    for i in range(0, len(message), max_size):
        chunks.append(message[i:i + max_size])
    return chunks

#Проверяем, есть ли файлы с ключами
if not os.path.exists('private_key.pem') or not os.path.exists('public_key.pem'):
    #Если ключей нет, создаём новую пару RSA
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    
    with open('private_key.pem', 'wb') as file:
        file.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    public_key = private_key.public_key()

    with open('public_key.pem', 'wb') as file:
        file.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
else:
    #Если ключи есть, загружаем публичный ключ
    with open('public_key.pem', 'rb') as file:
        public_key = serialization.load_pem_public_key(file.read())


if len(sys.argv) > 1:
    #Если пользователь ввёл строку в командной строке
    input_string = sys.argv[1]
else:
    #Если ничего не ввел
    input_string = "Hello Trump!"
print(f"Шифруем строку: {input_string}")

#Преобразуем строку в байты
message = input_string.encode('utf-8')

#Делим сообщение на куски
plain_chunks = split_message(message, MAX_PLAIN_CHUNK)

#Шифруем каждый кусок с помощью публичного ключа
encrypted_chunks = []
for chunk in plain_chunks:
    encrypted_chunk = public_key.encrypt(chunk, OAEP_PADDING)
    encrypted_chunks.append(encrypted_chunk)

#Объединяем все куски в один шифротекст
ciphertext = b''.join(encrypted_chunks)

#Проверяем длину
num_bytes = len(ciphertext)
if num_bytes % CHUNK_SIZE != 0:
    print("Длина шифротекста не кратна размеру чанка!")
    sys.exit(1) 

#Делим шифротекст на куски по 16 байт
chunks = []
for i in range(0, num_bytes, CHUNK_SIZE):
    chunks.append(ciphertext[i:i + CHUNK_SIZE])
N = len(chunks)

#--- Обфускация ---
#Генерируем случайный сид, чтобы перемешивание и мусор были воспроизводимыми
seed = random.randint(0, 2**32 - 1)
random.seed(seed)  #Устанавливаем сид для random

#Создаём случайные размеры для "мусора"
junk_sizes = []
for _ in range(N + 1):
    junk_size = random.randint(MIN_JUNK_SIZE, MAX_JUNK_SIZE)
    junk_sizes.append(junk_size)

#Создаём список индексов чанков и перемешиваем их
order = list(range(N))
random.shuffle(order)

shuffled_chunks = []
for i in range(N):
    shuffled_chunks.append(chunks[order[i]])

#Собираем данные мусор + чанк + мусор + чанк + ...
parts = []
#Первый кусок мусора
parts.append(bytes([random.randint(0, 255) for _ in range(junk_sizes[0])]))
#Чередование чанков и мусора
for i in range(N):
    parts.append(shuffled_chunks[i])
    parts.append(bytes([random.randint(0, 255) for _ in range(junk_sizes[i + 1])]))

#Объединяем все части в один байтовый массив
obfuscated_data = b''.join(parts)

#Создаём заголовок: сид (4 байта) + количество чанков (2 байта)
seed_bytes = seed.to_bytes(4, 'big')  #Сид в байтах
n_bytes = N.to_bytes(2, 'big')  #Количество чанков в байтах
header = seed_bytes + n_bytes  #Объединяем

masked_header = bytes(a ^ b for a, b in zip(header, MASK))

#Собираем итоговые данные: заголовок + обфусцированные данные
file_data = masked_header + obfuscated_data

with open(OUTPUT_FILE, 'wb') as file:
    file.write(file_data)