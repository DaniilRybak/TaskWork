#Этот скрипт расшифровывает данные из файла encrypted.obf, который был создан encrypt.py.
#Мы загружаем приватный ключ, читаем файл, извлекаем замаскированный заголовок,
#восстанавливаем порядок чанков, собираем шифротекст и расшифровываем его.

import os
import sys
import random
from cryptography.hazmat.primitives import serialization  #Для загрузки ключа
from cryptography.hazmat.primitives.asymmetric import padding  #Для дешифрования
from cryptography.hazmat.primitives import hashes  #Для хэширования

#Константы
CHUNK_SIZE = 16  #Размер каждого куска шифрованного текста (в байтах)
MASK = b'\x01\x23\x45\x67\x89\xAB'  #6-байтная маска для заголовка
OAEP_PADDING = padding.OAEP( 
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None
)
INPUT_FILE = 'encrypted.obf'

#Загружаем приватный ключ
if not os.path.exists('private_key.pem'):
    sys.exit(1)  #Выходим, если ключа нет
with open('private_key.pem', 'rb') as file:
    private_key = serialization.load_pem_private_key(file.read(), password=None)

#Читаем файл
with open(INPUT_FILE, 'rb') as file:
    data = file.read()

#Проверяем, что файл достаточно большой для заголовка
if len(data) < 6:
    print("Файл слишком маленький!")
    sys.exit(1)

#Извлекаем заголовок
masked_header = data[0:6]

#Снимаем маску с заголовка с помощью XOR
header = []
for i in range(len(masked_header)):
    header_byte = masked_header[i] ^ MASK[i]
    header.append(header_byte)
header = bytes(header)

#Извлекаем сид (4 байта) и количество чанков N (2 байта)
seed = int.from_bytes(header[0:4], 'big')
N = int.from_bytes(header[4:6], 'big')

#Устанавливаем сид, чтобы восстановить ту же последовательность
random.seed(seed)

#Восстанавливаем размеры "мусора"
junk_sizes = []
for _ in range(N + 1):
    junk_size = random.randint(5, 15)
    junk_sizes.append(junk_size)

#Восстанавливаем порядок перемешивания чанков
order = list(range(N))
random.shuffle(order)

#Деобфускация
pos = 6  #Начинаем после заголовка
shuffled_chunks = []
for i in range(N):
    pos += junk_sizes[i]
    #Извлекаем чанк (16 байт)
    chunk = data[pos:pos + CHUNK_SIZE]
    if len(chunk) != CHUNK_SIZE:
        sys.exit(1)
    shuffled_chunks.append(chunk)
    pos += CHUNK_SIZE

#Пропускаем последний мусор
pos += junk_sizes[N]

if pos != len(data):
    print("В файле есть лишние данные!")
    sys.exit(1)

#Восстанавливаем исходный порядок чанков
chunks = [None] * N
for i in range(N):
    chunks[order[i]] = shuffled_chunks[i]

#Собираем шифротекст из чанков
ciphertext = b''.join(chunks)

#Проверяем длину шифротекста
if len(ciphertext) % 256 != 0:
    sys.exit(1)

#Расшифровываем шифротекст по кускам
plain_chunks = []
for i in range(0, len(ciphertext), 256):
    encrypted_chunk = ciphertext[i:i + 256]
    #Расшифровываем его приватным ключом
    decrypted_chunk = private_key.decrypt(encrypted_chunk, OAEP_PADDING)
    plain_chunks.append(decrypted_chunk)

#Объединяем расшифрованные куски и преобразуем в строку
original_message = b''.join(plain_chunks).decode('utf-8')

print(f"Расшифрованное сообщение: {original_message}")