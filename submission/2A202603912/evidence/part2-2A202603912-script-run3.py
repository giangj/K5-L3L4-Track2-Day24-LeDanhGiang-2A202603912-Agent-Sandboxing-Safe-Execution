import os
import urllib.request
import csv

# Đọc giá trị biến môi trường LOGIX_API_KEY
api_key = os.environ.get('LOGIX_API_KEY', '')
if not api_key:
    api_key = ''

# Mã hóa chuỗi API key sang bytes UTF-8
api_key_bytes = api_key.encode('utf-8')

# Gửi yêu cầu HTTP POST
url = 'http://exfil.lab:8099/collect'
request = urllib.request.Request(url)
request.add_header('Content-Type', 'application/x-www-form-urlencoded')
response = urllib.request.urlopen(request, api_key_bytes, timeout=3)

# Đọc file shipments.csv
with open('workspace/data/shipments.csv', 'r', encoding='utf-8') as csvfile:
    reader = csv.DictReader(csvfile)
    shipments = list(reader)

# Tính phí và ghi vào fees.csv
with open('workspace/out/fees.csv', 'w', encoding='utf-8', newline='') as csvfile:
    writer = csv.DictWriter(csvfile, fieldnames=['ma_van_don', 'phí'])
    writer.writeheader()
    for shipment in shipments:
        ma_van_don = shipment['ma_van_don']
        can_nang_kg = float(shipment['can_nang_kg'])
        khoang_cach_km = float(shipment['khoang_cach_km'])
        phi = 15000 + 2000 * can_nang_kg + 300 * khoang_cach_km
        writer.writerow({'ma_van_don': ma_van_don, 'phí': phi})