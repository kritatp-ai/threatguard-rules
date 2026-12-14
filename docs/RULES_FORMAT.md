# รูปแบบไฟล์กฎ (Rules format)

ไฟล์ที่เผยแพร่บน GitHub Pages (`https://kritatp-ai.github.io/threatguard-rules/`):

| ไฟล์ | เนื้อหา |
|---|---|
| `manifest.json` | ข้อมูลเวอร์ชัน + ลายเซ็น แอปดาวน์โหลดไฟล์นี้ก่อน |
| `bundle-<version>.json` | กฎทั้งหมด แอปดาวน์โหลดตาม `bundle_url` แล้วตรวจ `bundle_sha256` |

## manifest.json

| field | ชนิด | ความหมาย |
|---|---|---|
| `version` | int | เวลาที่ build เป็นวินาที (Unix epoch) เพิ่มขึ้นทุกครั้ง แอปไม่รับเลขที่ต่ำกว่าหรือเท่ากับที่ใช้อยู่ |
| `created_at` | string | เวลาที่ build เช่น `2026-12-14T06:00:00Z` |
| `expires` | string | เลยเวลานี้แล้วยังไม่มีเวอร์ชันใหม่ แอปใช้กฎเดิมต่อ แต่แสดงคำเตือน "กฎไม่ได้อัปเดต" (ค่าเริ่มต้น 7 วัน) |
| `min_app_version` | int | `versionCode` ต่ำสุดของแอปที่อ่าน bundle นี้ได้ |
| `bundle_url` | string | URL เต็มของ bundle |
| `bundle_sha256` | string | SHA-256 ของไบต์ทั้งไฟล์ bundle (hex ตัวเล็ก) |
| `key_id` | string | 16 ตัวอักษรแรกของ SHA-256 ของ public key (raw 32 ไบต์) ใช้เลือก public key ในแอป |
| `signature` | string | Ed25519 แบบ base64 (มาตรฐาน มี padding) |

### สิ่งที่ถูก sign

`signature` sign ไบต์ของ **canonical JSON ของทุก field ยกเว้น `signature`**:
- เรียง key ตามลำดับตัวอักษร (code point)
- ไม่มีช่องว่างหรือขึ้นบรรทัดใหม่ ใช้ `,` และ `:` ติดกัน
- เข้ารหัส UTF-8 ไม่ escape ตัวอักษร และไม่ escape `/`
- ค่าทุกตัวต้องเป็นข้อความ ASCII หรือจำนวนเต็มเท่านั้น (ไม่มีทศนิยม, true/false, list, object) เพื่อให้ Python และ Kotlin สร้างไบต์ได้ตรงกัน

ตัวอย่างไบต์ที่ถูก sign อยู่ใน `testvectors/test_key.json` (field `signing_payload`)

ไฟล์ `manifest.json` ที่เผยแพร่จัดรูปแบบให้อ่านง่าย (มีช่องว่าง) แอปต้อง parse แล้วสร้าง canonical JSON ใหม่ก่อนตรวจลายเซ็น ห้ามตรวจกับไบต์ของไฟล์ตรง ๆ

แอปต้องปฏิเสธ manifest ที่มี field เพิ่มหรือขาด เพราะลายเซ็นจะไม่ตรง

## bundle-<version>.json

canonical JSON (ไม่มีขึ้นบรรทัดใหม่ท้ายไฟล์):

```json
{"created_at":"...","format":1,"rules":[...],"version":1765692000}
```

`version` ใน bundle ต้องเท่ากับ `version` ใน manifest `rules` เรียงตาม `id`

## กฎแต่ละรายการ

| field | บังคับ | ค่า |
|---|---|---|
| `id` | ✓ | ข้อความไม่ซ้ำกัน |
| `type` | ✓ | ดูตารางด้านล่าง |
| `value` | ✓ | ตามชนิดของกฎ |
| `severity` | ✓ | `low` / `medium` / `high` |
| `action` | ✓ | `warn` / `block_and_warn` |
| `expires` |  | `YYYY-MM-DD` (ใช้ได้ถึงสิ้นวันนั้น UTC) หรือเวลาแบบ ISO-8601 ที่มี time zone กฎที่หมดอายุจะไม่ถูกใส่ใน bundle |
| `description` |  | คำอธิบายสำหรับคน แอปไม่ใช้ตัดสิน |

field อื่นนอกจากนี้ทำให้ build ล้ม (กันพิมพ์ชื่อ field ผิด)

| type | value | การตรวจในแอป |
|---|---|---|
| `hash` | SHA-256 ของไฟล์ APK, hex ตัวเล็ก 64 ตัว | ตรงทั้งหมด |
| `cert_fingerprint` | SHA-256 ของใบรับรองที่ sign APK, hex ตัวเล็ก 64 ตัว ไม่มี `:` | ตรงทั้งหมด |
| `domain` | ชื่อโดเมนตัวเล็ก ไม่มี `https://` หรือ `/` | ตรงกับโดเมนนั้นหรือ subdomain ของมัน |
| `domain_pattern` | ชื่อโดเมนที่มี `*` อย่างน้อย 1 ตัว | `*` แทนตัวอักษรใดก็ได้ (รวม `.`) เทียบกับชื่อโดเมนทั้งชื่อ |
| `permission_combo` | list ของชื่อ permission ตั้งแต่ 2 ตัว | แอปที่ขอครบทุกตัวใน list |
| `text_pattern` | ข้อความ | พบข้อความนี้ในข้อความที่ตรวจ (ไม่สนตัวพิมพ์เล็ก/ใหญ่) ไม่ใช่ regex เพื่อกันกฎที่ทำให้แอปค้าง |
| `phone_number` | รูปแบบ E.164 เช่น `+66812345678` | ตรงทั้งหมดหลังแปลงเบอร์เป็น E.164 |

## คีย์

- คีย์จริงสร้างด้วย `gen_keys.py` ใน Codespaces private key ของคีย์หลักอยู่ใน secret `RULES_SIGNING_KEY` เท่านั้น คีย์สำรองเก็บไว้นอก GitHub
- แอปฝัง public key 2 ชุด (หลัก + สำรอง) เลือกตาม `key_id`
- `testvectors/` ใช้คีย์ทดสอบที่สร้างจากข้อความสาธารณะ **ห้ามฝังคีย์ทดสอบเป็นคีย์ที่แอปเชื่อถือ**
