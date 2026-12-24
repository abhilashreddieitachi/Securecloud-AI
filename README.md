# SecureCloud AI: Secure File Cloud Storage Using AI

## Abstract
Cloud storage is convenient, but it puts sensitive data in the hands of providers that may not be trustworthy, and it is exposed to malware uploads, credential attacks and insider data theft. Fixed encryption schemes, such as the earlier *Hybrid Cryptography* project, protect data at rest, but they treat every file the same way and do nothing about how the storage is *used*. This project adds artificial intelligence at three points in the storage pipeline. (1) A **threat-scanning model** statically inspects every upload (file signatures, extension disguise, Office macros, PDF actions, Shannon entropy) and blocks malicious files before they reach the cloud. (2) A **sensitivity classifier** combines a TF-IDF and Logistic Regression text model with PII and secret detectors (credit cards with a Luhn check, Aadhaar, PAN, SSN, API keys, private keys, passwords). It labels each file *public, internal, confidential* or *restricted*, and that label sets the security policy automatically: the number of encryption layers, the share-expiry limit and whether a one-time password is needed. (3) A **behaviour-analytics model** (Isolation Forest) scores every login and download for time of day, activity bursts, failed logins, new IP addresses, file sensitivity and transfer size. Anomalous actions require OTP step-up verification and raise an alert for the administrator. Files are encrypted with AES-256-GCM, plus ChaCha20-Poly1305 for sensitive data, under keys wrapped with RSA-3072-OAEP. The ciphertext is split into seven SHA-256-verified fragments and replicated across three cloud nodes, which lets the system detect tampering and **repair it automatically**. The result is a storage system that adjusts its protection to *what* the data is and *how* it is being accessed.

## Architecture
```
Upload ─► Threat scanner ─► Sensitivity classifier ─► Policy engine ─► Envelope encryption ─► 7 fragments ─► 3 cloud nodes (×2 replicas)
                │ malicious → block + alert          │ public/internal: AES-256-GCM
                                                     │ confidential/restricted: AES-256-GCM + ChaCha20-Poly1305
                                                     │ all keys wrapped with RSA-3072-OAEP
Login / download ─► feature vector ─► Isolation Forest ─► risk 0-100 ─► normal: allow | anomaly: OTP step-up + admin alert
```

| Sensitivity | Encryption layers | Max share | OTP to download |
|---|---|---|---|
| public | AES-256-GCM | 90 days | no |
| internal | AES-256-GCM | 30 days | no |
| confidential | AES-256-GCM + ChaCha20-Poly1305 | 7 days | only if the activity is anomalous |
| restricted | AES-256-GCM + ChaCha20-Poly1305 | 1 day | always |

## Run
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py                 # http://127.0.0.1:5001
python -m pytest tests -q
```
Admin login: `admin / Admin@12345` (change it with env vars, see `.env.example`). Register normal users from the home page.
If SMTP is not configured, OTP codes and notifications appear in each user's **Inbox** page.

## Modules
| File | Role |
|---|---|
| `ai/classifier.py` | ML sensitivity model and PII/secret detectors, with keyword tags |
| `ai/threat_scanner.py` | Static malware and disguise detection, entropy analysis |
| `ai/anomaly.py` | Isolation Forest UEBA with explainable reasons and guard-rails; can be retrained from the admin console |
| `ai/text_extract.py` | Text from txt/csv/json/html/docx/xlsx/pptx/pdf and binary strings |
| `crypto_engine.py` | Multi-layer envelope encryption, RSA key manager |
| `storage.py` | 3-node replicated fragment store with self-healing |
| `app.py` | Flask app: auth, lockout, OTP step-up, sharing, admin security center |
| `tests/test_app.py` | Unit tests for each AI model and a full end-to-end security scenario |

## Demo script
1. Register `alice` and `bob`.
2. As alice, upload a press release (classified **public**), a file with `password = ...` or a card number (**restricted**, OTP needed to download), and the EICAR test string (**blocked**).
3. Share the restricted file with bob for 30 days. The AI policy cuts this to 1 day.
4. Enter a wrong password 5 times. The account is locked and a brute-force alert appears.
5. Log in as admin to see alerts, files by sensitivity, cloud node health and the activity risk scores, and retrain the model.
6. Delete a fragment file under `instance/clouds/cloud-a/` and download again. The file is repaired from its replica.
